"""The deployed V3 stack must answer an unsealable raw-video commit with 425, not 500.

Found by the live authenticated e2e qualification on 2026-12-03 (mft-axiom-build run
47050465281): the V3 handler was imported before the base bootstrap re-imported
http_api/upload_custody, so its failure mapping checked a stale VideoDerivationPending
class and every raw-video commit returned 500 internal_server_error.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from .test_server_bootstrap_provenance import PROTOCOL, _setup_fixture

ACTIVATION_CODE = "bootstrap-provenance-activation-code-24plus"
CHUNK = 512 * 1024


def _canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class V3VideoCommitStatusTests(unittest.TestCase):
    def _server(self, env):
        from . import server_main_v3

        with patch.dict(os.environ, env, clear=False):
            return server_main_v3.build_server()

    def test_handler_failure_mapping_matches_the_live_upload_store(self) -> None:
        release_root = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as tmp:
            server = self._server(_setup_fixture(Path(tmp), release_root))
            try:
                handler = server.RequestHandlerClass
                raised = sys.modules[type(server.runtime.uploads).__module__].VideoDerivationPending
                self.assertIs(handler._handle_failure.__globals__["VideoDerivationPending"], raised)  # noqa: SLF001
            finally:
                server.server_close()

    def test_raw_video_commit_returns_425_through_the_v3_stack(self) -> None:
        release_root = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as tmp:
            server = self._server(_setup_fixture(Path(tmp), release_root))
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            port = server.server_address[1]

            def call(method, path, *, token=None, body=None, headers=None):
                send = {"X-MUSITU-Client-Protocol": PROTOCOL, "Accept": "application/json"}
                if token:
                    send["Authorization"] = "Bearer " + token
                if isinstance(body, dict):
                    body = json.dumps(body).encode()
                    send["Content-Type"] = "application/json"
                send.update(headers or {})
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                try:
                    conn.request(method, path, body=body, headers=send)
                    response = conn.getresponse()
                    raw = response.read()
                    return response.status, (json.loads(raw) if raw else None)
                finally:
                    conn.close()

            try:
                status, session = call("POST", "/v1/device/session", body={
                    "schema": "musitu.forge.device_activation_request.v1", "protocol_digest": PROTOCOL,
                    "activation_code": ACTIVATION_CODE, "device_label": "video-commit-test"})
                self.assertEqual(status, 201)
                token = session["access_token"]
                status, batch = call("GET", "/v1/field/assignments", token=token)
                self.assertEqual(status, 200)
                assignment = batch["assignments"][0]["payload"]

                video = hashlib.sha256(b"video").digest() * 1024
                plan = {"schema": "musitu.forge.video_sequence_plan.v1", "protocol_digest": PROTOCOL,
                        "derivation_status": "SERVER_DERIVATION_REQUIRED"}
                candidate = {"evidence_id": "video-commit-test-1", "assignment": assignment,
                             "asset_sha256": hashlib.sha256(video).hexdigest(), "byte_length": len(video),
                             "media_kind": "video", "phase": "fault", "view": "fault_video",
                             "privacy_review": {"status": "APPROVED", "human_review_confirmed": True},
                             "video_sequence_plan": plan}
                manifest = {**candidate, "envelope_sha256": hashlib.sha256(_canonical(candidate)).hexdigest()}
                manifest_sha = hashlib.sha256(_canonical(manifest)).hexdigest()
                manifest["manifest_sha256"] = manifest_sha
                status, upload = call("POST", "/v1/custody/uploads", token=token, body={
                    "schema": "musitu.forge.custody_upload_intent.v1", "manifest": manifest,
                    "manifest_sha256": manifest_sha, "chunk_size": CHUNK, "chunk_count": 1})
                self.assertEqual(status, 201, upload)
                sid = upload["session_id"]
                status, _ = call("PUT", f"/v1/custody/uploads/{sid}/chunks/0", token=token, body=video,
                                 headers={"Content-Type": "application/octet-stream",
                                          "X-MUSITU-Chunk-SHA256": hashlib.sha256(video).hexdigest()})
                self.assertEqual(status, 204)
                status, error = call("POST", f"/v1/custody/uploads/{sid}/commit", token=token, body={
                    "schema": "musitu.forge.custody_commit_request.v1", "evidence_id": manifest["evidence_id"],
                    "asset_sha256": manifest["asset_sha256"], "envelope_sha256": manifest["envelope_sha256"],
                    "manifest_sha256": manifest_sha})
                self.assertEqual(status, 425, error)
                self.assertEqual(error["error"], "video_derivation_runtime_not_qualified")
            finally:
                server.shutdown()
                thread.join(timeout=2)
                server.server_close()


if __name__ == "__main__":
    unittest.main()
