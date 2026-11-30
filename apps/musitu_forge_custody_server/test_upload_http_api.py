from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .authority_bridge import (
    ExternalEd25519Signer,
    QualifiedFieldPilotAuthorityBridge,
    canonical_bytes,
)
from .http_api import ForgeMobileAuthorityRuntime, ForgeMobileAuthorityServer
from .session_authority import DeviceSessionAuthority
from .test_http_api import PROTOCOL, setup_custody
from .upload_custody import UploadCustodyStore


def _signer(root: Path, release: Path, name: str) -> tuple[ExternalEd25519Signer, Ed25519PrivateKey]:
    private = Ed25519PrivateKey.generate()
    path = root / f"{name}.pem"
    path.write_bytes(
        private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    os.chmod(path, 0o600)
    return ExternalEd25519Signer(name, path, release), private


def _activation_registry(root: Path, code: str) -> Path:
    path = root / "activation.json"
    path.write_text(
        json.dumps(
            {
                "schema": "musitu.forge.activation_registry.v1",
                "activations": [
                    {
                        "activation_code_sha256": hashlib.sha256(code.encode()).hexdigest(),
                        "technician_id": "tech-1",
                        "not_after": (
                            datetime.now(timezone.utc) + timedelta(hours=2)
                        ).isoformat(),
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    os.chmod(path, 0o600)
    return path


def _manifest(media: bytes, *, kind: str, evidence_id: str) -> tuple[dict, str]:
    asset_sha = hashlib.sha256(media).hexdigest()
    manifest: dict = {
        "evidence_id": evidence_id,
        "asset_sha256": asset_sha,
        "envelope_sha256": "e" * 64,
        "byte_length": len(media),
        "media_kind": kind,
        "assignment": {
            "assignment_id": "assignment-1",
            "organization_id": "org-1",
            "technician_id": "tech-1",
            "protocol_digest": PROTOCOL,
        },
        "privacy_review": {
            "status": "APPROVED",
            "human_review_confirmed": True,
        },
    }
    if kind == "image":
        manifest["privacy_review"].update(
            {
                "metadata_reencoded": True,
                "sanitized_sha256": asset_sha,
            }
        )
    else:
        manifest["video_sequence_plan"] = {
            "derivation_status": "SERVER_DERIVATION_REQUIRED",
        }
    manifest_sha = hashlib.sha256(canonical_bytes(manifest)).hexdigest()
    manifest["manifest_sha256"] = manifest_sha
    return manifest, manifest_sha


class UploadHttpApiTests(unittest.TestCase):
    def _fixture(self):
        temp = tempfile.TemporaryDirectory()
        root = Path(temp.name)
        release = root / "release"
        release.mkdir()
        custody = setup_custody(root)
        bridge = QualifiedFieldPilotAuthorityBridge(
            custody,
            required_protocol_digest=PROTOCOL,
        )
        assignment_signer, _ = _signer(root, release, "assignment-key")
        receipt_signer, receipt_private = _signer(root, release, "receipt-key")
        code = "activation-code-with-at-least-24-chars"
        sessions = DeviceSessionAuthority(
            bridge=bridge,
            activation_registry_path=_activation_registry(root, code),
            state_root=root / "session-state",
            release_root=release,
        )
        uploads = UploadCustodyStore(
            root=root / "upload-state",
            bridge=bridge,
            receipt_signer=receipt_signer,
            release_root=release,
        )
        runtime = ForgeMobileAuthorityRuntime(
            bridge=bridge,
            sessions=sessions,
            assignment_signer=assignment_signer,
            uploads=uploads,
        )
        server = ForgeMobileAuthorityServer(("127.0.0.1", 0), runtime)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        conn = http.client.HTTPConnection(
            "127.0.0.1",
            server.server_address[1],
            timeout=5,
        )
        return temp, custody, uploads, receipt_private, code, server, thread, conn

    def _activate(self, conn: http.client.HTTPConnection, code: str) -> dict[str, str]:
        conn.request(
            "POST",
            "/v1/device/session",
            body=json.dumps(
                {
                    "schema": "musitu.forge.device_activation_request.v1",
                    "activation_code": code,
                    "device_label": "upload-test",
                    "protocol_digest": PROTOCOL,
                }
            ),
            headers={
                "Content-Type": "application/json",
                "X-MUSITU-Client-Protocol": PROTOCOL,
            },
        )
        response = conn.getresponse()
        body = json.loads(response.read())
        self.assertEqual(response.status, 201)
        return {
            "Authorization": f"Bearer {body['access_token']}",
            "X-MUSITU-Client-Protocol": PROTOCOL,
        }

    def test_image_upload_is_resumable_and_commit_is_idempotent(self) -> None:
        temp, _, uploads, receipt_private, code, server, thread, conn = self._fixture()
        try:
            auth = self._activate(conn, code)
            media = b"privacy-reviewed-image"
            manifest, manifest_sha = _manifest(
                media,
                kind="image",
                evidence_id="evidence-image-1",
            )
            intent = {
                "schema": "musitu.forge.custody_upload_intent.v1",
                "manifest": manifest,
                "manifest_sha256": manifest_sha,
                "chunk_size": 512 * 1024,
                "chunk_count": 1,
            }
            headers = {**auth, "Content-Type": "application/json"}
            conn.request("POST", "/v1/custody/uploads", json.dumps(intent), headers)
            response = conn.getresponse()
            session = json.loads(response.read())
            self.assertEqual(response.status, 201)
            session_id = session["session_id"]

            conn.request("GET", f"/v1/custody/uploads/{session_id}", headers=auth)
            response = conn.getresponse()
            resumed = json.loads(response.read())
            self.assertEqual(response.status, 200)
            self.assertEqual(resumed["next_chunk_index"], 0)

            chunk_headers = {
                **auth,
                "Content-Type": "application/octet-stream",
                "X-MUSITU-Chunk-SHA256": hashlib.sha256(media).hexdigest(),
            }
            conn.request(
                "PUT",
                f"/v1/custody/uploads/{session_id}/chunks/0",
                media,
                chunk_headers,
            )
            response = conn.getresponse()
            response.read()
            self.assertEqual(response.status, 204)

            conn.request(
                "PUT",
                f"/v1/custody/uploads/{session_id}/chunks/0",
                media,
                chunk_headers,
            )
            response = conn.getresponse()
            response.read()
            self.assertEqual(response.status, 204)

            commit = {
                "schema": "musitu.forge.custody_commit_request.v1",
                "evidence_id": manifest["evidence_id"],
                "asset_sha256": manifest["asset_sha256"],
                "envelope_sha256": manifest["envelope_sha256"],
                "manifest_sha256": manifest_sha,
            }
            conn.request(
                "POST",
                f"/v1/custody/uploads/{session_id}/commit",
                json.dumps(commit),
                headers,
            )
            response = conn.getresponse()
            sealed_1 = json.loads(response.read())
            self.assertEqual(response.status, 201)
            receipt_private.public_key().verify(
                base64.b64decode(sealed_1["signature"]["value_base64"]),
                canonical_bytes(sealed_1["receipt"]),
            )

            conn.request(
                "POST",
                f"/v1/custody/uploads/{session_id}/commit",
                json.dumps(commit),
                headers,
            )
            response = conn.getresponse()
            sealed_2 = json.loads(response.read())
            self.assertEqual(response.status, 201)
            self.assertEqual(sealed_1, sealed_2)

            with self.assertRaisesRegex(ValueError, "upload_session_id_invalid"):
                uploads.resume("../unsafe-session", "tech-1")
        finally:
            conn.close()
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
            temp.cleanup()

    def test_revocation_blocks_transfer_and_video_commit_is_425(self) -> None:
        temp, custody, _, _, code, server, thread, conn = self._fixture()
        try:
            auth = self._activate(conn, code)
            headers = {**auth, "Content-Type": "application/json"}
            media = b"raw-video-placeholder"
            manifest, manifest_sha = _manifest(
                media,
                kind="video",
                evidence_id="evidence-video-1",
            )
            intent = {
                "schema": "musitu.forge.custody_upload_intent.v1",
                "manifest": manifest,
                "manifest_sha256": manifest_sha,
                "chunk_size": 512 * 1024,
                "chunk_count": 1,
            }
            conn.request("POST", "/v1/custody/uploads", json.dumps(intent), headers)
            response = conn.getresponse()
            session = json.loads(response.read())
            self.assertEqual(response.status, 201)
            session_id = session["session_id"]
            chunk_headers = {
                **auth,
                "Content-Type": "application/octet-stream",
                "X-MUSITU-Chunk-SHA256": hashlib.sha256(media).hexdigest(),
            }
            conn.request(
                "PUT",
                f"/v1/custody/uploads/{session_id}/chunks/0",
                media,
                chunk_headers,
            )
            response = conn.getresponse()
            response.read()
            self.assertEqual(response.status, 204)
            commit = {
                "schema": "musitu.forge.custody_commit_request.v1",
                "evidence_id": manifest["evidence_id"],
                "asset_sha256": manifest["asset_sha256"],
                "envelope_sha256": manifest["envelope_sha256"],
                "manifest_sha256": manifest_sha,
            }
            conn.request(
                "POST",
                f"/v1/custody/uploads/{session_id}/commit",
                json.dumps(commit),
                headers,
            )
            response = conn.getresponse()
            pending = json.loads(response.read())
            self.assertEqual(response.status, 425)
            self.assertEqual(
                pending["error"],
                "video_derivation_runtime_not_qualified",
            )

            image = b"second-image"
            manifest, manifest_sha = _manifest(
                image,
                kind="image",
                evidence_id="evidence-image-revocation",
            )
            intent = {
                "schema": "musitu.forge.custody_upload_intent.v1",
                "manifest": manifest,
                "manifest_sha256": manifest_sha,
                "chunk_size": 512 * 1024,
                "chunk_count": 1,
            }
            conn.request("POST", "/v1/custody/uploads", json.dumps(intent), headers)
            response = conn.getresponse()
            session = json.loads(response.read())
            self.assertEqual(response.status, 201)

            custody.revoke_partner(
                "org-1",
                revocation_reference="rev:upload-test",
                reason="ended",
            )
            conn.request(
                "PUT",
                f"/v1/custody/uploads/{session['session_id']}/chunks/0",
                image,
                {
                    **auth,
                    "Content-Type": "application/octet-stream",
                    "X-MUSITU-Chunk-SHA256": hashlib.sha256(image).hexdigest(),
                },
            )
            response = conn.getresponse()
            response.read()
            self.assertEqual(response.status, 401)
        finally:
            conn.close()
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
            temp.cleanup()


if __name__ == "__main__":
    unittest.main()
