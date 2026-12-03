from __future__ import annotations

import http.client
import json
import threading
import unittest
from types import SimpleNamespace

from .fault_http_api import FaultAwareForgeMobileAuthorityHandler
from .http_api import ForgeMobileAuthorityServer
from .json_nesting_policy import MAX_JSON_NESTING_DEPTH

PROTOCOL = "c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de"


class _Sessions:
    def __init__(self) -> None:
        self.activate_calls = 0

    def activate(self, **_kwargs):
        self.activate_calls += 1
        return SimpleNamespace(
            token="t" * 40,
            technician_id="tech-depth",
            expires_at=SimpleNamespace(isoformat=lambda: "2026-09-13T00:00:00+00:00"),
        )

    def authenticate(self, _token: str) -> str:
        return "tech-depth"


class _FaultStore:
    def __init__(self) -> None:
        self.submit_calls = 0

    def submit(self, *, technician_id: str, body: dict):
        self.submit_calls += 1
        return {"technician_id": technician_id, "body": body}


class _Signer:
    def sign_envelope(self, payload, *, schema: str):
        return {"schema": schema, "payload": payload}


class FaultHttpJsonNestingPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sessions = _Sessions()
        self.fault_store = _FaultStore()
        self.runtime = SimpleNamespace(
            bridge=SimpleNamespace(required_protocol_digest=PROTOCOL),
            sessions=self.sessions,
            uploads=None,
            review_projection=None,
            field_dataset_admission=None,
            fault_episode_submission=self.fault_store,
            field_dataset_signer=_Signer(),
        )

    def _server(self):
        server = ForgeMobileAuthorityServer(
            ("127.0.0.1", 0), self.runtime, socket_timeout_seconds=2
        )
        server.RequestHandlerClass = FaultAwareForgeMobileAuthorityHandler
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, thread

    @staticmethod
    def _post(server, path: str, body: bytes, *, auth: bool = False):
        headers = {
            "Content-Type": "application/json",
            "X-MUSITU-Client-Protocol": PROTOCOL,
            "Content-Length": str(len(body)),
        }
        if auth:
            headers["Authorization"] = "Bearer token"
        conn = http.client.HTTPConnection(
            "127.0.0.1", server.server_address[1], timeout=3
        )
        try:
            conn.request("POST", path, body=body, headers=headers)
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    @staticmethod
    def _activation(extra: bytes) -> bytes:
        return (
            b'{"schema":"musitu.forge.device_activation_request.v1",'
            + f'"protocol_digest":"{PROTOCOL}",'.encode()
            + b'"activation_code":"code-abcdefghijklmnopqrstuvwxyz",'
            + b'"device_label":"depth","extra":'
            + extra
            + b'}'
        )

    def test_canonical_activation_rejects_deep_json_before_activation(self) -> None:
        server, thread = self._server()
        nested = b"[" * 10000 + b"0" + b"]" * 10000
        body = self._activation(nested)
        self.assertLess(len(body), 32768)
        try:
            status, raw = self._post(server, "/v1/device/session", body)
            self.assertEqual(status, 400)
            self.assertIn(b"request_json_nesting_too_deep", raw)
            self.assertEqual(self.sessions.activate_calls, 0)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_canonical_fault_submission_rejects_deep_json(self) -> None:
        server, thread = self._server()
        nested = b"[" * 10000 + b"0" + b"]" * 10000
        body = b'{"evidence":' + nested + b'}'
        try:
            status, raw = self._post(
                server, "/v1/field/fault-episodes", body, auth=True
            )
            self.assertEqual(status, 400)
            self.assertIn(b"request_json_nesting_too_deep", raw)
            self.assertEqual(self.fault_store.submit_calls, 0)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_limit_boundary_and_string_brackets_are_preserved(self) -> None:
        server, thread = self._server()
        # Top-level activation object consumes one level.
        nested_depth = MAX_JSON_NESTING_DEPTH - 1
        nested = b"[" * nested_depth + b"0" + b"]" * nested_depth
        try:
            status, _ = self._post(server, "/v1/device/session", self._activation(nested))
            self.assertEqual(status, 201)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

        server, thread = self._server()
        extra = json.dumps("[" * 200 + '\\"' + "]" * 200).encode()
        try:
            status, _ = self._post(server, "/v1/device/session", self._activation(extra))
            self.assertEqual(status, 201)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
