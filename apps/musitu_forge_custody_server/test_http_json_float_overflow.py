from __future__ import annotations

import http.client
import threading
import unittest
from types import SimpleNamespace

from .fault_http_api import FaultAwareForgeMobileAuthorityHandler
from .http_api import ForgeMobileAuthorityServer

PROTOCOL = "c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de"


class _Sessions:
    def __init__(self) -> None:
        self.activate_calls = 0

    def activate(self, *, activation_code: str, device_label: str):
        self.activate_calls += 1
        return SimpleNamespace(
            token="issued-token-abcdefghijklmnopqrstuvwxyz0123456789",
            technician_id="tech-json-overflow",
            expires_at=SimpleNamespace(isoformat=lambda: "2026-09-13T01:00:00+00:00"),
        )

    def authenticate(self, _token: str) -> str:
        return "tech-json-overflow"


class _FaultStore:
    def __init__(self) -> None:
        self.submit_calls = 0

    def submit(self, *, technician_id: str, body: dict):
        self.submit_calls += 1
        return {"technician_id": technician_id, "body": body}


class _Signer:
    def sign_envelope(self, payload, *, schema: str):
        return {"schema": schema, "payload": payload}


class HttpJsonFloatOverflowTests(unittest.TestCase):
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

    def _server(self, *, fault: bool = False):
        server = ForgeMobileAuthorityServer(
            ("127.0.0.1", 0), self.runtime, socket_timeout_seconds=2
        )
        if fault:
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
            headers["Authorization"] = "Bearer token-abcdefghijklmnopqrstuvwxyz"
        conn = http.client.HTTPConnection(
            "127.0.0.1", server.server_address[1], timeout=3
        )
        try:
            conn.request("POST", path, body=body, headers=headers)
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    def test_base_handler_rejects_float_overflow_before_activation(self) -> None:
        for number in (b"1e400", b"-1e400"):
            with self.subTest(number=number):
                server, thread = self._server()
                body = (
                    b'{"schema":"musitu.forge.device_activation_request.v1",'
                    + f'"protocol_digest":"{PROTOCOL}",'.encode()
                    + b'"activation_code":"code-abcdefghijklmnopqrstuvwxyz",'
                    + b'"device_label":"canonical","extra":'
                    + number
                    + b'}'
                )
                try:
                    status, raw = self._post(server, "/v1/device/session", body)
                    self.assertEqual(status, 400)
                    self.assertIn(b"request_json_nonfinite_number", raw)
                    self.assertEqual(self.sessions.activate_calls, 0)
                finally:
                    server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_fault_handler_rejects_float_overflow_before_submission(self) -> None:
        server, thread = self._server(fault=True)
        body = b'{"evidence":{"score":1e400}}'
        try:
            status, raw = self._post(
                server, "/v1/field/fault-episodes", body, auth=True
            )
            self.assertEqual(status, 400)
            self.assertIn(b"request_json_nonfinite_number", raw)
            self.assertEqual(self.fault_store.submit_calls, 0)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_finite_exponents_remain_accepted(self) -> None:
        server, thread = self._server(fault=True)
        body = b'{"evidence":{"score":1.25e2}}'
        try:
            status, _ = self._post(
                server, "/v1/field/fault-episodes", body, auth=True
            )
            self.assertEqual(status, 201)
            self.assertEqual(self.fault_store.submit_calls, 1)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
