from __future__ import annotations

import http.client
import threading
import unittest
from types import SimpleNamespace

from .http_api import ForgeMobileAuthorityServer

PROTOCOL = "c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de"


class _Sessions:
    def __init__(self) -> None:
        self.activate_calls = 0
        self.labels: list[str] = []

    def activate(self, *, activation_code: str, device_label: str):
        self.activate_calls += 1
        self.labels.append(device_label)
        return SimpleNamespace(
            token="issued-token-abcdefghijklmnopqrstuvwxyz0123456789",
            technician_id="tech-json-base",
            expires_at=SimpleNamespace(isoformat=lambda: "2026-09-13T00:00:00+00:00"),
        )


class HttpJsonPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sessions = _Sessions()
        self.runtime = SimpleNamespace(
            bridge=SimpleNamespace(required_protocol_digest=PROTOCOL),
            sessions=self.sessions,
            uploads=None,
            review_projection=None,
            field_dataset_admission=None,
        )

    def _server(self):
        server = ForgeMobileAuthorityServer(
            ("127.0.0.1", 0), self.runtime, socket_timeout_seconds=2
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, thread

    @staticmethod
    def _activation_body(extra: bytes) -> bytes:
        return (
            b'{"schema":"musitu.forge.device_activation_request.v1",'
            + f'"protocol_digest":"{PROTOCOL}",'.encode()
            + b'"activation_code":"code-abcdefghijklmnopqrstuvwxyz",'
            + extra
            + b'}'
        )

    def _post(self, server, body: bytes):
        conn = http.client.HTTPConnection(
            "127.0.0.1", server.server_address[1], timeout=3
        )
        try:
            conn.request(
                "POST",
                "/v1/device/session",
                body=body,
                headers={
                    "Content-Type": "application/json",
                    "X-MUSITU-Client-Protocol": PROTOCOL,
                    "Content-Length": str(len(body)),
                },
            )
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    def test_duplicate_activation_key_is_rejected_before_activation(self) -> None:
        server, thread = self._server()
        body = self._activation_body(
            b'"device_label":"first","device_label":"second"'
        )
        try:
            status, raw = self._post(server, body)
            self.assertEqual(status, 400)
            self.assertIn(b"request_json_duplicate_key", raw)
            self.assertEqual(self.sessions.activate_calls, 0)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_nested_duplicate_key_is_rejected_before_activation(self) -> None:
        server, thread = self._server()
        body = self._activation_body(
            b'"device_label":"canonical","extra":{"id":"a","id":"b"}'
        )
        try:
            status, raw = self._post(server, body)
            self.assertEqual(status, 400)
            self.assertIn(b"request_json_duplicate_key", raw)
            self.assertEqual(self.sessions.activate_calls, 0)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_nonfinite_json_constants_are_rejected_before_activation(self) -> None:
        for constant in (b"NaN", b"Infinity", b"-Infinity"):
            with self.subTest(constant=constant):
                server, thread = self._server()
                body = self._activation_body(b'"device_label":' + constant)
                try:
                    status, raw = self._post(server, body)
                    self.assertEqual(status, 400)
                    self.assertIn(b"request_json_nonfinite_number", raw)
                    self.assertEqual(self.sessions.activate_calls, 0)
                finally:
                    server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_integer_parser_limit_is_normalized_without_runtime_error_leak(self) -> None:
        server, thread = self._server()
        body = self._activation_body(
            b'"device_label":"canonical","extra":' + (b"9" * 5000)
        )
        try:
            status, raw = self._post(server, body)
            self.assertEqual(status, 400)
            self.assertIn(b"request_json_invalid", raw)
            self.assertNotIn(b"Exceeds the limit", raw)
            self.assertNotIn(b"sys.set_int_max_str_digits", raw)
            self.assertEqual(self.sessions.activate_calls, 0)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_canonical_activation_json_is_preserved(self) -> None:
        server, thread = self._server()
        body = self._activation_body(b'"device_label":"canonical"')
        try:
            status, _ = self._post(server, body)
            self.assertEqual(status, 201)
            self.assertEqual(self.sessions.activate_calls, 1)
            self.assertEqual(self.sessions.labels, ["canonical"])
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
