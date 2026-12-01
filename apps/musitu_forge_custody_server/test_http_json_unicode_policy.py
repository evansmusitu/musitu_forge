from __future__ import annotations

import http.client
import threading
import unittest
from types import SimpleNamespace

from .fault_http_api import FaultAwareForgeMobileAuthorityHandler
from .http_api import ForgeMobileAuthorityServer
from .session_authority import DeviceSessionAuthority

PROTOCOL = "c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de"


class _Sessions:
    def __init__(self) -> None:
        self.activate_calls = 0

    def activate(self, *, activation_code: str, device_label: str):
        self.activate_calls += 1
        DeviceSessionAuthority.activation_digest(activation_code)
        return SimpleNamespace(
            token="t" * 40,
            technician_id="tech-unicode",
            expires_at=SimpleNamespace(
                isoformat=lambda: "2026-09-13T00:00:00+00:00"
            ),
        )


class HttpJsonUnicodePolicyTests(unittest.TestCase):
    def _server(self, *, fault_aware: bool):
        sessions = _Sessions()
        runtime = SimpleNamespace(
            bridge=SimpleNamespace(required_protocol_digest=PROTOCOL),
            sessions=sessions,
            uploads=None,
            review_projection=None,
            field_dataset_admission=None,
        )
        server = ForgeMobileAuthorityServer(
            ("127.0.0.1", 0), runtime, socket_timeout_seconds=2
        )
        if fault_aware:
            server.RequestHandlerClass = FaultAwareForgeMobileAuthorityHandler
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, thread, sessions

    @staticmethod
    def _body(activation_code_json: bytes, *, extra: bytes = b"") -> bytes:
        return (
            b'{"schema":"musitu.forge.device_activation_request.v1",'
            + f'"protocol_digest":"{PROTOCOL}",'.encode()
            + b'"activation_code":"'
            + activation_code_json
            + b'","device_label":"unicode"'
            + extra
            + b'}'
        )

    @staticmethod
    def _post(server, body: bytes):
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

    def _assert_unpaired_surrogate_rejected(self, *, fault_aware: bool) -> None:
        for escaped in (b"\\ud800", b"\\udfff"):
            with self.subTest(fault_aware=fault_aware, escaped=escaped):
                server, thread, sessions = self._server(fault_aware=fault_aware)
                body = self._body(b"abcdefghijklmnopqrstuvwx" + escaped)
                try:
                    status, raw = self._post(server, body)
                    self.assertEqual(status, 400)
                    self.assertIn(b'"error":"request_json_unicode_invalid"', raw)
                    self.assertNotIn(b"codec can't encode", raw)
                    self.assertEqual(sessions.activate_calls, 0)
                finally:
                    server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_base_handler_rejects_unpaired_surrogates(self) -> None:
        self._assert_unpaired_surrogate_rejected(fault_aware=False)

    def test_fault_handler_rejects_unpaired_surrogates(self) -> None:
        self._assert_unpaired_surrogate_rejected(fault_aware=True)

    def _assert_valid_surrogate_pair_accepted(self, *, fault_aware: bool) -> None:
        server, thread, sessions = self._server(fault_aware=fault_aware)
        body = self._body(b"abcdefghijklmnopqrstuvwx\\ud83d\\ude00")
        try:
            status, _ = self._post(server, body)
            self.assertEqual(status, 201)
            self.assertEqual(sessions.activate_calls, 1)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_base_handler_accepts_valid_surrogate_pair(self) -> None:
        self._assert_valid_surrogate_pair_accepted(fault_aware=False)

    def test_fault_handler_accepts_valid_surrogate_pair(self) -> None:
        self._assert_valid_surrogate_pair_accepted(fault_aware=True)

    def test_surrogate_in_json_key_is_rejected_before_activation(self) -> None:
        server, thread, sessions = self._server(fault_aware=False)
        body = self._body(
            b"abcdefghijklmnopqrstuvwx",
            extra=b',"bad\\ud800key":"value"',
        )
        try:
            status, raw = self._post(server, body)
            self.assertEqual(status, 400)
            self.assertIn(b'"error":"request_json_unicode_invalid"', raw)
            self.assertEqual(sessions.activate_calls, 0)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
