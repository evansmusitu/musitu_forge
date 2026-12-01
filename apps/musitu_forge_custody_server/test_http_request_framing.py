from __future__ import annotations

import http.client
import json
import socket
import threading
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from .fault_http_api import FaultAwareForgeMobileAuthorityHandler
from .http_api import ForgeMobileAuthorityServer

PROTOCOL = "c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de"


class _Sessions:
    def __init__(self) -> None:
        self.activate_calls = 0
        self.revoke_calls = 0

    def authenticate(self, _token: str) -> str:
        return "tech-framing"

    def identify_for_authority_status(self, _token: str) -> str:
        return "tech-framing"

    def activate(self, *, activation_code: str, device_label: str):
        self.activate_calls += 1
        return SimpleNamespace(
            token="issued-test-token-abcdefghijklmnopqrstuvwxyz0123456789",
            technician_id="tech-framing",
            expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
        )

    def revoke_session(self, _token: str, *, reason: str):
        self.revoke_calls += 1
        return "tech-framing"


class HttpRequestFramingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sessions = _Sessions()
        self.runtime = SimpleNamespace(
            bridge=SimpleNamespace(required_protocol_digest=PROTOCOL),
            sessions=self.sessions,
            uploads=None,
            review_projection=None,
            field_dataset_admission=None,
            fault_episode_submission=None,
        )

    def _server(self, *, fault_handler: bool = False):
        server = ForgeMobileAuthorityServer(
            ("127.0.0.1", 0),
            self.runtime,  # type: ignore[arg-type]
            socket_timeout_seconds=2,
        )
        if fault_handler:
            server.RequestHandlerClass = FaultAwareForgeMobileAuthorityHandler
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, thread

    @staticmethod
    def _raw(server, request: bytes) -> bytes:
        sock = socket.create_connection(server.server_address, timeout=3)
        sock.settimeout(3)
        try:
            sock.sendall(request)
            chunks: list[bytes] = []
            while True:
                chunk = sock.recv(8192)
                if not chunk:
                    break
                chunks.append(chunk)
            return b"".join(chunks)
        finally:
            sock.close()

    def test_get_rejects_body_and_cannot_reinterpret_it_as_next_request(self) -> None:
        server, thread = self._server()
        hidden = b"GET /v1/health HTTP/1.1\r\nHost: injected\r\n\r\n"
        request = (
            b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\n"
            + f"Content-Length: {len(hidden)}\r\n".encode("ascii")
            + b"Connection: keep-alive\r\n\r\n"
            + hidden
        )
        try:
            raw = self._raw(server, request)
            self.assertIn(b"HTTP/1.1 400 Bad Request", raw)
            self.assertIn(b"request_body_not_allowed", raw)
            self.assertIn(b"Connection: close", raw)
            self.assertEqual(raw.count(b"HTTP/1.1 "), 1)
            self.assertNotIn(b"200 OK", raw)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_transfer_encoding_is_rejected_even_with_content_length(self) -> None:
        server, thread = self._server()
        body = json.dumps(
            {
                "schema": "musitu.forge.device_activation_request.v1",
                "protocol_digest": PROTOCOL,
                "activation_code": "activation-code-aaaaaaaaaaaaaaaaaaaaaaaa",
                "device_label": "framing-test",
            }
        ).encode("utf-8")
        request = (
            b"POST /v1/device/session HTTP/1.1\r\nHost: localhost\r\n"
            + f"X-MUSITU-Client-Protocol: {PROTOCOL}\r\n".encode("ascii")
            + b"Transfer-Encoding: chunked\r\n"
            + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
            + body
        )
        try:
            raw = self._raw(server, request)
            self.assertIn(b"HTTP/1.1 400 Bad Request", raw)
            self.assertIn(b"transfer_encoding_not_supported", raw)
            self.assertEqual(self.sessions.activate_calls, 0)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_duplicate_content_length_is_rejected_before_body_use(self) -> None:
        server, thread = self._server()
        body = b"{}"
        request = (
            b"POST /v1/device/session HTTP/1.1\r\nHost: localhost\r\n"
            + f"X-MUSITU-Client-Protocol: {PROTOCOL}\r\n".encode("ascii")
            + b"Content-Length: 2\r\nContent-Length: 2\r\n\r\n"
            + body
        )
        try:
            raw = self._raw(server, request)
            self.assertIn(b"HTTP/1.1 400 Bad Request", raw)
            self.assertIn(b"content_length_ambiguous", raw)
            self.assertEqual(self.sessions.activate_calls, 0)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_noncanonical_content_length_is_rejected(self) -> None:
        server, thread = self._server()
        request = (
            b"POST /v1/device/session HTTP/1.1\r\nHost: localhost\r\n"
            + f"X-MUSITU-Client-Protocol: {PROTOCOL}\r\n".encode("ascii")
            + b"Content-Length: 02\r\n\r\n{}"
        )
        try:
            raw = self._raw(server, request)
            self.assertIn(b"HTTP/1.1 400 Bad Request", raw)
            self.assertIn(b"content_length_invalid", raw)
            self.assertEqual(self.sessions.activate_calls, 0)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_revoke_and_cors_preflight_require_zero_body(self) -> None:
        server, thread = self._server()
        revoke = (
            b"POST /v1/device/session/revoke HTTP/1.1\r\nHost: localhost\r\n"
            + f"X-MUSITU-Client-Protocol: {PROTOCOL}\r\n".encode("ascii")
            + b"Authorization: Bearer valid-test-token-abcdefghijklmnopqrstuvwxyz\r\n"
            + b"Content-Length: 1\r\n\r\nx"
        )
        try:
            raw = self._raw(server, revoke)
            self.assertIn(b"HTTP/1.1 400 Bad Request", raw)
            self.assertIn(b"request_body_not_allowed", raw)
            self.assertEqual(self.sessions.revoke_calls, 0)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

        server, thread = self._server(fault_handler=True)
        options = (
            b"OPTIONS /v1/field/assignments HTTP/1.1\r\nHost: localhost\r\n"
            b"Origin: https://mftintelligence.com\r\n"
            b"Access-Control-Request-Method: GET\r\n"
            b"Content-Length: 1\r\n\r\nx"
        )
        try:
            raw = self._raw(server, options)
            self.assertIn(b"HTTP/1.1 400 Bad Request", raw)
            self.assertIn(b"request_body_not_allowed", raw)
            self.assertIn(b"Connection: close", raw)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_canonical_activation_body_and_zero_length_get_remain_valid(self) -> None:
        server, thread = self._server()
        body = json.dumps(
            {
                "schema": "musitu.forge.device_activation_request.v1",
                "protocol_digest": PROTOCOL,
                "activation_code": "activation-code-aaaaaaaaaaaaaaaaaaaaaaaa",
                "device_label": "framing-test",
            }
        ).encode("utf-8")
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
                },
            )
            response = conn.getresponse()
            response.read()
            self.assertEqual(response.status, 201)
            self.assertEqual(self.sessions.activate_calls, 1)

            conn.request("GET", "/v1/health", headers={"Content-Length": "0"})
            response = conn.getresponse()
            response.read()
            self.assertEqual(response.status, 200)
            self.assertIsNone(response.getheader("Connection"))
        finally:
            conn.close()
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
