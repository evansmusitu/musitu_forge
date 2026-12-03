from __future__ import annotations

import http.client
import socket
import threading
import unittest
from types import SimpleNamespace

from .http_api import ForgeMobileAuthorityServer

PROTOCOL = "c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de"


class _RejectingSessions:
    def authenticate(self, _token: str) -> str:
        raise PermissionError("bearer_session_unknown")


class HttpErrorConnectionPolicyTests(unittest.TestCase):
    @staticmethod
    def _runtime() -> SimpleNamespace:
        return SimpleNamespace(
            bridge=SimpleNamespace(required_protocol_digest=PROTOCOL),
            sessions=_RejectingSessions(),
            uploads=None,
            review_projection=None,
            field_dataset_admission=None,
        )

    def _server(self):
        server = ForgeMobileAuthorityServer(
            ("127.0.0.1", 0),
            self._runtime(),  # type: ignore[arg-type]
            socket_timeout_seconds=2,
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, thread

    def test_error_response_explicitly_closes_http11_connection(self) -> None:
        server, thread = self._server()
        conn = http.client.HTTPConnection(
            "127.0.0.1",
            server.server_address[1],
            timeout=3,
        )
        try:
            conn.request(
                "POST",
                "/v1/device/session/revoke",
                headers={
                    "Authorization": "Bearer invalid-session-token-abcdefghijklmnopqrstuvwxyz",
                    "X-MUSITU-Client-Protocol": "0" * 64,
                },
            )
            response = conn.getresponse()
            response.read()
            self.assertEqual(response.status, 400)
            self.assertEqual(response.getheader("Connection"), "close")
        finally:
            conn.close()
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_unread_error_body_cannot_be_reinterpreted_as_pipelined_request(self) -> None:
        server, thread = self._server()
        hostile_body = b"GET /v1/health HTTP/1.1\r\nHost: injected\r\n\r\n"
        pipelined = b"GET /v1/health HTTP/1.1\r\nHost: real\r\n\r\n"
        request = (
            b"POST /v1/custody/uploads HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            + f"Content-Length: {len(hostile_body)}\r\n".encode("ascii")
            + b"Authorization: Bearer invalid-session-token-abcdefghijklmnopqrstuvwxyz\r\n"
            + f"X-MUSITU-Client-Protocol: {PROTOCOL}\r\n".encode("ascii")
            + b"Connection: keep-alive\r\n\r\n"
            + hostile_body
            + pipelined
        )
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
            raw = b"".join(chunks)
            self.assertIn(b"HTTP/1.1 401 Unauthorized", raw)
            self.assertIn(b"Connection: close", raw)
            self.assertEqual(raw.count(b"HTTP/1.1 "), 1)
            self.assertNotIn(b"200 OK", raw)
        finally:
            sock.close()
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_successful_health_response_keeps_normal_http11_policy(self) -> None:
        server, thread = self._server()
        conn = http.client.HTTPConnection(
            "127.0.0.1",
            server.server_address[1],
            timeout=3,
        )
        try:
            conn.request("GET", "/v1/health")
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
