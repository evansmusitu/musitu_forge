from __future__ import annotations

import socket
import threading
import unittest
from types import SimpleNamespace

from .http_api import ForgeMobileAuthorityServer

PROTOCOL = "c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de"


class _Sessions:
    @staticmethod
    def authenticate(token: str) -> str:
        if token != "token":
            raise PermissionError("session_token_invalid")
        return "tech-1"


class _Uploads:
    def __init__(self) -> None:
        self.resume_calls = 0

    def resume(self, upload_id: str, technician_id: str) -> dict[str, str]:
        self.resume_calls += 1
        return {
            "schema": "musitu.forge.test_upload_resume.v1",
            "upload_id": upload_id,
            "technician_id": technician_id,
        }


class HttpGetQueryPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.uploads = _Uploads()
        self.runtime = SimpleNamespace(
            bridge=SimpleNamespace(required_protocol_digest=PROTOCOL),
            sessions=_Sessions(),
            uploads=self.uploads,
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

    @staticmethod
    def _auth_headers() -> bytes:
        return (
            b"Host: localhost\r\n"
            + b"X-MUSITU-Client-Protocol: "
            + PROTOCOL.encode("ascii")
            + b"\r\nAuthorization: Bearer token\r\nConnection: close\r\n\r\n"
        )

    def test_health_rejects_query_material(self) -> None:
        server, thread = self._server()
        try:
            raw = self._raw(
                server,
                b"GET /v1/health?shadow=true HTTP/1.1\r\n"
                b"Host: localhost\r\nConnection: close\r\n\r\n",
            )
            self.assertIn(b"400 Bad Request", raw)
            self.assertIn(b"request_query_not_allowed", raw)
            self.assertNotIn(b"200 OK", raw)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_health_rejects_empty_query_delimiter(self) -> None:
        server, thread = self._server()
        try:
            raw = self._raw(
                server,
                b"GET /v1/health? HTTP/1.1\r\n"
                b"Host: localhost\r\nConnection: close\r\n\r\n",
            )
            self.assertIn(b"400 Bad Request", raw)
            self.assertIn(b"request_query_not_allowed", raw)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_upload_resume_rejects_unknown_query_key_before_read(self) -> None:
        server, thread = self._server()
        try:
            raw = self._raw(
                server,
                b"GET /v1/custody/uploads/u1?technician_id=tech-1&shadow=true HTTP/1.1\r\n"
                + self._auth_headers(),
            )
            self.assertIn(b"400 Bad Request", raw)
            self.assertIn(b"query_parameter_not_allowed", raw)
            self.assertEqual(self.uploads.resume_calls, 0)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_upload_resume_accepts_documented_query_key(self) -> None:
        server, thread = self._server()
        try:
            raw = self._raw(
                server,
                b"GET /v1/custody/uploads/u1?technician_id=tech-1 HTTP/1.1\r\n"
                + self._auth_headers(),
            )
            self.assertIn(b"200 OK", raw)
            self.assertIn(b'"upload_id":"u1"', raw)
            self.assertEqual(self.uploads.resume_calls, 1)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_health_without_query_remains_valid(self) -> None:
        server, thread = self._server()
        try:
            raw = self._raw(
                server,
                b"GET /v1/health HTTP/1.1\r\n"
                b"Host: localhost\r\nConnection: close\r\n\r\n",
            )
            self.assertIn(b"200 OK", raw)
            self.assertIn(b'"status":"READY"', raw)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
