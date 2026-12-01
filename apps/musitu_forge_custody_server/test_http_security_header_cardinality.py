from __future__ import annotations

import socket
import threading
import unittest
from types import SimpleNamespace

from .fault_http_api import FaultAwareForgeMobileAuthorityHandler
from .http_api import ForgeMobileAuthorityServer

PROTOCOL = "c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de"


class _Sessions:
    def __init__(self) -> None:
        self.authenticate_calls = 0
        self.activate_calls = 0

    def authenticate(self, _token: str) -> str:
        self.authenticate_calls += 1
        return "tech-cardinality"

    def identify_for_authority_status(self, _token: str) -> str:
        return "tech-cardinality"

    def activate(self, **_kwargs):
        self.activate_calls += 1
        raise AssertionError("activation_should_not_run")


class _Uploads:
    def __init__(self) -> None:
        self.put_calls = 0

    def put_chunk(self, *_args, **_kwargs) -> None:
        self.put_calls += 1


class HttpSecurityHeaderCardinalityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sessions = _Sessions()
        self.uploads = _Uploads()
        self.runtime = SimpleNamespace(
            bridge=SimpleNamespace(required_protocol_digest=PROTOCOL),
            sessions=self.sessions,
            uploads=self.uploads,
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

    def test_duplicate_protocol_header_is_rejected_before_activation(self) -> None:
        body = b"{}"
        server, thread = self._server()
        request = (
            b"POST /v1/device/session HTTP/1.1\r\nHost: localhost\r\n"
            + f"X-MUSITU-Client-Protocol: {PROTOCOL}\r\n".encode()
            + f"X-MUSITU-Client-Protocol: {PROTOCOL}\r\n".encode()
            + b"Content-Length: 2\r\n\r\n"
            + body
        )
        try:
            raw = self._raw(server, request)
            self.assertIn(b"400 Bad Request", raw)
            self.assertIn(b"x_musitu_client_protocol_header_ambiguous", raw)
            self.assertEqual(self.sessions.activate_calls, 0)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_duplicate_authorization_is_rejected_before_authentication(self) -> None:
        server, thread = self._server()
        request = (
            b"GET /v1/field/assignments HTTP/1.1\r\nHost: localhost\r\n"
            + f"X-MUSITU-Client-Protocol: {PROTOCOL}\r\n".encode()
            + b"Authorization: Bearer token-a-abcdefghijklmnopqrstuvwxyz\r\n"
            + b"Authorization: Bearer token-b-abcdefghijklmnopqrstuvwxyz\r\n\r\n"
        )
        try:
            raw = self._raw(server, request)
            self.assertIn(b"400 Bad Request", raw)
            self.assertIn(b"authorization_header_ambiguous", raw)
            self.assertEqual(self.sessions.authenticate_calls, 0)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_duplicate_chunk_integrity_header_is_rejected_before_upload(self) -> None:
        server, thread = self._server()
        request = (
            b"PUT /v1/custody/uploads/session-1/chunks/0 HTTP/1.1\r\nHost: localhost\r\n"
            + f"X-MUSITU-Client-Protocol: {PROTOCOL}\r\n".encode()
            + b"Authorization: Bearer token-a-abcdefghijklmnopqrstuvwxyz\r\n"
            + b"X-MUSITU-Chunk-SHA256: " + b"a" * 64 + b"\r\n"
            + b"X-MUSITU-Chunk-SHA256: " + b"b" * 64 + b"\r\n"
            + b"Content-Length: 1\r\n\r\nx"
        )
        try:
            raw = self._raw(server, request)
            self.assertIn(b"400 Bad Request", raw)
            self.assertIn(b"x_musitu_chunk_sha256_header_ambiguous", raw)
            self.assertEqual(self.uploads.put_calls, 0)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_duplicate_origin_never_echoes_allowed_origin(self) -> None:
        server, thread = self._server(fault_handler=True)
        request = (
            b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\n"
            b"Origin: https://mftintelligence.com\r\n"
            b"Origin: https://evil.example\r\n\r\n"
        )
        try:
            raw = self._raw(server, request)
            self.assertIn(b"400 Bad Request", raw)
            self.assertIn(b"origin_header_ambiguous", raw)
            self.assertNotIn(b"Access-Control-Allow-Origin", raw)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_duplicate_preflight_method_is_rejected(self) -> None:
        server, thread = self._server(fault_handler=True)
        request = (
            b"OPTIONS /v1/field/assignments HTTP/1.1\r\nHost: localhost\r\n"
            b"Origin: https://mftintelligence.com\r\n"
            b"Access-Control-Request-Method: GET\r\n"
            b"Access-Control-Request-Method: POST\r\n\r\n"
        )
        try:
            raw = self._raw(server, request)
            self.assertIn(b"400 Bad Request", raw)
            self.assertIn(b"access_control_request_method_header_ambiguous", raw)
            self.assertNotIn(b"Access-Control-Allow-Methods", raw)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
