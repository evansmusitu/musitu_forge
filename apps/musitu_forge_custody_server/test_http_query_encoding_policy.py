from __future__ import annotations

import socket
import threading
import unittest
from types import SimpleNamespace

from .http_api import ForgeMobileAuthorityHandler, ForgeMobileAuthorityServer

PROTOCOL = "c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de"


class _Sessions:
    def __init__(self) -> None:
        self.authenticate_calls = 0

    def authenticate(self, token: str) -> str:
        self.authenticate_calls += 1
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


class HttpQueryEncodingPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sessions = _Sessions()
        self.uploads = _Uploads()
        self.runtime = SimpleNamespace(
            bridge=SimpleNamespace(required_protocol_digest=PROTOCOL),
            sessions=self.sessions,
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
    def _raw(server, target: bytes) -> bytes:
        request = (
            b"GET " + target + b" HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"X-MUSITU-Client-Protocol: " + PROTOCOL.encode("ascii") + b"\r\n"
            b"Authorization: Bearer token\r\n"
            b"Connection: close\r\n\r\n"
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
            return b"".join(chunks)
        finally:
            sock.close()

    def _assert_rejected_before_auth(self, target: bytes, error: bytes) -> None:
        server, thread = self._server()
        try:
            raw = self._raw(server, target)
            self.assertIn(b"400 Bad Request", raw)
            self.assertIn(error, raw)
            self.assertEqual(self.sessions.authenticate_calls, 0)
            self.assertEqual(self.uploads.resume_calls, 0)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_malformed_percent_escape_rejected_before_authentication(self) -> None:
        self._assert_rejected_before_auth(
            b"/v1/custody/uploads/u1?technician_id=tech%ZZ1",
            b"query_percent_encoding_invalid",
        )

    def test_invalid_utf8_percent_bytes_rejected_before_authentication(self) -> None:
        self._assert_rejected_before_auth(
            b"/v1/custody/uploads/u1?technician_id=tech%FF1",
            b"query_utf8_invalid",
        )

    def test_raw_non_ascii_query_rejected_before_authentication(self) -> None:
        self._assert_rejected_before_auth(
            b"/v1/custody/uploads/u1?technician_id=tech\xff1",
            b"query_ascii_required",
        )

    def test_canonical_query_behavior_is_preserved(self) -> None:
        server, thread = self._server()
        try:
            raw = self._raw(
                server,
                b"/v1/custody/uploads/u1?technician_id=tech-1",
            )
            self.assertIn(b"200 OK", raw)
            self.assertEqual(self.sessions.authenticate_calls, 1)
            self.assertEqual(self.uploads.resume_calls, 1)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_valid_percent_encoded_utf8_remains_decodable(self) -> None:
        self.assertEqual(
            ForgeMobileAuthorityHandler._parse_query("episode_id=%E2%9C%93"),
            {"episode_id": ["✓"]},
        )


if __name__ == "__main__":
    unittest.main()
