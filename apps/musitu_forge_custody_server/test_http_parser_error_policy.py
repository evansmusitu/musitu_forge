from __future__ import annotations

import socket
import threading
import unittest
from types import SimpleNamespace

from .http_api import ForgeMobileAuthorityServer

PROTOCOL = "c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de"


class HttpParserErrorPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.runtime = SimpleNamespace(
            bridge=SimpleNamespace(required_protocol_digest=PROTOCOL),
            sessions=SimpleNamespace(),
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

    def _assert_json_error(self, raw: bytes, status: bytes, error: bytes) -> None:
        status_code = status.split(b" ", 1)[0]
        self.assertIn(b"HTTP/1.1 " + status_code + b" ", raw)
        self.assertIn(b"Content-Type: application/json; charset=utf-8\r\n", raw)
        self.assertIn(b"Cache-Control: no-store\r\n", raw)
        self.assertIn(b"X-Content-Type-Options: nosniff\r\n", raw)
        self.assertIn(b"Referrer-Policy: no-referrer\r\n", raw)
        self.assertIn(b"Connection: close\r\n", raw)
        self.assertIn(b'"schema":"musitu.forge.api_error.v1"', raw)
        self.assertIn(b'"error":"' + error + b'"', raw)
        self.assertNotIn(b"text/html", raw)
        self.assertNotIn(b"<!DOCTYPE HTML>", raw)

    def test_http09_is_rejected_with_json_505(self) -> None:
        server, thread = self._server()
        try:
            raw = self._raw(server, b"GET /v1/health\r\n\r\n")
            self._assert_json_error(
                raw,
                b"505 HTTP Version Not Supported",
                b"http_version_not_supported",
            )
            self.assertNotIn(b'"status":"READY"', raw)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_malformed_request_version_is_json_400(self) -> None:
        server, thread = self._server()
        try:
            raw = self._raw(
                server,
                b"GET /v1/health HTTP/nope\r\nHost: localhost\r\n\r\n",
            )
            self._assert_json_error(
                raw,
                b"400 Bad Request",
                b"http_request_invalid",
            )
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_unsupported_http_version_is_json_505(self) -> None:
        server, thread = self._server()
        try:
            raw = self._raw(
                server,
                b"GET /v1/health HTTP/9.9\r\nHost: localhost\r\n\r\n",
            )
            self._assert_json_error(
                raw,
                b"505 HTTP Version Not Supported",
                b"http_version_not_supported",
            )
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_request_target_too_long_is_json_414(self) -> None:
        server, thread = self._server()
        try:
            raw = self._raw(
                server,
                b"GET /" + b"a" * 65540 + b" HTTP/1.1\r\nHost: localhost\r\n\r\n",
            )
            self._assert_json_error(
                raw,
                b"414 URI Too Long",
                b"request_target_too_long",
            )
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_header_line_too_long_is_json_431(self) -> None:
        server, thread = self._server()
        try:
            raw = self._raw(
                server,
                b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\nX-Fill: "
                + b"a" * 65540
                + b"\r\n\r\n",
            )
            self._assert_json_error(
                raw,
                b"431 Request Header Fields Too Large",
                b"request_headers_too_large",
            )
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_too_many_headers_is_json_431(self) -> None:
        server, thread = self._server()
        try:
            headers = b"".join(
                f"X-{index}: a\r\n".encode("ascii") for index in range(110)
            )
            raw = self._raw(
                server,
                b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\n"
                + headers
                + b"\r\n",
            )
            self._assert_json_error(
                raw,
                b"431 Request Header Fields Too Large",
                b"request_headers_too_large",
            )
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
