from __future__ import annotations

import socket
import threading
import unittest
from types import SimpleNamespace

from .http_api import ForgeMobileAuthorityServer

PROTOCOL = "c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de"


class HttpMethodPolicyTests(unittest.TestCase):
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

    def _assert_security_headers(self, raw: bytes) -> None:
        self.assertIn(b"Cache-Control: no-store\r\n", raw)
        self.assertIn(b"X-Content-Type-Options: nosniff\r\n", raw)
        self.assertIn(b"Referrer-Policy: no-referrer\r\n", raw)
        self.assertIn(b"Connection: close\r\n", raw)
        self.assertIn(b"Content-Type: application/json; charset=utf-8\r\n", raw)
        self.assertNotIn(b"text/html", raw)
        self.assertNotIn(b"<!DOCTYPE HTML>", raw)

    def test_recognized_unsupported_methods_are_json_405_with_allow(self) -> None:
        server, thread = self._server()
        try:
            for method in (b"DELETE", b"PATCH", b"OPTIONS", b"CONNECT", b"TRACE"):
                with self.subTest(method=method):
                    raw = self._raw(
                        server,
                        method
                        + b" /v1/health HTTP/1.1\r\n"
                        + b"Host: localhost\r\nConnection: close\r\n\r\n",
                    )
                    self.assertIn(b"HTTP/1.1 405 Method Not Allowed\r\n", raw)
                    self.assertIn(b"Allow: GET, POST, PUT\r\n", raw)
                    self.assertIn(b'"error":"method_not_allowed"', raw)
                    self.assertIn(b'"schema":"musitu.forge.api_error.v1"', raw)
                    self._assert_security_headers(raw)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_head_is_405_with_error_representation_headers_and_no_body(self) -> None:
        server, thread = self._server()
        try:
            raw = self._raw(
                server,
                b"HEAD /v1/health HTTP/1.1\r\n"
                b"Host: localhost\r\nConnection: close\r\n\r\n",
            )
            head, body = raw.split(b"\r\n\r\n", 1)
            self.assertIn(b"HTTP/1.1 405 Method Not Allowed", head)
            self.assertIn(b"Allow: GET, POST, PUT", head)
            self.assertIn(b"Content-Type: application/json; charset=utf-8", head)
            self.assertIn(b"Cache-Control: no-store", head)
            self.assertIn(b"X-Content-Type-Options: nosniff", head)
            self.assertIn(b"Referrer-Policy: no-referrer", head)
            self.assertIn(b"Connection: close", head)
            self.assertRegex(head, rb"Content-Length: [1-9][0-9]*")
            self.assertEqual(body, b"")
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_unknown_extension_method_is_json_501_not_stock_html(self) -> None:
        server, thread = self._server()
        try:
            raw = self._raw(
                server,
                b"FROB /v1/health HTTP/1.1\r\n"
                b"Host: localhost\r\nConnection: close\r\n\r\n",
            )
            self.assertIn(b"HTTP/1.1 501 Not Implemented\r\n", raw)
            self.assertIn(b'"error":"method_not_implemented"', raw)
            self.assertNotIn(b"Allow: ", raw)
            self._assert_security_headers(raw)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_disallowed_method_with_body_closes_before_pipeline_reuse(self) -> None:
        server, thread = self._server()
        try:
            raw = self._raw(
                server,
                b"DELETE /v1/health HTTP/1.1\r\n"
                b"Host: localhost\r\nContent-Length: 4\r\n\r\n"
                b"JUNK"
                b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            self.assertEqual(raw.count(b"HTTP/1.1 "), 1)
            self.assertIn(b"HTTP/1.1 405 Method Not Allowed", raw)
            self.assertNotIn(b"HTTP/1.1 200 OK", raw)
            self.assertIn(b"Connection: close\r\n", raw)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_supported_get_remains_unchanged(self) -> None:
        server, thread = self._server()
        try:
            raw = self._raw(
                server,
                b"GET /v1/health HTTP/1.1\r\n"
                b"Host: localhost\r\nConnection: close\r\n\r\n",
            )
            self.assertIn(b"HTTP/1.1 200 OK\r\n", raw)
            self.assertIn(b'"status":"READY"', raw)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
