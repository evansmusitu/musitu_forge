from __future__ import annotations

import socket
import threading
import unittest
from types import SimpleNamespace

from .http_api import ForgeMobileAuthorityServer

PROTOCOL = "c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de"


class HttpAuthorityFormTests(unittest.TestCase):
    @staticmethod
    def _runtime() -> SimpleNamespace:
        return SimpleNamespace(
            bridge=SimpleNamespace(required_protocol_digest=PROTOCOL),
            sessions=SimpleNamespace(),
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

    def test_http11_missing_host_is_rejected(self) -> None:
        server, thread = self._server()
        try:
            raw = self._raw(
                server,
                b"GET /v1/health HTTP/1.1\r\nConnection: close\r\n\r\n",
            )
            self.assertIn(b"400 Bad Request", raw)
            self.assertIn(b"host_header_required", raw)
            self.assertIn(b"Connection: close", raw)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_http11_duplicate_host_is_rejected(self) -> None:
        server, thread = self._server()
        try:
            raw = self._raw(
                server,
                b"GET /v1/health HTTP/1.1\r\nHost: good.example\r\nHost: evil.example\r\n\r\n",
            )
            self.assertIn(b"400 Bad Request", raw)
            self.assertIn(b"host_header_ambiguous", raw)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_http11_empty_host_is_rejected(self) -> None:
        server, thread = self._server()
        try:
            raw = self._raw(
                server,
                b"GET /v1/health HTTP/1.1\r\nHost:   \r\n\r\n",
            )
            self.assertIn(b"400 Bad Request", raw)
            self.assertIn(b"host_header_required", raw)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_absolute_form_target_is_rejected_before_health_route(self) -> None:
        server, thread = self._server()
        try:
            raw = self._raw(
                server,
                b"GET http://evil.example/v1/health HTTP/1.1\r\n"
                b"Host: forge.mftintelligence.com\r\n\r\n",
            )
            self.assertIn(b"400 Bad Request", raw)
            self.assertIn(b"request_target_form_invalid", raw)
            self.assertNotIn(b"200 OK", raw)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_network_path_target_cannot_alias_health_route(self) -> None:
        server, thread = self._server()
        try:
            raw = self._raw(
                server,
                b"GET //evil.example/v1/health HTTP/1.1\r\nHost: good.example\r\n\r\n",
            )
            # BaseHTTPRequestHandler normalizes a leading // to a single /
            # before this handler sees the target. It must not become /v1/health.
            self.assertIn(b"401 Unauthorized", raw)
            self.assertNotIn(b"200 OK", raw)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_single_host_origin_form_health_remains_valid(self) -> None:
        server, thread = self._server()
        try:
            raw = self._raw(
                server,
                b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            self.assertIn(b"200 OK", raw)
            self.assertNotIn(b"request_target_form_invalid", raw)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
