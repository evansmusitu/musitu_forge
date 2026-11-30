from __future__ import annotations

import socket
import threading
import unittest
from types import SimpleNamespace

from .http_api import ForgeMobileAuthorityServer

PROTOCOL = "c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de"


class HttpExpectationPolicyTests(unittest.TestCase):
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

    def test_100_continue_is_rejected_without_interim_continue(self) -> None:
        server, thread = self._server()
        try:
            raw = self._raw(
                server,
                b"POST /v1/health#bad HTTP/1.1\r\n"
                b"Host: localhost\r\n"
                b"Expect: 100-continue\r\n"
                b"Content-Length: 999999999\r\n\r\n",
            )
            self.assertNotIn(b"100 Continue", raw)
            self.assertIn(b"417 Expectation Failed", raw)
            self.assertIn(b"expectation_not_supported", raw)
            self.assertIn(b"Connection: close", raw)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_nonstandard_expectation_is_also_rejected(self) -> None:
        server, thread = self._server()
        try:
            raw = self._raw(
                server,
                b"GET /v1/health HTTP/1.1\r\n"
                b"Host: localhost\r\n"
                b"Expect: musitu-custom\r\n"
                b"Connection: close\r\n\r\n",
            )
            self.assertIn(b"417 Expectation Failed", raw)
            self.assertIn(b"expectation_not_supported", raw)
            self.assertNotIn(b"200 OK", raw)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_no_expect_health_behavior_is_preserved(self) -> None:
        server, thread = self._server()
        try:
            raw = self._raw(
                server,
                b"GET /v1/health HTTP/1.1\r\n"
                b"Host: localhost\r\nConnection: close\r\n\r\n",
            )
            self.assertIn(b"200 OK", raw)
            self.assertNotIn(b"expectation_not_supported", raw)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
