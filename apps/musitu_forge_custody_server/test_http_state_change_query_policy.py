from __future__ import annotations

import http.client
import socket
import threading
import unittest
from types import SimpleNamespace

from .http_api import ForgeMobileAuthorityServer

PROTOCOL = "c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de"


class _Sessions:
    def __init__(self) -> None:
        self.activate_calls = 0

    def activate(self, *, activation_code: str, device_label: str):
        self.activate_calls += 1
        return SimpleNamespace(
            token="issued-token",
            technician_id="tech-1",
            expires_at=SimpleNamespace(isoformat=lambda: "2026-09-13T00:00:00+00:00"),
        )

    @staticmethod
    def authenticate(token: str) -> str:
        if token != "token":
            raise PermissionError("session_token_invalid")
        return "tech-1"


class _Uploads:
    def __init__(self) -> None:
        self.resume_calls = 0
        self.chunk_calls = 0

    def resume(self, upload_id: str, technician_id: str) -> dict[str, str]:
        self.resume_calls += 1
        return {
            "schema": "musitu.forge.test_upload_resume.v1",
            "upload_id": upload_id,
            "technician_id": technician_id,
        }

    def put_chunk(self, *_args, **_kwargs) -> None:
        self.chunk_calls += 1


class HttpStateChangeQueryPolicyTests(unittest.TestCase):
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
    def _activation_body() -> bytes:
        return (
            b'{"schema":"musitu.forge.device_activation_request.v1",'
            + f'"protocol_digest":"{PROTOCOL}",'.encode()
            + b'"activation_code":"code","device_label":"phone"}'
        )

    def _post_activation(self, server, target: str):
        body = self._activation_body()
        conn = http.client.HTTPConnection(
            "127.0.0.1", server.server_address[1], timeout=3
        )
        try:
            conn.request(
                "POST",
                target,
                body=body,
                headers={
                    "Content-Type": "application/json",
                    "X-MUSITU-Client-Protocol": PROTOCOL,
                    "Content-Length": str(len(body)),
                    "Connection": "close",
                },
            )
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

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

    def test_post_query_is_rejected_before_activation(self) -> None:
        server, thread = self._server()
        try:
            status, raw = self._post_activation(
                server, "/v1/device/session?shadow=true"
            )
            self.assertEqual(status, 400)
            self.assertIn(b"request_query_not_allowed", raw)
            self.assertEqual(self.sessions.activate_calls, 0)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_empty_post_query_delimiter_is_also_rejected(self) -> None:
        server, thread = self._server()
        try:
            status, raw = self._post_activation(server, "/v1/device/session?")
            self.assertEqual(status, 400)
            self.assertIn(b"request_query_not_allowed", raw)
            self.assertEqual(self.sessions.activate_calls, 0)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_put_query_is_rejected_before_upload_mutation(self) -> None:
        server, thread = self._server()
        try:
            raw = self._raw(
                server,
                b"PUT /v1/custody/uploads/u1/chunks/0?shadow=true HTTP/1.1\r\n"
                b"Host: localhost\r\nConnection: close\r\n\r\n",
            )
            self.assertIn(b"400 Bad Request", raw)
            self.assertIn(b"request_query_not_allowed", raw)
            self.assertEqual(self.uploads.chunk_calls, 0)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_get_query_semantics_remain_available(self) -> None:
        server, thread = self._server()
        try:
            raw = self._raw(
                server,
                b"GET /v1/custody/uploads/u1?technician_id=tech-1 HTTP/1.1\r\n"
                b"Host: localhost\r\n"
                + b"X-MUSITU-Client-Protocol: "
                + PROTOCOL.encode("ascii")
                + b"\r\nAuthorization: Bearer token\r\nConnection: close\r\n\r\n",
            )
            self.assertIn(b"200 OK", raw)
            self.assertIn(b'"upload_id":"u1"', raw)
            self.assertEqual(self.uploads.resume_calls, 1)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
