from __future__ import annotations

import http.client
import threading
import unittest
from types import SimpleNamespace

from .http_api import ForgeMobileAuthorityServer, MAX_QUERY_FIELDS

PROTOCOL = "c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de"


class _Sessions:
    def __init__(self) -> None:
        self.authenticate_calls = 0

    def authenticate(self, _token: str) -> str:
        self.authenticate_calls += 1
        return "tech-query-bound"


class HttpQueryResourceBoundsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sessions = _Sessions()
        self.runtime = SimpleNamespace(
            bridge=SimpleNamespace(required_protocol_digest=PROTOCOL),
            sessions=self.sessions,
            uploads=None,
            review_projection=None,
            field_dataset_admission=None,
        )

    def _server(self):
        server = ForgeMobileAuthorityServer(
            ("127.0.0.1", 0),
            self.runtime,  # type: ignore[arg-type]
            socket_timeout_seconds=2,
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, thread

    @staticmethod
    def _get(server, path: str) -> tuple[int, bytes]:
        conn = http.client.HTTPConnection(
            "127.0.0.1", server.server_address[1], timeout=3
        )
        try:
            conn.request("GET", path)
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    def test_excessive_query_field_count_is_rejected_before_authentication(self) -> None:
        server, thread = self._server()
        try:
            query = "&".join(
                f"x{i}=1" for i in range(MAX_QUERY_FIELDS + 1)
            )
            status, body = self._get(
                server, "/v1/field/assignments?" + query
            )
            self.assertEqual(status, 400)
            self.assertIn(b"query_field_count_exceeded", body)
            self.assertEqual(self.sessions.authenticate_calls, 0)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_query_field_limit_boundary_reaches_normal_authentication(self) -> None:
        server, thread = self._server()
        try:
            query = "&".join(f"x{i}=1" for i in range(MAX_QUERY_FIELDS))
            status, body = self._get(
                server, "/v1/field/assignments?" + query
            )
            self.assertEqual(status, 401)
            self.assertIn(b"protocol_digest_mismatch", body)
            self.assertNotIn(b"query_field_count_exceeded", body)
            self.assertEqual(self.sessions.authenticate_calls, 0)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_empty_query_preserves_normal_health_behavior(self) -> None:
        server, thread = self._server()
        try:
            status, body = self._get(server, "/v1/health")
            self.assertEqual(status, 200)
            self.assertIn(b'"status":"READY"', body)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
