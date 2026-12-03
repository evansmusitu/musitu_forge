from __future__ import annotations

import http.client
import threading
import unittest
from types import SimpleNamespace
from urllib.parse import quote

from .http_api import ForgeMobileAuthorityServer

PROTOCOL = "c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de"
TOKEN = "query-test-token-abcdefghijklmnopqrstuvwxyz0123456789"


class _Sessions:
    def __init__(self) -> None:
        self.authenticate_calls = 0
        self.status_identity_calls = 0

    def authenticate(self, _token: str) -> str:
        self.authenticate_calls += 1
        return "tech-query"

    def identify_for_authority_status(self, _token: str) -> str:
        self.status_identity_calls += 1
        return "tech-query"


class HttpQueryCardinalityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sessions = _Sessions()
        self.assignment_calls = 0
        self.status_calls = 0
        self.review_calls = 0
        self.runtime = SimpleNamespace(
            bridge=SimpleNamespace(required_protocol_digest=PROTOCOL),
            sessions=self.sessions,
            uploads=None,
            review_projection=None,
            field_dataset_admission=None,
            signed_assignments=self._signed_assignments,
            signed_status=self._signed_status,
            signed_review_status=self._signed_review_status,
        )

    def _signed_assignments(self, technician_id: str):
        self.assignment_calls += 1
        return {"schema": "test.assignments", "technician_id": technician_id}

    def _signed_status(self, technician_id: str, assignment_id: str):
        self.status_calls += 1
        return {
            "schema": "test.status",
            "technician_id": technician_id,
            "assignment_id": assignment_id,
        }

    def _signed_review_status(self, *, episode_id: str = ""):
        self.review_calls += 1
        return {"schema": "test.review", "episode_id": episode_id}

    def _server(self):
        server = ForgeMobileAuthorityServer(
            ("127.0.0.1", 0),
            self.runtime,  # type: ignore[arg-type]
            socket_timeout_seconds=2,
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, thread

    def _get(self, server, path: str) -> tuple[int, bytes]:
        conn = http.client.HTTPConnection(
            "127.0.0.1", server.server_address[1], timeout=3
        )
        try:
            conn.request(
                "GET",
                path,
                headers={
                    "Authorization": f"Bearer {TOKEN}",
                    "X-MUSITU-Client-Protocol": PROTOCOL,
                },
            )
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    def test_duplicate_technician_id_is_rejected_before_projection(self) -> None:
        server, thread = self._server()
        try:
            status, body = self._get(
                server,
                "/v1/field/assignments?technician_id=tech-query&technician_id=other",
            )
            self.assertEqual(status, 400)
            self.assertIn(b"technician_id_query_ambiguous", body)
            self.assertEqual(self.assignment_calls, 0)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_duplicate_assignment_id_is_rejected_before_status_projection(self) -> None:
        server, thread = self._server()
        try:
            status, body = self._get(
                server,
                "/v1/field/authority-status?assignment_id=a&assignment_id=b",
            )
            self.assertEqual(status, 400)
            self.assertIn(b"assignment_id_query_ambiguous", body)
            self.assertEqual(self.status_calls, 0)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_blank_plus_value_assignment_id_is_still_ambiguous(self) -> None:
        server, thread = self._server()
        try:
            status, body = self._get(
                server,
                "/v1/field/authority-status?assignment_id=&assignment_id=real",
            )
            self.assertEqual(status, 400)
            self.assertIn(b"assignment_id_query_ambiguous", body)
            self.assertEqual(self.status_calls, 0)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_duplicate_episode_id_is_rejected_before_review_projection(self) -> None:
        server, thread = self._server()
        try:
            status, body = self._get(
                server,
                "/v1/field/review-status?episode_id=one&episode_id=two",
            )
            self.assertEqual(status, 400)
            self.assertIn(b"episode_id_query_ambiguous", body)
            self.assertEqual(self.review_calls, 0)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_single_encoded_query_values_preserve_normal_behavior(self) -> None:
        server, thread = self._server()
        try:
            assignment = "assignment / 01"
            status, body = self._get(
                server,
                "/v1/field/authority-status?assignment_id=" + quote(assignment),
            )
            self.assertEqual(status, 200)
            self.assertIn(assignment.encode("utf-8"), body)
            self.assertEqual(self.status_calls, 1)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
