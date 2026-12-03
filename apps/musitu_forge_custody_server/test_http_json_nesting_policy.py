from __future__ import annotations

import http.client
import json
import threading
import unittest
from types import SimpleNamespace

from .http_api import ForgeMobileAuthorityServer
from .json_nesting_policy import MAX_JSON_NESTING_DEPTH

PROTOCOL = "c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de"


class _Sessions:
    def __init__(self) -> None:
        self.activate_calls = 0

    def activate(self, **_kwargs):
        self.activate_calls += 1
        return SimpleNamespace(
            token="t" * 40,
            technician_id="tech-depth-base",
            expires_at=SimpleNamespace(isoformat=lambda: "2026-09-13T00:00:00+00:00"),
        )


class HttpJsonNestingPolicyTests(unittest.TestCase):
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
            ("127.0.0.1", 0), self.runtime, socket_timeout_seconds=2
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, thread

    @staticmethod
    def _post(server, body: bytes):
        conn = http.client.HTTPConnection(
            "127.0.0.1", server.server_address[1], timeout=3
        )
        try:
            conn.request(
                "POST",
                "/v1/device/session",
                body=body,
                headers={
                    "Content-Type": "application/json",
                    "X-MUSITU-Client-Protocol": PROTOCOL,
                    "Content-Length": str(len(body)),
                },
            )
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    @staticmethod
    def _activation(extra: bytes) -> bytes:
        return (
            b'{"schema":"musitu.forge.device_activation_request.v1",'
            + f'"protocol_digest":"{PROTOCOL}",'.encode()
            + b'"activation_code":"code-abcdefghijklmnopqrstuvwxyz",'
            + b'"device_label":"depth","extra":'
            + extra
            + b'}'
        )

    def test_deep_json_is_rejected_before_activation(self) -> None:
        server, thread = self._server()
        nested = b"[" * 10000 + b"0" + b"]" * 10000
        body = self._activation(nested)
        self.assertLess(len(body), 32768)
        try:
            status, raw = self._post(server, body)
            self.assertEqual(status, 400)
            self.assertIn(b"request_json_nesting_too_deep", raw)
            self.assertEqual(self.sessions.activate_calls, 0)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_limit_boundary_is_preserved(self) -> None:
        server, thread = self._server()
        # Top-level activation object consumes one level.
        nested_depth = MAX_JSON_NESTING_DEPTH - 1
        nested = b"[" * nested_depth + b"0" + b"]" * nested_depth
        try:
            status, _ = self._post(server, self._activation(nested))
            self.assertEqual(status, 201)
            self.assertEqual(self.sessions.activate_calls, 1)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_brackets_inside_json_strings_do_not_count_as_nesting(self) -> None:
        server, thread = self._server()
        extra = json.dumps("[" * 200 + '\\"' + "]" * 200).encode()
        try:
            status, _ = self._post(server, self._activation(extra))
            self.assertEqual(status, 201)
            self.assertEqual(self.sessions.activate_calls, 1)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
