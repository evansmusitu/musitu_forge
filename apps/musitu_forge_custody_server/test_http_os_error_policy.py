"""Operating-system failures must not be reported as authorization failures.

Found by the live authenticated e2e qualification on 2026-12-03 (mft-axiom-build run
47058302755): with the custody app layer that publishes upload records through hard
links, upload initiation on a Modal Volume v1 returned HTTP 401. link(2) fails there
with EPERM, Python raises PermissionError, and the failure mapping treated it as an
authorization decision and echoed the exception text, which contains internal paths.
"""
from __future__ import annotations

import errno
import http.client
import json
import threading
import unittest
from types import SimpleNamespace

from .http_api import ForgeMobileAuthorityServer

PROTOCOL = "c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de"
INTERNAL_PATH = "/var/lib/musitu-forge/uploads/.tmp-abcdef"


class _Sessions:
    def __init__(self, failure: Exception) -> None:
        self.failure = failure

    def authenticate(self, _token: str) -> str:
        raise self.failure


class OsErrorPolicyTests(unittest.TestCase):
    def _get(self, failure: Exception) -> tuple[int, bytes]:
        runtime = SimpleNamespace(
            bridge=SimpleNamespace(required_protocol_digest=PROTOCOL),
            sessions=_Sessions(failure),
            uploads=None,
            review_projection=None,
            field_dataset_admission=None,
        )
        server = ForgeMobileAuthorityServer(("127.0.0.1", 0), runtime, socket_timeout_seconds=2)  # type: ignore[arg-type]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
            conn.request("GET", "/v1/field/assignments", headers={
                "Authorization": "Bearer " + "t" * 64, "X-MUSITU-Client-Protocol": PROTOCOL})
            response = conn.getresponse()
            body = response.read()
            conn.close()
            return response.status, body
        finally:
            server.shutdown()
            thread.join(timeout=2)
            server.server_close()

    def test_filesystem_permission_error_is_a_server_fault_without_details(self) -> None:
        status, body = self._get(PermissionError(errno.EPERM, "Operation not permitted", INTERNAL_PATH))
        self.assertEqual(status, 500)
        self.assertEqual(json.loads(body)["error"], "internal_server_error")
        self.assertNotIn(b"/var/lib", body)
        self.assertNotIn(b"Errno", body)

    def test_other_os_errors_are_server_faults_without_details(self) -> None:
        status, body = self._get(OSError(errno.ENOSPC, "No space left on device", INTERNAL_PATH))
        self.assertEqual((status, json.loads(body)["error"]), (500, "internal_server_error"))
        self.assertNotIn(b"/var/lib", body)

    def test_authorization_decisions_keep_their_contracted_401(self) -> None:
        status, body = self._get(PermissionError("bearer_session_unknown"))
        self.assertEqual((status, json.loads(body)["error"]), (401, "bearer_session_unknown"))


if __name__ == "__main__":
    unittest.main()
