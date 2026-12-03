"""Errors answered before the request body is read must still end with a clean close.

Found by the live authenticated e2e qualification on 2026-12-03 (mft-axiom-build runs
47051105433 and 47052680547): POST /v1/field/fault-episodes answered 503 before reading
its JSON body, closed the connection with those bytes unread, and TCP reset the
connection. The Modal relay logged httpx.ReadError and the client saw HTTP 500 instead
of the contracted 503 fault_episode_submission_not_configured.

On Linux the server's FIN (shutdown SHUT_WR) reaches the client before the reset that
close() sends when unread bytes remain, so recv() still reports a clean EOF. The reset
is visible as the socket's pending error instead: SO_ERROR is EPIPE once a reset
arrives after the FIN, and 0 after a clean close.
"""
from __future__ import annotations

import errno
import http.client
import json
import os
import re
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from .http_api import LINGERING_DRAIN_SECONDS, MAX_LINGERING_DRAIN_BYTES, ForgeMobileAuthorityServer
from .test_server_bootstrap_provenance import PROTOCOL, _setup_fixture

ACTIVATION_CODE = "bootstrap-provenance-activation-code-24plus"
UPLOAD_PATH = "/v1/custody/uploads/abcdefghijklmnopqrstuvwx/chunks/0"


class _RejectingSessions:
    def authenticate(self, _token: str) -> str:
        raise PermissionError("bearer_session_unknown")


def _request_head(method: str, path: str, headers: dict[str, str]) -> bytes:
    lines = [f"{method} {path} HTTP/1.1", "Host: 127.0.0.1"]
    lines += [f"{name}: {value}" for name, value in headers.items()]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")


def _exchange(port: int, head: bytes, body: bytes) -> dict:
    """Send one request, read one response, then report how the server closed."""
    sock = socket.create_connection(("127.0.0.1", port), timeout=10)
    started = time.monotonic()
    try:
        try:
            sock.sendall(head + body)
        except (ConnectionResetError, BrokenPipeError):
            return {"status": None, "error": None, "ending": "reset", "close_seconds": None}
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = sock.recv(65_536)
            if not chunk:
                break
            data += chunk
        header_blob, _, rest = data.partition(b"\r\n\r\n")
        status = int(header_blob.split(b" ", 2)[1])
        length = int(re.search(rb"(?im)^content-length:\s*(\d+)", header_blob).group(1))
        while len(rest) < length:
            chunk = sock.recv(65_536)
            if not chunk:
                break
            rest += chunk
        responded = time.monotonic()
        try:
            ending = "fin" if sock.recv(1) == b"" else "extra_data"
        except ConnectionResetError:
            ending = "reset"
        close_seconds = time.monotonic() - responded
        if ending == "fin":
            time.sleep(0.3)  # let a reset that follows the FIN arrive
            if sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) in (errno.EPIPE, errno.ECONNRESET):
                ending = "reset_after_fin"
        payload = json.loads(rest[:length]) if length else {}
        return {"status": status, "error": payload.get("error"), "ending": ending,
                "close_seconds": close_seconds, "total_seconds": time.monotonic() - started}
    finally:
        sock.close()


class LingeringCloseTests(unittest.TestCase):
    def _server(self):
        runtime = SimpleNamespace(
            bridge=SimpleNamespace(required_protocol_digest=PROTOCOL),
            sessions=_RejectingSessions(),
            uploads=None,
            review_projection=None,
            field_dataset_admission=None,
        )
        server = ForgeMobileAuthorityServer(("127.0.0.1", 0), runtime, socket_timeout_seconds=5)  # type: ignore[arg-type]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(lambda: (server.shutdown(), thread.join(timeout=2), server.server_close()))
        return server.server_address[1]

    @staticmethod
    def _chunk_headers(length: int, **extra: str) -> dict[str, str]:
        return {"Authorization": "Bearer " + "u" * 64, "X-MUSITU-Client-Protocol": PROTOCOL,
                "Content-Type": "application/octet-stream", "X-MUSITU-Chunk-SHA256": "0" * 64,
                "Content-Length": str(length), **extra}

    def test_unauthenticated_chunk_upload_gets_401_and_a_clean_close(self) -> None:
        port = self._server()
        body = os.urandom(200 * 1024)
        result = _exchange(port, _request_head("PUT", UPLOAD_PATH, self._chunk_headers(len(body))), body)
        self.assertEqual((result["status"], result["error"], result["ending"]), (401, "bearer_session_unknown", "fin"), result)

    def test_drain_stops_at_the_deadline_when_the_declared_body_never_arrives(self) -> None:
        port = self._server()
        result = _exchange(port, _request_head("PUT", UPLOAD_PATH, self._chunk_headers(65_536)), b"x" * 10)
        self.assertEqual(result["status"], 401, result)
        self.assertLess(result["close_seconds"], LINGERING_DRAIN_SECONDS + 1.5, result)

    def test_body_larger_than_any_route_accepts_is_not_drained(self) -> None:
        port = self._server()
        result = _exchange(port, _request_head("PUT", UPLOAD_PATH, self._chunk_headers(MAX_LINGERING_DRAIN_BYTES + 1)), b"x" * 1024)
        self.assertEqual(result["status"], 401, result)
        self.assertLess(result["close_seconds"], 1.0, result)

    def test_expect_request_body_is_never_awaited(self) -> None:
        port = self._server()
        result = _exchange(port, _request_head("PUT", UPLOAD_PATH, self._chunk_headers(4096, Expect="100-continue")), b"")
        self.assertEqual((result["status"], result["error"]), (417, "expectation_not_supported"), result)
        self.assertLess(result["close_seconds"], 1.0, result)

    def test_unconfigured_fault_episode_submission_gets_503_and_a_clean_close(self) -> None:
        from . import server_main_v3

        release_root = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, _setup_fixture(Path(tmp), release_root), clear=False):
                server = server_main_v3.build_server()
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            port = server.server_address[1]
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                conn.request("POST", "/v1/device/session", body=json.dumps({
                    "schema": "musitu.forge.device_activation_request.v1", "protocol_digest": PROTOCOL,
                    "activation_code": ACTIVATION_CODE, "device_label": "lingering-close-test"}).encode(),
                    headers={"X-MUSITU-Client-Protocol": PROTOCOL, "Content-Type": "application/json"})
                response = conn.getresponse()
                token = json.loads(response.read())["access_token"]
                conn.close()
                self.assertEqual(response.status, 201)
                body = json.dumps({"schema": "musitu.forge.fault_episode_submission.v1", "notes": "n" * 16_000}).encode()
                head = _request_head("POST", "/v1/field/fault-episodes", {
                    "Authorization": "Bearer " + token, "X-MUSITU-Client-Protocol": PROTOCOL,
                    "Content-Type": "application/json", "Content-Length": str(len(body))})
                result = _exchange(port, head, body)
                self.assertEqual((result["status"], result["error"], result["ending"]),
                                 (503, "fault_episode_submission_not_configured", "fin"), result)
            finally:
                server.shutdown()
                thread.join(timeout=2)
                server.server_close()


if __name__ == "__main__":
    unittest.main()
