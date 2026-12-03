from __future__ import annotations

import http.client
import json
import socket
import threading
import unittest
from types import SimpleNamespace

from .fault_http_api import FaultAwareForgeMobileAuthorityHandler
from .http_api import ForgeMobileAuthorityServer
from .session_authority import DeviceSessionAuthority

PROTOCOL = "c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de"


class _Sessions:
    def __init__(self) -> None:
        self.activate_calls = 0

    def activate(self, *, activation_code: str, device_label: str):
        self.activate_calls += 1
        DeviceSessionAuthority.activation_digest(activation_code)
        return SimpleNamespace(
            token="t" * 40,
            technician_id="tech-json-transport",
            expires_at=SimpleNamespace(
                isoformat=lambda: "2026-09-13T00:00:00+00:00"
            ),
        )


class FaultHttpJsonTransportPolicyTests(unittest.TestCase):
    def _server(self):
        sessions = _Sessions()
        runtime = SimpleNamespace(
            bridge=SimpleNamespace(required_protocol_digest=PROTOCOL),
            sessions=sessions,
            uploads=None,
            review_projection=None,
            field_dataset_admission=None,
            fault_episode_submission=None,
        )
        server = ForgeMobileAuthorityServer(
            ("127.0.0.1", 0), runtime, socket_timeout_seconds=2
        )
        server.RequestHandlerClass = FaultAwareForgeMobileAuthorityHandler
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, thread, sessions

    @staticmethod
    def _body(activation_code_json: bytes = b"activation-code-abcdefghijklmnopqrstuvwxyz") -> bytes:
        return (
            b'{"schema":"musitu.forge.device_activation_request.v1",'
            + f'"protocol_digest":"{PROTOCOL}",'.encode()
            + b'"activation_code":"'
            + activation_code_json
            + b'","device_label":"transport"}'
        )

    @staticmethod
    def _post(server, body: bytes, content_type: str | None):
        headers = {
            "X-MUSITU-Client-Protocol": PROTOCOL,
            "Content-Length": str(len(body)),
        }
        if content_type is not None:
            headers["Content-Type"] = content_type
        conn = http.client.HTTPConnection(
            "127.0.0.1", server.server_address[1], timeout=3
        )
        try:
            conn.request("POST", "/v1/device/session", body=body, headers=headers)
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    def test_missing_content_type_is_rejected_before_activation(self) -> None:
        server, thread, sessions = self._server()
        try:
            status, raw = self._post(server, self._body(), None)
            self.assertEqual(status, 400)
            self.assertIn(b'"error":"content_type_header_required"', raw)
            self.assertEqual(sessions.activate_calls, 0)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_non_json_content_type_is_rejected_before_activation(self) -> None:
        server, thread, sessions = self._server()
        try:
            status, raw = self._post(server, self._body(), "text/plain")
            self.assertEqual(status, 400)
            self.assertIn(b'"error":"content_type_json_required"', raw)
            self.assertEqual(sessions.activate_calls, 0)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_application_json_and_utf8_charset_are_accepted(self) -> None:
        for value in (
            "application/json",
            "Application/JSON; Charset=UTF-8",
            'application/json; charset="utf-8"',
        ):
            with self.subTest(value=value):
                server, thread, sessions = self._server()
                try:
                    status, _ = self._post(server, self._body(), value)
                    self.assertEqual(status, 201)
                    self.assertEqual(sessions.activate_calls, 1)
                finally:
                    server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_unsupported_json_parameter_or_charset_is_rejected(self) -> None:
        for value in (
            "application/json; charset=latin-1",
            "application/json; profile=mobile",
            "application/json; charset=utf-8; profile=mobile",
        ):
            with self.subTest(value=value):
                server, thread, sessions = self._server()
                try:
                    status, raw = self._post(server, self._body(), value)
                    self.assertEqual(status, 400)
                    self.assertIn(b'"error":"content_type_json_required"', raw)
                    self.assertEqual(sessions.activate_calls, 0)
                finally:
                    server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_duplicate_content_type_is_rejected(self) -> None:
        body = self._body()
        server, thread, sessions = self._server()
        request = (
            b"POST /v1/device/session HTTP/1.1\r\nHost: localhost\r\n"
            + f"X-MUSITU-Client-Protocol: {PROTOCOL}\r\n".encode("ascii")
            + b"Content-Type: application/json\r\n"
            + b"Content-Type: application/json\r\n"
            + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
            + body
        )
        try:
            with socket.create_connection(server.server_address, timeout=3) as sock:
                sock.sendall(request)
                chunks = []
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    chunks.append(chunk)
            raw = b"".join(chunks)
            self.assertIn(b"HTTP/1.1 400 Bad Request", raw)
            self.assertIn(b"content_type_header_ambiguous", raw)
            self.assertEqual(sessions.activate_calls, 0)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_unpaired_surrogate_is_rejected_without_codec_leak(self) -> None:
        for escaped in (b"\\ud800", b"\\udfff"):
            with self.subTest(escaped=escaped):
                server, thread, sessions = self._server()
                try:
                    status, raw = self._post(
                        server,
                        self._body(b"abcdefghijklmnopqrstuvwx" + escaped),
                        "application/json",
                    )
                    self.assertEqual(status, 400)
                    self.assertIn(b'"error":"request_json_unicode_invalid"', raw)
                    self.assertNotIn(b"codec can't encode", raw)
                    self.assertEqual(sessions.activate_calls, 0)
                finally:
                    server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_valid_surrogate_pair_remains_accepted(self) -> None:
        server, thread, sessions = self._server()
        try:
            status, _ = self._post(
                server,
                self._body(b"abcdefghijklmnopqrstuvwx\\ud83d\\ude00"),
                "application/json",
            )
            self.assertEqual(status, 201)
            self.assertEqual(sessions.activate_calls, 1)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
