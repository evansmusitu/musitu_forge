from __future__ import annotations

import http.client
import threading
import time
import unittest
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler
from types import SimpleNamespace

from .http_api import ForgeMobileAuthorityServer


class _BlockingHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    release = threading.Event()
    lock = threading.Lock()
    active = 0
    max_active = 0
    entered = 0

    def log_message(self, _format: str, *_args) -> None:
        return

    def do_GET(self) -> None:
        cls = type(self)
        with cls.lock:
            cls.active += 1
            cls.entered += 1
            cls.max_active = max(cls.max_active, cls.active)
        try:
            cls.release.wait(timeout=5)
            self.send_response(HTTPStatus.NO_CONTENT)
            self.send_header("Content-Length", "0")
            self.end_headers()
        finally:
            with cls.lock:
                cls.active -= 1


class _TimeoutHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    observed_timeout: float | None = None

    def log_message(self, _format: str, *_args) -> None:
        return

    def do_GET(self) -> None:
        type(self).observed_timeout = self.connection.gettimeout()
        self.send_response(HTTPStatus.NO_CONTENT)
        self.send_header("Content-Length", "0")
        self.end_headers()


class HttpServerResourceBoundsTests(unittest.TestCase):
    @staticmethod
    def _runtime() -> SimpleNamespace:
        return SimpleNamespace()

    def test_constructor_rejects_unbounded_resource_configuration(self) -> None:
        cases = [
            ({"max_request_workers": 0}, "max_request_workers_out_of_bounds"),
            ({"max_request_workers": 257}, "max_request_workers_out_of_bounds"),
            ({"request_queue_size": 0}, "request_queue_size_out_of_bounds"),
            ({"request_queue_size": 1025}, "request_queue_size_out_of_bounds"),
            ({"socket_timeout_seconds": 0.5}, "socket_timeout_seconds_out_of_bounds"),
            ({"socket_timeout_seconds": 301}, "socket_timeout_seconds_out_of_bounds"),
        ]
        for kwargs, error in cases:
            with self.subTest(error=error):
                with self.assertRaisesRegex(ValueError, error):
                    ForgeMobileAuthorityServer(
                        ("127.0.0.1", 0),
                        self._runtime(),  # type: ignore[arg-type]
                        **kwargs,
                    )

    def test_accepted_connections_receive_configured_socket_timeout(self) -> None:
        _TimeoutHandler.observed_timeout = None
        server = ForgeMobileAuthorityServer(
            ("127.0.0.1", 0),
            self._runtime(),  # type: ignore[arg-type]
            socket_timeout_seconds=1.25,
        )
        server.RequestHandlerClass = _TimeoutHandler
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        conn = http.client.HTTPConnection(
            "127.0.0.1",
            server.server_address[1],
            timeout=3,
        )
        try:
            conn.request("GET", "/")
            response = conn.getresponse()
            response.read()
            self.assertEqual(response.status, 204)
            self.assertEqual(_TimeoutHandler.observed_timeout, 1.25)
        finally:
            conn.close()
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_active_request_threads_never_exceed_configured_cap(self) -> None:
        _BlockingHandler.release = threading.Event()
        _BlockingHandler.active = 0
        _BlockingHandler.max_active = 0
        _BlockingHandler.entered = 0
        server = ForgeMobileAuthorityServer(
            ("127.0.0.1", 0),
            self._runtime(),  # type: ignore[arg-type]
            max_request_workers=2,
            request_queue_size=8,
            socket_timeout_seconds=5,
        )
        server.RequestHandlerClass = _BlockingHandler
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()
        statuses: list[int] = []
        errors: list[BaseException] = []

        def client() -> None:
            conn = http.client.HTTPConnection(
                "127.0.0.1",
                server.server_address[1],
                timeout=5,
            )
            try:
                conn.request("GET", "/")
                response = conn.getresponse()
                statuses.append(response.status)
                response.read()
            except BaseException as exc:
                errors.append(exc)
            finally:
                conn.close()

        clients = [threading.Thread(target=client) for _ in range(4)]
        try:
            for client_thread in clients:
                client_thread.start()
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                with _BlockingHandler.lock:
                    entered = _BlockingHandler.entered
                    max_active = _BlockingHandler.max_active
                if entered >= 2:
                    break
                time.sleep(0.01)
            self.assertEqual(entered, 2)
            time.sleep(0.15)
            with _BlockingHandler.lock:
                self.assertEqual(_BlockingHandler.max_active, 2)
                self.assertEqual(_BlockingHandler.entered, 2)
            _BlockingHandler.release.set()
            for client_thread in clients:
                client_thread.join(timeout=5)
                self.assertFalse(client_thread.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(sorted(statuses), [204, 204, 204, 204])
            self.assertLessEqual(max_active, 2)
            self.assertLessEqual(_BlockingHandler.max_active, 2)
        finally:
            _BlockingHandler.release.set()
            server.shutdown()
            server.server_close()
            server_thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
