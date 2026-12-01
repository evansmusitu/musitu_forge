from __future__ import annotations

import os
import ssl
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from . import server_main


class ServerTransportPolicyTests(unittest.TestCase):
    def test_resource_defaults_are_bounded(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(
                server_main._server_resource_kwargs(),  # noqa: SLF001
                {
                    "max_request_workers": 32,
                    "request_queue_size": 64,
                    "socket_timeout_seconds": 30,
                },
            )

    def test_resource_overrides_are_bounded_and_forwardable(self) -> None:
        with patch.dict(
            os.environ,
            {
                "FORGE_MAX_REQUEST_WORKERS": "12",
                "FORGE_REQUEST_QUEUE_SIZE": "48",
                "FORGE_SOCKET_TIMEOUT_SECONDS": "45",
            },
            clear=True,
        ):
            self.assertEqual(
                server_main._server_resource_kwargs(),  # noqa: SLF001
                {
                    "max_request_workers": 12,
                    "request_queue_size": 48,
                    "socket_timeout_seconds": 45,
                },
            )

    def test_resource_override_out_of_bounds_fails_closed(self) -> None:
        cases = [
            ("FORGE_MAX_REQUEST_WORKERS", "0"),
            ("FORGE_MAX_REQUEST_WORKERS", "257"),
            ("FORGE_REQUEST_QUEUE_SIZE", "0"),
            ("FORGE_REQUEST_QUEUE_SIZE", "1025"),
            ("FORGE_SOCKET_TIMEOUT_SECONDS", "0"),
            ("FORGE_SOCKET_TIMEOUT_SECONDS", "301"),
            ("FORGE_SOCKET_TIMEOUT_SECONDS", "not-an-int"),
        ]
        for name, value in cases:
            with self.subTest(name=name, value=value):
                with patch.dict(os.environ, {name: value}, clear=True):
                    with self.assertRaises(RuntimeError):
                        server_main._server_resource_kwargs()  # noqa: SLF001

    def test_tls_wrap_defers_handshake_until_after_accept_timeout_is_applied(self) -> None:
        original_socket = object()
        server = SimpleNamespace(socket=original_socket)
        context = MagicMock()
        wrapped_socket = object()
        context.wrap_socket.return_value = wrapped_socket
        cert = Path("/nonsecret/test-cert.pem")
        key = Path("/nonsecret/test-key.pem")

        with patch.object(server_main.ssl, "SSLContext", return_value=context) as ctor:
            server_main._wrap_server_tls_socket(server, cert, key)  # noqa: SLF001

        ctor.assert_called_once_with(ssl.PROTOCOL_TLS_SERVER)
        self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
        context.load_cert_chain.assert_called_once_with(certfile=cert, keyfile=key)
        context.wrap_socket.assert_called_once_with(
            original_socket,
            server_side=True,
            do_handshake_on_connect=False,
        )
        self.assertIs(server.socket, wrapped_socket)


if __name__ == "__main__":
    unittest.main()
