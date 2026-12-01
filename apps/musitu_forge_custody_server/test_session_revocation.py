from __future__ import annotations

import hashlib
import http.client
import json
import stat
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from . import session_authority as session_authority_module
from .http_api import ForgeMobileAuthorityServer
from .session_authority import DeviceSessionAuthority

PROTOCOL = "c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de"
TECHNICIAN = "tech-session-revocation"


class _Store:
    def __init__(self) -> None:
        self.active = True

    def technician_is_active(self, technician_id: str) -> bool:
        return self.active and technician_id == TECHNICIAN


class _Bridge:
    def __init__(self) -> None:
        self.store = _Store()
        self.required_protocol_digest = PROTOCOL


class SessionRevocationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.bridge = _Bridge()
        self.codes = (
            "activation-code-aaaaaaaaaaaaaaaaaaaaaaaa",
            "activation-code-bbbbbbbbbbbbbbbbbbbbbbbb",
        )
        registry = self.root / "activation_registry.json"
        registry.write_text(
            json.dumps(
                {
                    "schema": "musitu.forge.activation_registry.v1",
                    "activations": [
                        {
                            "activation_code_sha256": hashlib.sha256(
                                code.encode("utf-8")
                            ).hexdigest(),
                            "technician_id": TECHNICIAN,
                            "not_after": (
                                datetime.now(timezone.utc) + timedelta(hours=2)
                            ).isoformat(),
                        }
                        for code in self.codes
                    ],
                }
            ),
            encoding="utf-8",
        )
        registry.chmod(0o600)
        self.authority = DeviceSessionAuthority(
            bridge=self.bridge,  # type: ignore[arg-type]
            activation_registry_path=registry,
            state_root=self.root / "state",
            session_ttl=timedelta(hours=1),
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _activate(self, index: int):
        return self.authority.activate(
            activation_code=self.codes[index],
            device_label=f"test-device-{index}",
        )

    def test_concurrent_activation_mints_exactly_one_session(self) -> None:
        barrier = threading.Barrier(2)
        original_atomic = session_authority_module._atomic_private_json

        def synchronized_atomic(path, payload):
            if path.parent.name == "used_activations":
                barrier.wait(timeout=5)
            return original_atomic(path, payload)

        outcomes: list[tuple[str, object]] = []

        def worker(label: str) -> None:
            try:
                outcomes.append(
                    (
                        "session",
                        self.authority.activate(
                            activation_code=self.codes[0],
                            device_label=label,
                        ),
                    )
                )
            except Exception as exc:  # captured for deterministic assertions
                outcomes.append(("error", exc))

        with patch.object(
            session_authority_module,
            "_atomic_private_json",
            synchronized_atomic,
        ):
            threads = [
                threading.Thread(target=worker, args=("race-device-a",)),
                threading.Thread(target=worker, args=("race-device-b",)),
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=10)
                self.assertFalse(thread.is_alive())

        sessions = [value for kind, value in outcomes if kind == "session"]
        errors = [value for kind, value in outcomes if kind == "error"]
        self.assertEqual(len(sessions), 1)
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], PermissionError)
        self.assertEqual(str(errors[0]), "activation_code_already_used")
        session_files = list((self.root / "state" / "sessions").glob("*.json"))
        self.assertEqual(len(session_files), 1)
        used_files = list(
            (self.root / "state" / "used_activations").glob("*.json")
        )
        self.assertEqual(len(used_files), 1)

    def test_revocation_is_append_only_idempotent_and_session_scoped(self) -> None:
        first = self._activate(0)
        second = self._activate(1)
        first_digest = hashlib.sha256(first.token.encode("utf-8")).hexdigest()
        session_path = self.root / "state" / "sessions" / f"{first_digest}.json"
        before_session = session_path.read_bytes()

        self.assertEqual(self.authority.authenticate(first.token), TECHNICIAN)
        self.assertEqual(self.authority.authenticate(second.token), TECHNICIAN)
        self.assertEqual(self.authority.revoke_session(first.token), TECHNICIAN)

        marker = self.root / "state" / "revoked_sessions" / f"{first_digest}.json"
        self.assertTrue(marker.is_file())
        self.assertEqual(stat.S_IMODE(marker.stat().st_mode), 0o600)
        self.assertEqual(session_path.read_bytes(), before_session)
        self.assertNotIn(first.token.encode("utf-8"), marker.read_bytes())
        self.assertNotIn(first.token.encode("utf-8"), session_path.read_bytes())

        with self.assertRaisesRegex(PermissionError, "bearer_session_revoked"):
            self.authority.authenticate(first.token)
        with self.assertRaisesRegex(PermissionError, "bearer_session_revoked"):
            self.authority.identify_for_authority_status(first.token)
        self.assertEqual(self.authority.authenticate(second.token), TECHNICIAN)

        before_marker = marker.read_bytes()
        self.assertEqual(self.authority.revoke_session(first.token), TECHNICIAN)
        self.assertEqual(marker.read_bytes(), before_marker)

    def test_device_can_revoke_own_session_after_technician_revocation(self) -> None:
        session = self._activate(0)
        self.bridge.store.active = False
        with self.assertRaisesRegex(PermissionError, "bearer_technician_revoked"):
            self.authority.authenticate(session.token)
        self.assertEqual(
            self.authority.identify_for_authority_status(session.token),
            TECHNICIAN,
        )
        self.assertEqual(self.authority.revoke_session(session.token), TECHNICIAN)
        with self.assertRaisesRegex(PermissionError, "bearer_session_revoked"):
            self.authority.identify_for_authority_status(session.token)

    def _post_revoke(self, token: str, protocol: str = PROTOCOL) -> tuple[int, bytes]:
        runtime = SimpleNamespace(
            bridge=self.bridge,
            sessions=self.authority,
        )
        server = ForgeMobileAuthorityServer(("127.0.0.1", 0), runtime)  # type: ignore[arg-type]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        conn = http.client.HTTPConnection(
            "127.0.0.1",
            server.server_address[1],
            timeout=5,
        )
        try:
            conn.request(
                "POST",
                "/v1/device/session/revoke",
                headers={
                    "Authorization": f"Bearer {token}",
                    "X-MUSITU-Client-Protocol": protocol,
                },
            )
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_http_revoke_is_protocol_bound_204_and_idempotent(self) -> None:
        session = self._activate(0)
        status, raw = self._post_revoke(session.token, protocol="0" * 64)
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(raw)["error"], "protocol_digest_mismatch")
        self.assertEqual(self.authority.authenticate(session.token), TECHNICIAN)

        status, raw = self._post_revoke(session.token)
        self.assertEqual(status, 204)
        self.assertEqual(raw, b"")
        with self.assertRaisesRegex(PermissionError, "bearer_session_revoked"):
            self.authority.authenticate(session.token)

        status, raw = self._post_revoke(session.token)
        self.assertEqual(status, 204)
        self.assertEqual(raw, b"")

    def test_tampered_revocation_marker_fails_closed(self) -> None:
        session = self._activate(0)
        self.authority.revoke_session(session.token)
        digest = hashlib.sha256(session.token.encode("utf-8")).hexdigest()
        marker = self.root / "state" / "revoked_sessions" / f"{digest}.json"
        payload = json.loads(marker.read_text(encoding="utf-8"))
        payload["technician_id"] = "other-technician"
        marker.write_text(json.dumps(payload), encoding="utf-8")
        marker.chmod(0o600)
        with self.assertRaisesRegex(
            PermissionError,
            "bearer_revocation_marker_binding_mismatch",
        ):
            self.authority.authenticate(session.token)


if __name__ == "__main__":
    unittest.main()
