from __future__ import annotations

import hashlib
import http.client
import importlib
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.forge1.field_pilot_custody import (
    CaptureAssignmentEvidence,
    FieldPilotCustodyStore,
    PartnerEnrollmentEvidence,
    TechnicianEnrollmentEvidence,
)

from .server_main import build_server

PROTOCOL = "c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de"
QUALIFIED_FIELD_PILOT_SHA256 = "70e87784d402ca8ecbb1d34dd82bd5ad8f041612f30fec7e697da8e6bcfa3ca0"


def _free_port() -> int:
    sock = socket.socket()
    try:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])
    finally:
        sock.close()


def _write_key(path: Path) -> None:
    key = Ed25519PrivateKey.generate()
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    os.chmod(path, 0o600)


def _setup_fixture(root: Path, release_root: Path) -> dict[str, str]:
    custody_root = root / "custody"
    store = FieldPilotCustodyStore(custody_root)
    store.enroll_partner(
        PartnerEnrollmentEvidence(
            organization_id="org-1",
            legal_name="Partner",
            agreement_reference="agreement:1",
            agreement_sha256="b" * 64,
            rights_template_version="rights:1",
            agreement_effective_at="2026-09-12T06:00:00+00:00",
            authorized_signatory_reference="sig:1",
            evaluation_permission=True,
            training_permission=False,
            redistribution_permission=False,
            retention_terms="retain",
            revocation_terms="revoke",
        )
    )
    store.enroll_technician(
        TechnicianEnrollmentEvidence(
            technician_id="tech-1",
            organization_id="org-1",
            qualification_reference="cred:1",
            qualification_sha256="c" * 64,
            qualification_scope=("solar",),
            safety_acknowledgement_reference="safety:1",
            safety_acknowledgement_sha256="d" * 64,
            capture_training_completed_at="2026-09-12T06:10:00+00:00",
            device_id="device-1",
        )
    )
    store.assign_capture(
        CaptureAssignmentEvidence(
            assignment_id="assignment-1",
            organization_id="org-1",
            technician_id="tech-1",
            site_id="site-1",
            equipment_instance_id="eq-1",
            manufacturer="Victron",
            model="Quattro",
            protocol_digest=PROTOCOL,
            assigned_at="2026-09-12T06:20:00+00:00",
        ),
        required_protocol_digest=PROTOCOL,
    )
    assert store.verify() == ()

    code = "bootstrap-provenance-activation-code-24plus"
    registry = root / "activation.json"
    registry.write_text(
        json.dumps(
            {
                "schema": "musitu.forge.activation_registry.v1",
                "activations": [
                    {
                        "activation_code_sha256": hashlib.sha256(code.encode()).hexdigest(),
                        "technician_id": "tech-1",
                        "not_after": (
                            datetime.now(timezone.utc) + timedelta(hours=2)
                        ).isoformat(),
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    os.chmod(registry, 0o600)

    assignment_key = root / "assignment.pem"
    receipt_key = root / "receipt.pem"
    _write_key(assignment_key)
    _write_key(receipt_key)

    return {
        "FORGE_QUALIFIED_CORE_ROOT": str(release_root),
        "FORGE_QUALIFIED_CORE_FIELD_PILOT_SHA256": QUALIFIED_FIELD_PILOT_SHA256,
        "FORGE_RELEASE_ROOT": str(release_root),
        "FORGE_PROTOCOL_DIGEST": PROTOCOL,
        "FORGE_FIELD_CUSTODY_ROOT": str(custody_root),
        "FORGE_ACTIVATION_REGISTRY": str(registry),
        "FORGE_SESSION_STATE_ROOT": str(root / "sessions"),
        "FORGE_UPLOAD_STATE_ROOT": str(root / "uploads"),
        "FORGE_ASSIGNMENT_SIGNING_KEY_ID": "assignment-test-key",
        "FORGE_ASSIGNMENT_SIGNING_KEY_FILE": str(assignment_key),
        "FORGE_RECEIPT_SIGNING_KEY_ID": "receipt-test-key",
        "FORGE_RECEIPT_SIGNING_KEY_FILE": str(receipt_key),
        "FORGE_BIND_HOST": "127.0.0.1",
        "FORGE_BIND_PORT": str(_free_port()),
    }


class ServerBootstrapProvenanceTests(unittest.TestCase):
    def test_shadow_core_is_evicted_and_qualified_module_loaded(self) -> None:
        release_root = Path(__file__).resolve().parents[2]
        expected_module = release_root / "core" / "forge1" / "field_pilot_custody.py"
        self.assertEqual(
            hashlib.sha256(expected_module.read_bytes()).hexdigest(),
            QUALIFIED_FIELD_PILOT_SHA256,
        )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            env = _setup_fixture(tmp_root / "fixture", release_root)
            shadow = tmp_root / "shadow"
            (shadow / "core" / "forge1").mkdir(parents=True)
            (shadow / "core" / "__init__.py").write_text("", encoding="utf-8")
            (shadow / "core" / "forge1" / "__init__.py").write_text("", encoding="utf-8")
            (shadow / "core" / "forge1" / "field_pilot_custody.py").write_text(
                "class FieldPilotCustodyStore: pass\n",
                encoding="utf-8",
            )

            for name in tuple(sys.modules):
                if name == "core" or name.startswith("core."):
                    del sys.modules[name]
            sys.path.insert(0, str(shadow))
            try:
                wrong = importlib.import_module("core.forge1.field_pilot_custody")
                self.assertTrue(Path(wrong.__file__).resolve().is_relative_to(shadow))

                with patch.dict(os.environ, env, clear=False):
                    server = build_server()
                try:
                    actual = importlib.import_module("core.forge1.field_pilot_custody")
                    self.assertEqual(
                        Path(actual.__file__).resolve(),
                        expected_module.resolve(),
                    )
                    thread = threading.Thread(target=server.serve_forever, daemon=True)
                    thread.start()
                    conn = http.client.HTTPConnection(
                        "127.0.0.1",
                        server.server_address[1],
                        timeout=5,
                    )
                    try:
                        conn.request("GET", "/v1/health")
                        response = conn.getresponse()
                        body = json.loads(response.read())
                        self.assertEqual(response.status, 200)
                        self.assertTrue(body["custody_uploads_ready"])
                        self.assertFalse(body["production_authorized"])
                    finally:
                        conn.close()
                        server.shutdown()
                        thread.join(timeout=2)
                finally:
                    server.server_close()
            finally:
                sys.path.remove(str(shadow))

    def test_wrong_qualified_module_sha_is_rejected(self) -> None:
        release_root = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as tmp:
            env = _setup_fixture(Path(tmp), release_root)
            env["FORGE_QUALIFIED_CORE_FIELD_PILOT_SHA256"] = "0" * 64
            with patch.dict(os.environ, env, clear=False):
                with self.assertRaisesRegex(
                    RuntimeError,
                    "qualified_core_field_pilot_custody_sha256_mismatch",
                ):
                    build_server()

    def test_non_loopback_plaintext_is_rejected_after_provenance_checks(self) -> None:
        release_root = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as tmp:
            env = _setup_fixture(Path(tmp), release_root)
            env["FORGE_BIND_HOST"] = "0.0.0.0"
            with patch.dict(os.environ, env, clear=False):
                with self.assertRaisesRegex(
                    RuntimeError,
                    "non_loopback_bind_requires_tls",
                ):
                    build_server()


if __name__ == "__main__":
    unittest.main()
