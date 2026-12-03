from __future__ import annotations

import base64
import os
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.forge1.field_pilot_custody import (
    CaptureAssignmentEvidence,
    FieldPilotCustodyStore,
    PartnerEnrollmentEvidence,
    TechnicianEnrollmentEvidence,
)

from .authority_bridge import (
    ExternalEd25519Signer,
    QualifiedFieldPilotAuthorityBridge,
    canonical_bytes,
)

PROTOCOL = "a" * 64


def partner() -> PartnerEnrollmentEvidence:
    return PartnerEnrollmentEvidence(
        organization_id="org-1",
        legal_name="Qualified Energy Services",
        agreement_reference="agreement:1",
        agreement_sha256="b" * 64,
        rights_template_version="rights:1",
        agreement_effective_at="2026-09-12T06:00:00+00:00",
        authorized_signatory_reference="signatory:1",
        evaluation_permission=True,
        training_permission=False,
        redistribution_permission=False,
        retention_terms="pilot retention",
        revocation_terms="append-only revocation",
    )


def technician() -> TechnicianEnrollmentEvidence:
    return TechnicianEnrollmentEvidence(
        technician_id="tech-1",
        organization_id="org-1",
        qualification_reference="credential:1",
        qualification_sha256="c" * 64,
        qualification_scope=("solar", "inverter"),
        safety_acknowledgement_reference="safety:1",
        safety_acknowledgement_sha256="d" * 64,
        capture_training_completed_at="2026-09-12T06:10:00+00:00",
        device_id="device-1",
    )


def assignment() -> CaptureAssignmentEvidence:
    return CaptureAssignmentEvidence(
        assignment_id="assignment-1",
        organization_id="org-1",
        technician_id="tech-1",
        site_id="site-1",
        equipment_instance_id="eq-1",
        manufacturer="Victron",
        model="Quattro-48-5000",
        protocol_digest=PROTOCOL,
        assigned_at="2026-09-12T06:20:00+00:00",
    )


class QualifiedAuthorityBridgeTests(unittest.TestCase):
    def test_verified_active_projection_and_revocation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = FieldPilotCustodyStore(Path(tmp) / "custody")
            store.enroll_partner(partner())
            store.enroll_technician(technician())
            store.assign_capture(assignment(), required_protocol_digest=PROTOCOL)
            bridge = QualifiedFieldPilotAuthorityBridge(
                store,
                required_protocol_digest=PROTOCOL,
            )
            rows = bridge.assignments_for_technician("tech-1")
            self.assertEqual(
                [row["assignment_id"] for row in rows],
                ["assignment-1"],
            )
            status = bridge.authority_status(
                technician_id="tech-1",
                assignment_id="assignment-1",
            )
            self.assertTrue(status["partner_active"])
            self.assertTrue(status["technician_active"])
            self.assertTrue(status["assignment_active"])
            self.assertEqual(len(status["status_sha256"]), 64)

            store.revoke_partner(
                "org-1",
                revocation_reference="revocation:1",
                reason="pilot ended",
            )
            self.assertEqual(bridge.assignments_for_technician("tech-1"), [])
            revoked = bridge.authority_status(
                technician_id="tech-1",
                assignment_id="assignment-1",
            )
            self.assertFalse(revoked["partner_active"])
            self.assertFalse(revoked["technician_active"])
            self.assertFalse(revoked["assignment_active"])

    def test_external_signer_uses_out_of_release_0600_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            release = root / "release"
            release.mkdir()
            key_path = root / "authority.pem"
            private = Ed25519PrivateKey.generate()
            key_path.write_bytes(
                private.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )
            os.chmod(key_path, 0o600)
            signer = ExternalEd25519Signer(
                "assignment-authority-1",
                key_path,
                release,
            )
            payload = {"schema": "example", "active": True}
            envelope = signer.sign_envelope(
                payload,
                schema="signed.example.v1",
            )
            signature = base64.b64decode(
                envelope["signature"]["value_base64"]
            )
            private.public_key().verify(signature, canonical_bytes(payload))
            self.assertNotIn("private", str(envelope).lower())


if __name__ == "__main__":
    unittest.main()
