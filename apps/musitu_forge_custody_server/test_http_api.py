from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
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
from .http_api import ForgeMobileAuthorityRuntime, ForgeMobileAuthorityServer
from .session_authority import DeviceSessionAuthority

PROTOCOL = "a" * 64


def setup_custody(root: Path) -> FieldPilotCustodyStore:
    store = FieldPilotCustodyStore(root / "custody")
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
    return store


class ApiTests(unittest.TestCase):
    def test_activation_signed_assignment_and_revocation_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            release = root / "release"
            release.mkdir()
            store = setup_custody(root)
            bridge = QualifiedFieldPilotAuthorityBridge(
                store,
                required_protocol_digest=PROTOCOL,
            )
            code = "activation-code-with-at-least-24-chars"
            registry = root / "activation.json"
            registry.write_text(
                json.dumps(
                    {
                        "schema": "musitu.forge.activation_registry.v1",
                        "activations": [
                            {
                                "activation_code_sha256": hashlib.sha256(
                                    code.encode()
                                ).hexdigest(),
                                "technician_id": "tech-1",
                                "not_after": (
                                    datetime.now(timezone.utc)
                                    + timedelta(hours=2)
                                ).isoformat(),
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            os.chmod(registry, 0o600)
            key_path = root / "signer.pem"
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
                "assignment-key",
                key_path,
                release,
            )
            sessions = DeviceSessionAuthority(
                bridge=bridge,
                activation_registry_path=registry,
                state_root=root / "state",
                release_root=release,
            )
            runtime = ForgeMobileAuthorityRuntime(
                bridge=bridge,
                sessions=sessions,
                assignment_signer=signer,
                review_signer=signer,
            )
            server = ForgeMobileAuthorityServer(("127.0.0.1", 0), runtime)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            conn = http.client.HTTPConnection(
                "127.0.0.1",
                server.server_address[1],
                timeout=5,
            )
            try:
                headers = {
                    "Content-Type": "application/json",
                    "X-MUSITU-Client-Protocol": PROTOCOL,
                }
                conn.request(
                    "POST",
                    "/v1/device/session",
                    body=json.dumps(
                        {
                            "schema": "musitu.forge.device_activation_request.v1",
                            "activation_code": code,
                            "device_label": "test-device",
                            "protocol_digest": PROTOCOL,
                        }
                    ),
                    headers=headers,
                )
                response = conn.getresponse()
                body = json.loads(response.read())
                self.assertEqual(response.status, 201)
                token = body["access_token"]
                auth = {
                    "Authorization": f"Bearer {token}",
                    "X-MUSITU-Client-Protocol": PROTOCOL,
                }
                conn.request(
                    "GET",
                    "/v1/field/assignments?technician_id=tech-1",
                    headers=auth,
                )
                response = conn.getresponse()
                batch = json.loads(response.read())
                self.assertEqual(response.status, 200)
                signed = batch["assignments"][0]
                private.public_key().verify(
                    base64.b64decode(signed["signature"]["value_base64"]),
                    canonical_bytes(signed["payload"]),
                )

                conn.request(
                    "GET",
                    "/v1/field/review-status?technician_id=tech-1",
                    headers=auth,
                )
                response = conn.getresponse()
                review_status = json.loads(response.read())
                self.assertEqual(response.status, 200)
                self.assertEqual(
                    review_status["schema"],
                    "musitu.forge.signed_review_authority_status.v1",
                )
                private.public_key().verify(
                    base64.b64decode(
                        review_status["signature"]["value_base64"]
                    ),
                    canonical_bytes(review_status["payload"]),
                )
                self.assertFalse(
                    review_status["payload"]["expert_review_authority_configured"]
                )
                self.assertEqual(
                    review_status["payload"]["active_credential_record_count"],
                    0,
                )
                self.assertFalse(
                    review_status["payload"]["episode_consensus_accepted"]
                )

                conn.request(
                    "GET",
                    "/v1/field/authority-status?technician_id=tech-1&assignment_id=assignment-1",
                    headers=auth,
                )
                response = conn.getresponse()
                signed_status = json.loads(response.read())
                self.assertEqual(response.status, 200)
                self.assertEqual(
                    signed_status["schema"],
                    "musitu.forge.signed_authority_status.v1",
                )
                private.public_key().verify(
                    base64.b64decode(
                        signed_status["signature"]["value_base64"]
                    ),
                    canonical_bytes(signed_status["payload"]),
                )
                self.assertTrue(signed_status["payload"]["partner_active"])
                self.assertTrue(signed_status["payload"]["technician_active"])
                self.assertTrue(signed_status["payload"]["assignment_active"])

                store.revoke_partner(
                    "org-1",
                    revocation_reference="rev:1",
                    reason="ended",
                )
                conn.request(
                    "GET",
                    "/v1/field/authority-status?technician_id=tech-1&assignment_id=assignment-1",
                    headers=auth,
                )
                response = conn.getresponse()
                revoked = json.loads(response.read())
                self.assertEqual(response.status, 200)
                self.assertEqual(
                    revoked["schema"],
                    "musitu.forge.signed_authority_status.v1",
                )
                private.public_key().verify(
                    base64.b64decode(revoked["signature"]["value_base64"]),
                    canonical_bytes(revoked["payload"]),
                )
                self.assertFalse(revoked["payload"]["partner_active"])
                self.assertFalse(revoked["payload"]["technician_active"])
                self.assertFalse(revoked["payload"]["assignment_active"])

                conn.request(
                    "GET",
                    "/v1/field/assignments?technician_id=tech-1",
                    headers=auth,
                )
                response = conn.getresponse()
                response.read()
                self.assertEqual(response.status, 401)
            finally:
                conn.close()
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
