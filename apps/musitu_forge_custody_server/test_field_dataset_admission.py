from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.forge1.field_dataset import load_field_manifest
from core.forge1.field_pilot_custody import (
    CaptureAssignmentEvidence,
    FieldPilotCustodyStore,
    PartnerEnrollmentEvidence,
    TechnicianEnrollmentEvidence,
)

from .authority_bridge import ExternalEd25519Signer, QualifiedFieldPilotAuthorityBridge
from .field_dataset_admission import FieldDatasetAdmissionStore

PROTOCOL = "c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de"


def _write600(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(value, bytes):
        data = value
    else:
        data = (
            json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n"
        ).encode("utf-8")
    path.write_bytes(data)
    os.chmod(path, 0o600)


def _custody(root: Path) -> tuple[FieldPilotCustodyStore, QualifiedFieldPilotAuthorityBridge]:
    store = FieldPilotCustodyStore(root / "custody")
    store.enroll_partner(
        PartnerEnrollmentEvidence(
            organization_id="org-1",
            legal_name="Synthetic Partner",
            agreement_reference="agreement:synthetic:1",
            agreement_sha256="a" * 64,
            rights_template_version="rights-v1",
            agreement_effective_at="2026-09-12T12:00:00+00:00",
            authorized_signatory_reference="signatory:synthetic:1",
            evaluation_permission=True,
            training_permission=False,
            redistribution_permission=False,
            retention_terms="synthetic-retention",
            revocation_terms="synthetic-revocation",
        )
    )
    store.enroll_technician(
        TechnicianEnrollmentEvidence(
            technician_id="tech-1",
            organization_id="org-1",
            qualification_reference="qualification:synthetic:1",
            qualification_sha256="b" * 64,
            qualification_scope=("solar",),
            safety_acknowledgement_reference="safety:synthetic:1",
            safety_acknowledgement_sha256="c" * 64,
            capture_training_completed_at="2026-09-12T12:05:00+00:00",
            device_id="device-1",
        )
    )
    store.assign_capture(
        CaptureAssignmentEvidence(
            assignment_id="assignment-1",
            organization_id="org-1",
            technician_id="tech-1",
            site_id="site-1",
            equipment_instance_id="equipment-1",
            manufacturer="Victron",
            model="Quattro",
            protocol_digest=PROTOCOL,
            assigned_at="2026-09-12T12:10:00+00:00",
        ),
        required_protocol_digest=PROTOCOL,
    )
    return store, QualifiedFieldPilotAuthorityBridge(
        store,
        required_protocol_digest=PROTOCOL,
    )


def _signer(root: Path) -> ExternalEd25519Signer:
    key_path = root / "receipt-key.pem"
    private = Ed25519PrivateKey.generate()
    key_path.write_bytes(
        private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    os.chmod(key_path, 0o600)
    return ExternalEd25519Signer("receipt-test-key", key_path)


def _sealed_upload(
    root: Path,
    signer: ExternalEd25519Signer,
) -> tuple[Path, str]:
    upload = root / "uploads"
    (upload / "sessions").mkdir(parents=True)
    (upload / "receipts").mkdir()
    os.chmod(upload, 0o700)
    os.chmod(upload / "sessions", 0o700)
    os.chmod(upload / "receipts", 0o700)

    raw = b"\x89PNG\r\n\x1a\nMUSITU-SYNTHETIC-IMAGE"
    asset_sha = hashlib.sha256(raw).hexdigest()
    assignment = {
        "assignment_id": "assignment-1",
        "organization_id": "org-1",
        "technician_id": "tech-1",
        "site_id": "site-1",
        "equipment_instance_id": "equipment-1",
        "manufacturer": "Victron",
        "model": "Quattro",
        "protocol_digest": PROTOCOL,
        "assigned_at": "2026-09-12T12:10:00+00:00",
        "fault_episode_requested": True,
        "temporal_sequence_requested": True,
    }
    manifest = {
        "schema": "musitu.forge.client.local_evidence_candidate.v1",
        "custody_status": "LOCAL_UNSEALED",
        "evidence_id": "evidence-1",
        "assignment": assignment,
        "asset_sha256": asset_sha,
        "byte_length": len(raw),
        "original_name": "capture.png",
        "media_kind": "image",
        "phase": "healthy",
        "view": "full_equipment",
        "captured_at": "2026-09-12T12:11:00+00:00",
        "permission_confirmed": True,
        "safety_confirmed": True,
        "qualified_technician_confirmed": False,
        "deenergized_confirmed": False,
        "privacy_review": {
            "status": "APPROVED",
            "human_review_confirmed": True,
            "metadata_reencoded": True,
            "sanitized_sha256": asset_sha,
        },
        "envelope_sha256": "d" * 64,
        "queue_schema": "musitu.forge.encrypted_offline_queue.v1",
        "client_extensions": {},
    }
    manifest_sha = hashlib.sha256(
        json.dumps(
            manifest,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    manifest["manifest_sha256"] = manifest_sha
    session_id = "S" * 24
    record = {
        "schema": "musitu.forge.upload_session_record.v1",
        "session_id": session_id,
        "technician_id": "tech-1",
        "evidence_id": "evidence-1",
        "manifest": manifest,
        "manifest_sha256": manifest_sha,
        "asset_sha256": asset_sha,
        "envelope_sha256": "d" * 64,
        "media_kind": "image",
        "byte_length": len(raw),
        "chunk_size": 524288,
        "chunk_count": 1,
        "next_chunk_index": 1,
        "created_at": "2026-09-12T12:12:00+00:00",
        "expires_at": "2026-09-12T15:12:00+00:00",
        "state": "SERVER_SEALED",
        "authority_snapshot_sha256": "e" * 64,
        "receipt_id": "receipt-1",
    }
    _write600(upload / "sessions" / "session.json", record)
    chunks = upload / "sessions" / f"{session_id}.chunks"
    chunks.mkdir()
    os.chmod(chunks, 0o700)
    _write600(chunks / "00000000.bin", raw)

    receipt = {
        "schema": "musitu.forge.custody_receipt.v1",
        "receipt_id": "receipt-1",
        "evidence_id": "evidence-1",
        "asset_sha256": asset_sha,
        "envelope_sha256": "d" * 64,
        "manifest_sha256": manifest_sha,
        "custody_status": "SERVER_SEALED",
        "committed_at": "2026-09-12T12:13:00+00:00",
    }
    signed = signer.sign_envelope(
        receipt,
        schema="musitu.forge.signed_custody_receipt.v1",
    )
    response = {
        "schema": signed["schema"],
        "receipt": signed["payload"],
        "signature": signed["signature"],
    }
    receipt_name = hashlib.sha256(b"evidence-1").hexdigest() + ".json"
    _write600(upload / "receipts" / receipt_name, response)
    return upload, asset_sha


class FieldDatasetAdmissionTests(unittest.TestCase):
    def test_server_sealed_image_is_external_probe_only_and_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            custody, bridge = _custody(root)
            signer = _signer(root)
            upload, asset_sha = _sealed_upload(root, signer)
            store = FieldDatasetAdmissionStore(
                root=root / "dataset",
                upload_root=upload,
                bridge=bridge,
                receipt_signer=signer,
            )

            first = store.admit(evidence_id="evidence-1", technician_id="tech-1")
            second = store.admit(evidence_id="evidence-1", technician_id="tech-1")
            self.assertEqual(first["status"], "ADMITTED_EXTERNAL_PROBE")
            self.assertEqual(first["split"], "external_probe")
            self.assertFalse(first["training_admitted"])
            self.assertFalse(first["training_permission_recorded"])
            self.assertEqual(first["source_sha256"], asset_sha)
            self.assertEqual(
                first["field_dataset_manifest_digest"],
                second["field_dataset_manifest_digest"],
            )

            manifest = load_field_manifest(
                root / "dataset" / "FIELD_DATASET_MANIFEST.json"
            )
            self.assertEqual(manifest.validate(), ())
            self.assertEqual(len(manifest.assets), 1)
            asset = manifest.assets[0]
            self.assertEqual(asset.split, "external_probe")
            self.assertIn("real_field", asset.domain_tags)
            self.assertIn("phone_capture", asset.domain_tags)
            self.assertEqual(asset.license, "agreement:synthetic:1")
            self.assertEqual(asset.source_sha256, asset_sha)

            custody.revoke_partner(
                "org-1",
                revocation_reference="revocation:synthetic:1",
                reason="synthetic end",
            )
            with self.assertRaises(PermissionError):
                store.admit(evidence_id="evidence-1", technician_id="tech-1")

    def test_tampered_signed_receipt_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _, bridge = _custody(root)
            signer = _signer(root)
            upload, _ = _sealed_upload(root, signer)
            receipt_name = hashlib.sha256(b"evidence-1").hexdigest() + ".json"
            receipt_path = upload / "receipts" / receipt_name
            signed = json.loads(receipt_path.read_text(encoding="utf-8"))
            signed["receipt"]["custody_status"] = "ALTERED"
            _write600(receipt_path, signed)

            store = FieldDatasetAdmissionStore(
                root=root / "dataset",
                upload_root=upload,
                bridge=bridge,
                receipt_signer=signer,
            )
            with self.assertRaisesRegex(
                ValueError,
                "sealed_receipt_signature_verification_failed",
            ):
                store.admit(evidence_id="evidence-1", technician_id="tech-1")


if __name__ == "__main__":
    unittest.main()
