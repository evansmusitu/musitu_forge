from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from .field_dataset_admission import FieldDatasetAdmissionStore
from .test_field_dataset_admission import (
    _custody,
    _sealed_upload,
    _signer,
    _write600,
)


class FieldDatasetAdmissionPolicyTests(unittest.TestCase):
    def _store(self, root: Path):
        _, bridge = _custody(root)
        signer = _signer(root)
        upload, _ = _sealed_upload(root, signer)
        store = FieldDatasetAdmissionStore(
            root=root / "dataset",
            upload_root=upload,
            bridge=bridge,
            receipt_signer=signer,
        )
        return store, upload, signer

    def test_sealed_manifest_content_tamper_is_rejected_even_when_old_digest_remains(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store, upload, _ = self._store(root)
            session_path = upload / "sessions" / "session.json"
            record = json.loads(session_path.read_text(encoding="utf-8"))
            record["manifest"]["view"] = "invented_view"
            _write600(session_path, record)
            with self.assertRaisesRegex(
                ValueError,
                "sealed_manifest_sha256_mismatch",
            ):
                store.admit(evidence_id="evidence-1", technician_id="tech-1")

    def test_signed_unknown_image_requirement_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store, upload, signer = self._store(root)
            session_path = upload / "sessions" / "session.json"
            record = json.loads(session_path.read_text(encoding="utf-8"))
            manifest = record["manifest"]
            manifest["view"] = "invented_view"
            without_sha = dict(manifest)
            without_sha.pop("manifest_sha256", None)
            manifest_sha = hashlib.sha256(
                json.dumps(
                    without_sha,
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            ).hexdigest()
            manifest["manifest_sha256"] = manifest_sha
            record["manifest_sha256"] = manifest_sha
            _write600(session_path, record)

            receipt_name = hashlib.sha256(b"evidence-1").hexdigest() + ".json"
            receipt_path = upload / "receipts" / receipt_name
            signed = json.loads(receipt_path.read_text(encoding="utf-8"))
            receipt = signed["receipt"]
            receipt["manifest_sha256"] = manifest_sha
            resigned = signer.sign_envelope(
                receipt,
                schema="musitu.forge.signed_custody_receipt.v1",
            )
            _write600(
                receipt_path,
                {
                    "schema": resigned["schema"],
                    "receipt": resigned["payload"],
                    "signature": resigned["signature"],
                },
            )

            with self.assertRaisesRegex(
                ValueError,
                "field_dataset_image_requirement_invalid",
            ):
                store.admit(evidence_id="evidence-1", technician_id="tech-1")

    def test_terminal_image_requires_qualified_and_deenergized_confirmations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store, upload, signer = self._store(root)
            session_path = upload / "sessions" / "session.json"
            record = json.loads(session_path.read_text(encoding="utf-8"))
            manifest = record["manifest"]
            manifest["phase"] = "fault"
            manifest["view"] = "terminals"
            manifest["qualified_technician_confirmed"] = False
            manifest["deenergized_confirmed"] = False
            without_sha = dict(manifest)
            without_sha.pop("manifest_sha256", None)
            manifest_sha = hashlib.sha256(
                json.dumps(
                    without_sha,
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            ).hexdigest()
            manifest["manifest_sha256"] = manifest_sha
            record["manifest_sha256"] = manifest_sha
            _write600(session_path, record)

            receipt_name = hashlib.sha256(b"evidence-1").hexdigest() + ".json"
            receipt_path = upload / "receipts" / receipt_name
            signed = json.loads(receipt_path.read_text(encoding="utf-8"))
            receipt = signed["receipt"]
            receipt["manifest_sha256"] = manifest_sha
            resigned = signer.sign_envelope(
                receipt,
                schema="musitu.forge.signed_custody_receipt.v1",
            )
            _write600(
                receipt_path,
                {
                    "schema": resigned["schema"],
                    "receipt": resigned["payload"],
                    "signature": resigned["signature"],
                },
            )

            with self.assertRaisesRegex(
                ValueError,
                "field_dataset_terminal_safety_confirmation_required",
            ):
                store.admit(evidence_id="evidence-1", technician_id="tech-1")


if __name__ == "__main__":
    unittest.main()
