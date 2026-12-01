from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
import tempfile
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from core.forge1.field_dataset import FieldDatasetAsset, FieldDatasetManifest, load_field_manifest

_SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,179}$")
_IMAGE_SUFFIXES = {".jpg", ".jpeg", ".png", ".webp", ".heic"}
_ALLOWED_IMAGE_REQUIREMENTS = {
    ("healthy", "full_equipment"),
    ("healthy", "label_closeup"),
    ("healthy", "display_closeup"),
    ("fault", "display_closeup"),
    ("fault", "terminals"),
    ("post_repair", "display_closeup"),
    ("post_repair", "full_equipment"),
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _private_dir(path: Path) -> None:
    if path.exists() and path.is_symlink():
        raise ValueError("field_dataset_state_symlink_rejected")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path, 0o700)


def _read_private_json(path: Path) -> dict[str, Any]:
    if not path.is_file() or path.is_symlink() or stat.S_IMODE(path.stat().st_mode) != 0o600:
        raise PermissionError("field_dataset_source_record_invalid")
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("field_dataset_source_record_object_required")
    return raw


def _write_private_bytes(path: Path, data: bytes) -> None:
    _private_dir(path.parent)
    if path.exists():
        if not path.is_file() or path.is_symlink() or stat.S_IMODE(path.stat().st_mode) != 0o600:
            raise PermissionError("field_dataset_asset_state_invalid")
        if hashlib.sha256(path.read_bytes()).hexdigest() != hashlib.sha256(data).hexdigest():
            raise ValueError("field_dataset_asset_existing_binding_mismatch")
        return
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_private_json_replace(path: Path, payload: Mapping[str, Any]) -> None:
    _private_dir(path.parent)
    if path.exists() and path.is_symlink():
        raise ValueError("field_dataset_manifest_symlink_rejected")
    data = (json.dumps(dict(payload), indent=2, sort_keys=True) + "\n").encode("utf-8")
    fd, temporary = tempfile.mkstemp(prefix=".tmp-manifest-", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(temporary, path)
        os.chmod(path, 0o600)
    finally:
        if fd >= 0:
            os.close(fd)
        if os.path.exists(temporary):
            os.unlink(temporary)


def _canonical_sha(payload: Mapping[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(dict(payload), sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")
    ).hexdigest()


class FieldDatasetAdmissionStore:
    """Admit only server-sealed still-image custody into V9 external_probe.

    Transport custody and field-dataset admission remain distinct. This store
    never creates partner rights, never admits raw source video, and never puts
    field assets into training splits.
    """

    MANIFEST = "FIELD_DATASET_MANIFEST.json"

    def __init__(self, *, root: str | Path, upload_root: str | Path, bridge: Any, receipt_signer: Any, release_root: str | Path | None = None) -> None:
        self.root = Path(root).expanduser().resolve()
        self.upload_root = Path(upload_root).expanduser().resolve()
        self.bridge = bridge
        self.receipt_signer = receipt_signer
        if release_root is not None:
            release = Path(release_root).expanduser().resolve()
            for candidate in (self.root, self.upload_root):
                try:
                    candidate.relative_to(release)
                except ValueError:
                    pass
                else:
                    raise ValueError("field_dataset_state_must_be_outside_release")
        _private_dir(self.root)
        _private_dir(self.root / "assets")
        if not self.upload_root.is_dir() or self.upload_root.is_symlink():
            raise ValueError("upload_custody_root_invalid")
        self.manifest_path = self.root / self.MANIFEST
        if self.manifest_path.exists():
            if self.manifest_path.is_symlink() or stat.S_IMODE(self.manifest_path.stat().st_mode) != 0o600:
                raise PermissionError("field_dataset_manifest_state_invalid")
            manifest = load_field_manifest(self.manifest_path, verify_digest=True)
            problems = tuple(manifest.validate())
            if problems:
                raise ValueError("field_dataset_manifest_invalid:" + ",".join(problems))

    def _sealed_upload(self, evidence_id: str, technician_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
        evidence_id = str(evidence_id or "").strip()
        technician_id = str(technician_id or "").strip()
        if not _SAFE_ID.fullmatch(evidence_id):
            raise ValueError("evidence_id_invalid")
        if not _SAFE_ID.fullmatch(technician_id):
            raise ValueError("technician_id_invalid")
        sessions = self.upload_root / "sessions"
        matches: list[dict[str, Any]] = []
        for path in sorted(sessions.glob("*.json")):
            row = _read_private_json(path)
            if row.get("evidence_id") == evidence_id:
                matches.append(row)
        if not matches:
            raise ValueError("server_sealed_evidence_not_found")
        if len(matches) != 1:
            raise ValueError("server_sealed_evidence_session_ambiguous")
        record = matches[0]
        if record.get("state") != "SERVER_SEALED":
            raise ValueError("evidence_not_server_sealed")
        if record.get("technician_id") != technician_id:
            raise PermissionError("sealed_evidence_technician_mismatch")
        receipt_name = hashlib.sha256(evidence_id.encode("utf-8")).hexdigest() + ".json"
        signed = _read_private_json(self.upload_root / "receipts" / receipt_name)
        if signed.get("schema") != "musitu.forge.signed_custody_receipt.v1":
            raise ValueError("sealed_receipt_schema_invalid")
        receipt = signed.get("receipt")
        signature = signed.get("signature")
        if not isinstance(receipt, Mapping):
            raise ValueError("sealed_receipt_payload_invalid")
        if not isinstance(signature, Mapping):
            raise ValueError("sealed_receipt_signature_invalid")
        if signature.get("algorithm") != "Ed25519" or signature.get("key_id") != self.receipt_signer.key_id:
            raise ValueError("sealed_receipt_signature_authority_mismatch")
        try:
            signature_bytes = base64.b64decode(str(signature.get("value_base64") or ""), validate=True)
        except Exception as exc:
            raise ValueError("sealed_receipt_signature_base64_invalid") from exc
        if len(signature_bytes) != 64:
            raise ValueError("sealed_receipt_signature_length_invalid")
        canonical_receipt = json.dumps(dict(receipt), sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")
        try:
            self.receipt_signer._key().public_key().verify(signature_bytes, canonical_receipt)  # noqa: SLF001
        except Exception as exc:
            raise ValueError("sealed_receipt_signature_verification_failed") from exc
        for field in ("evidence_id", "asset_sha256", "envelope_sha256", "manifest_sha256"):
            if str(receipt.get(field) or "") != str(record.get(field) or ""):
                raise ValueError(f"sealed_receipt_{field}_mismatch")
        if receipt.get("custody_status") != "SERVER_SEALED":
            raise ValueError("sealed_receipt_status_invalid")
        return record, dict(receipt)

    def _rights(self, record: Mapping[str, Any]) -> dict[str, Any]:
        manifest = record.get("manifest")
        if not isinstance(manifest, Mapping):
            raise ValueError("sealed_manifest_missing")
        assignment = manifest.get("assignment")
        if not isinstance(assignment, Mapping):
            raise ValueError("sealed_assignment_missing")
        technician_id = str(record.get("technician_id") or "")
        assignment_id = str(assignment.get("assignment_id") or "")
        status = self.bridge.authority_status(technician_id=technician_id, assignment_id=assignment_id)
        if not (status.get("partner_active") and status.get("technician_active") and status.get("assignment_active")):
            raise PermissionError("field_dataset_authority_inactive")
        partners, technicians, assignments = self.bridge._verified_state()  # noqa: SLF001
        org_id = str(assignment.get("organization_id") or "")
        partner = dict(partners.get(org_id) or {})
        tech = dict(technicians.get(technician_id) or {})
        assigned = dict(assignments.get(assignment_id) or {})
        if not partner.get("active") or not partner.get("evaluation_permission"):
            raise PermissionError("field_dataset_evaluation_rights_required")
        if not tech.get("active") or tech.get("organization_id") != org_id:
            raise PermissionError("field_dataset_technician_rights_mismatch")
        if assigned != dict(assignment):
            raise ValueError("field_dataset_assignment_custody_mismatch")
        return partner

    def _reassemble(self, record: Mapping[str, Any]) -> bytes:
        session_id = str(record.get("session_id") or "")
        chunk_count = int(record.get("chunk_count") or 0)
        byte_length = int(record.get("byte_length") or 0)
        if chunk_count <= 0 or byte_length <= 0:
            raise ValueError("sealed_chunk_geometry_invalid")
        root = self.upload_root / "sessions" / f"{session_id}.chunks"
        if not root.is_dir() or root.is_symlink():
            raise ValueError("sealed_chunk_root_invalid")
        data = bytearray()
        for index in range(chunk_count):
            path = root / f"{index:08d}.bin"
            if not path.is_file() or path.is_symlink() or stat.S_IMODE(path.stat().st_mode) != 0o600:
                raise PermissionError("sealed_chunk_invalid")
            data.extend(path.read_bytes())
        raw = bytes(data)
        if len(raw) != byte_length:
            raise ValueError("sealed_asset_length_mismatch")
        if hashlib.sha256(raw).hexdigest() != record.get("asset_sha256"):
            raise ValueError("sealed_asset_sha256_mismatch")
        return raw

    def _load_manifest(self) -> FieldDatasetManifest:
        if not self.manifest_path.exists():
            return FieldDatasetManifest(
                dataset_id="musitu-forge-server-sealed-field-evaluation",
                version="admission-00000000",
                assets=(),
                intended_use="MUSITU FORGE server-sealed field evaluation; external_probe only",
                split_policy={"mode": "external_probe_only", "training_admission": False},
                provenance={
                    "schema": "musitu.forge.field_dataset_admission_provenance.v1",
                    "protocol_digest": self.bridge.required_protocol_digest,
                    "source_custody": "SERVER_SEALED",
                    "rights_source": "qualified_field_pilot_custody",
                },
            )
        return load_field_manifest(self.manifest_path, verify_digest=True)

    def admit(self, *, evidence_id: str, technician_id: str) -> dict[str, Any]:
        record, receipt = self._sealed_upload(evidence_id, technician_id)
        if record.get("media_kind") != "image":
            raise ValueError("field_dataset_only_server_sealed_images_supported")
        rights = self._rights(record)
        manifest_payload = record.get("manifest")
        assert isinstance(manifest_payload, Mapping)
        manifest_copy = dict(manifest_payload)
        supplied_manifest_sha = str(manifest_copy.pop("manifest_sha256", ""))
        if supplied_manifest_sha != str(record.get("manifest_sha256") or ""):
            raise ValueError("sealed_manifest_sha256_binding_mismatch")
        if _canonical_sha(manifest_copy) != supplied_manifest_sha:
            raise ValueError("sealed_manifest_sha256_mismatch")
        assignment = manifest_payload.get("assignment")
        assert isinstance(assignment, Mapping)
        phase = str(manifest_payload.get("phase") or "")
        view = str(manifest_payload.get("view") or "")
        if (phase, view) not in _ALLOWED_IMAGE_REQUIREMENTS:
            raise ValueError("field_dataset_image_requirement_invalid")
        if manifest_payload.get("permission_confirmed") is not True:
            raise ValueError("field_dataset_capture_permission_required")
        if manifest_payload.get("safety_confirmed") is not True:
            raise ValueError("field_dataset_safety_confirmation_required")
        if (phase, view) == ("fault", "terminals") and (
            manifest_payload.get("qualified_technician_confirmed") is not True
            or manifest_payload.get("deenergized_confirmed") is not True
        ):
            raise ValueError("field_dataset_terminal_safety_confirmation_required")
        captured_at = str(manifest_payload.get("captured_at") or "")
        try:
            captured_time = datetime.fromisoformat(captured_at.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("field_dataset_captured_at_invalid") from exc
        if captured_time.tzinfo is None:
            raise ValueError("field_dataset_captured_at_timezone_required")
        privacy = manifest_payload.get("privacy_review")
        if not isinstance(privacy, Mapping):
            raise ValueError("field_dataset_privacy_review_required")
        if (
            privacy.get("status") != "APPROVED"
            or privacy.get("human_review_confirmed") is not True
            or privacy.get("metadata_reencoded") is not True
            or privacy.get("sanitized_sha256") != record.get("asset_sha256")
        ):
            raise ValueError("field_dataset_privacy_binding_invalid")
        raw = self._reassemble(record)

        original_name = str(manifest_payload.get("original_name") or "")
        suffix = Path(original_name).suffix.lower()
        if suffix not in _IMAGE_SUFFIXES:
            suffix = ".img"
        source_sha = str(record["asset_sha256"])
        asset_path = self.root / "assets" / f"{source_sha}{suffix}"
        _write_private_bytes(asset_path, raw)

        tags = [
            "real_field",
            "phone_capture",
            f"phase:{manifest_payload.get('phase')}",
            f"view:{manifest_payload.get('view')}",
            f"partner_org:{assignment.get('organization_id')}",
            "server_sealed",
            "evaluation_external_probe",
        ]
        if manifest_payload.get("qualified_technician_confirmed") is True:
            tags.append("qualified_technician")
        if manifest_payload.get("deenergized_confirmed") is True:
            tags.append("deenergized_confirmed")
        if rights.get("training_permission") is True:
            tags.append("partner_training_permission_recorded_not_admitted")
        if rights.get("redistribution_permission") is True:
            tags.append("partner_redistribution_permission_recorded")

        asset = FieldDatasetAsset(
            asset_id=str(record["evidence_id"]),
            uri=str(asset_path),
            split="external_probe",
            media_kind="image",
            license=str(rights.get("agreement_reference") or ""),
            attribution=str(rights.get("legal_name") or ""),
            manufacturer=str(assignment.get("manufacturer") or ""),
            model=str(assignment.get("model") or ""),
            equipment_type="",
            annotations_uri="",
            domain_tags=tuple(tags),
            source_sha256=source_sha,
            site_id=str(assignment.get("site_id") or ""),
            equipment_instance_id=str(assignment.get("equipment_instance_id") or ""),
            capture_session_id=str(assignment.get("assignment_id") or ""),
            captured_at=str(manifest_payload.get("captured_at") or ""),
            contributor_id=technician_id,
            annotation_status="unreviewed",
        )

        current = self._load_manifest()
        existing = next((row for row in current.assets if row.asset_id == asset.asset_id), None)
        if existing is not None:
            if asdict(existing) != asdict(asset):
                raise ValueError("field_dataset_asset_id_binding_mismatch")
            updated = current
        else:
            count = len(current.assets) + 1
            updated = FieldDatasetManifest(
                dataset_id=current.dataset_id,
                version=f"admission-{count:08d}",
                assets=tuple(current.assets) + (asset,),
                intended_use=current.intended_use,
                split_policy=dict(current.split_policy),
                provenance=dict(current.provenance),
            )
            problems = tuple(updated.validate())
            if problems:
                raise ValueError("field_dataset_admission_invalid:" + ",".join(problems))
            _write_private_json_replace(self.manifest_path, updated.as_dict())

        payload = {
            "schema": "musitu.forge.field_dataset_admission.v1",
            "status": "ADMITTED_EXTERNAL_PROBE",
            "evidence_id": str(record["evidence_id"]),
            "asset_id": asset.asset_id,
            "source_sha256": asset.source_sha256,
            "split": asset.split,
            "dataset_id": updated.dataset_id,
            "dataset_version": updated.version,
            "field_dataset_manifest_digest": updated.digest,
            "organization_id": str(assignment.get("organization_id") or ""),
            "agreement_sha256": str(rights.get("agreement_sha256") or ""),
            "rights_template_version": str(rights.get("rights_template_version") or ""),
            "evaluation_permission": bool(rights.get("evaluation_permission")),
            "training_permission_recorded": bool(rights.get("training_permission")),
            "training_admitted": False,
            "server_custody_receipt_id": str(receipt.get("receipt_id") or ""),
            "admitted_at": _now(),
        }
        return {**payload, "admission_sha256": _canonical_sha(payload)}
