from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping

from core.forge1.field_dataset import FieldDatasetAsset, FieldDatasetManifest

from .field_dataset_admission import (
    FieldDatasetAdmissionStore,
    _canonical_sha,
    _now,
    _write_private_bytes,
    _write_private_json_replace,
)

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_FRAME_RELATIVE = re.compile(r"^frames/frame-[0-9]{3}\.png$")
_VIDEO_REQUIREMENTS = {
    ("fault", "fault_walkaround"): (4, 10.0),
    ("intervention", "repair_step"): (2, 0.0),
    ("verification", "verification_run"): (4, 30.0),
}


class DerivedFieldDatasetAdmissionStore(FieldDatasetAdmissionStore):
    """Admit server-derived video frames into V9 external_probe only.

    Raw source video remains transport/source custody. Only exact derived PNG
    frames bound by the signed SERVER_SEALED receipt are projected into the V9
    field dataset as ``video_frame`` assets.
    """

    def __init__(
        self,
        *,
        derivation_root: str | Path,
        release_root: str | Path | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(release_root=release_root, **kwargs)
        self.derivation_root = Path(derivation_root).expanduser().resolve()
        if not self.derivation_root.is_dir() or self.derivation_root.is_symlink():
            raise ValueError("video_derivation_root_invalid")
        if release_root is not None:
            release = Path(release_root).expanduser().resolve()
            try:
                self.derivation_root.relative_to(release)
            except ValueError:
                pass
            else:
                raise ValueError("video_derivation_state_must_be_outside_release")

    def admit(self, *, evidence_id: str, technician_id: str) -> dict[str, Any]:
        record, receipt = self._sealed_upload(evidence_id, technician_id)
        if record.get("media_kind") == "image":
            return super().admit(evidence_id=evidence_id, technician_id=technician_id)
        if record.get("media_kind") != "video":
            raise ValueError("field_dataset_unsupported_server_sealed_media")

        rights = self._rights(record)
        manifest = record.get("manifest")
        if not isinstance(manifest, Mapping):
            raise ValueError("derived_frame_source_manifest_missing")
        assignment = manifest.get("assignment")
        if not isinstance(assignment, Mapping):
            raise ValueError("derived_frame_source_assignment_missing")

        source_manifest = dict(manifest)
        supplied_manifest_sha = str(source_manifest.pop("manifest_sha256", ""))
        if supplied_manifest_sha != str(record.get("manifest_sha256") or ""):
            raise ValueError("derived_frame_source_manifest_binding_mismatch")
        encoded = json.dumps(
            source_manifest,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            default=str,
        ).encode("utf-8")
        if not _SHA256.fullmatch(supplied_manifest_sha) or hashlib.sha256(encoded).hexdigest() != supplied_manifest_sha:
            raise ValueError("derived_frame_source_manifest_sha256_mismatch")

        plan = manifest.get("video_sequence_plan")
        if not isinstance(plan, Mapping):
            raise ValueError("derived_frame_sequence_plan_missing")
        plan_sha = str(plan.get("plan_sha256") or "")
        source_sha = str(record.get("asset_sha256") or "")
        if not _SHA256.fullmatch(plan_sha) or not _SHA256.fullmatch(source_sha):
            raise ValueError("derived_frame_source_binding_invalid")
        if receipt.get("video_sequence_plan_sha256") != plan_sha:
            raise ValueError("derived_frame_receipt_plan_mismatch")
        if receipt.get("video_sequence_derivation_status") != "DERIVED_AND_VALIDATED":
            raise ValueError("derived_frame_receipt_not_validated")

        derived = self._load_derived_manifest(source_sha=source_sha, plan_sha=plan_sha)
        self._validate_derived_bindings(record, receipt, plan, derived)
        assets = self._frame_assets(
            record=record,
            rights=rights,
            derived=derived,
            technician_id=technician_id,
        )
        updated = self._admit_frame_assets(assets)

        payload = {
            "schema": "musitu.forge.derived_field_dataset_admission.v1",
            "status": "ADMITTED_DERIVED_VIDEO_FRAMES_EXTERNAL_PROBE",
            "source_evidence_id": str(record["evidence_id"]),
            "source_asset_sha256": source_sha,
            "derived_frames_manifest_sha256": str(derived["manifest_sha256"]),
            "frame_asset_ids": [asset.asset_id for asset in assets],
            "derived_frame_count": len(assets),
            "split": "external_probe",
            "raw_video_admitted": False,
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

    def _load_derived_manifest(self, *, source_sha: str, plan_sha: str) -> dict[str, Any]:
        target = self.derivation_root / "derivations" / source_sha / plan_sha
        path = target / "DERIVED_FRAMES_MANIFEST.json"
        if (
            not path.is_file()
            or path.is_symlink()
            or stat.S_IMODE(path.stat().st_mode) != 0o600
        ):
            raise PermissionError("derived_frame_manifest_state_invalid")
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("derived_frame_manifest_object_required")
        supplied = str(raw.get("manifest_sha256") or "")
        unsigned = dict(raw)
        unsigned.pop("manifest_sha256", None)
        encoded = json.dumps(
            unsigned,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            default=str,
        ).encode("utf-8")
        if not _SHA256.fullmatch(supplied) or hashlib.sha256(encoded).hexdigest() != supplied:
            raise ValueError("derived_frame_manifest_sha256_mismatch")
        return raw

    def _validate_derived_bindings(
        self,
        record: Mapping[str, Any],
        receipt: Mapping[str, Any],
        plan: Mapping[str, Any],
        derived: Mapping[str, Any],
    ) -> None:
        source_sha = str(record.get("asset_sha256") or "")
        plan_sha = str(plan.get("plan_sha256") or "")
        manifest = record.get("manifest")
        assert isinstance(manifest, Mapping)
        phase = str(manifest.get("phase") or "")
        view = str(manifest.get("view") or "")
        requirement = _VIDEO_REQUIREMENTS.get((phase, view))
        if requirement is None:
            raise ValueError("derived_frame_requirement_unknown")
        minimum_count, minimum_span = requirement
        if derived.get("schema") != "musitu.forge.derived_frame_manifest.v1":
            raise ValueError("derived_frame_manifest_schema_invalid")
        if (
            derived.get("source_evidence_id") != record.get("evidence_id")
            or derived.get("source_asset_sha256") != source_sha
            or derived.get("video_sequence_plan_sha256") != plan_sha
            or derived.get("protocol_digest") != self.bridge.required_protocol_digest
            or derived.get("phase") != phase
            or derived.get("view") != view
        ):
            raise ValueError("derived_frame_manifest_source_binding_mismatch")
        if derived.get("derivation_status") != "DERIVED_AND_VALIDATED":
            raise ValueError("derived_frame_manifest_not_validated")
        frames = derived.get("frames")
        if not isinstance(frames, list):
            raise ValueError("derived_frame_manifest_frames_invalid")
        derived_count = int(derived.get("derived_frame_count") or 0)
        if derived_count != len(frames) or derived_count < minimum_count:
            raise ValueError("derived_frame_count_insufficient")
        if int(receipt.get("derived_frame_count") or 0) != derived_count:
            raise ValueError("derived_frame_receipt_count_mismatch")
        if receipt.get("derived_frames_manifest_sha256") != derived.get("manifest_sha256"):
            raise ValueError("derived_frame_receipt_manifest_mismatch")
        if receipt.get("video_derivation_runtime") != derived.get("runtime"):
            raise ValueError("derived_frame_receipt_runtime_mismatch")
        span = float(derived.get("v9_temporal_span_seconds") or 0.0)
        if span + 1e-9 < minimum_span:
            raise ValueError("derived_frame_temporal_span_insufficient")
        if float(receipt.get("v9_temporal_span_seconds") or 0.0) + 1e-9 < span:
            raise ValueError("derived_frame_receipt_temporal_span_mismatch")

    def _frame_assets(
        self,
        *,
        record: Mapping[str, Any],
        rights: Mapping[str, Any],
        derived: Mapping[str, Any],
        technician_id: str,
    ) -> tuple[FieldDatasetAsset, ...]:
        manifest = record["manifest"]
        assert isinstance(manifest, Mapping)
        assignment = manifest["assignment"]
        assert isinstance(assignment, Mapping)
        source_evidence_id = str(record["evidence_id"])
        source_capture_time = str(manifest.get("captured_at") or "")
        frames = derived["frames"]
        assert isinstance(frames, list)
        target = self.derivation_root / "derivations" / str(record["asset_sha256"]) / str(derived["video_sequence_plan_sha256"])
        assets: list[FieldDatasetAsset] = []
        seen_ids: set[str] = set()
        previous_offset = -1.0
        for ordinal, row in enumerate(frames):
            if not isinstance(row, Mapping):
                raise ValueError("derived_frame_row_invalid")
            asset_id = str(row.get("asset_id") or "")
            relative = str(row.get("relative_path") or "")
            sha = str(row.get("sha256") or "")
            byte_length = int(row.get("byte_length") or 0)
            source_frame_raw = row.get("source_frame_index")
            source_frame_index = int(source_frame_raw) if source_frame_raw is not None else -1
            offset = float(row.get("actual_offset_seconds") or 0.0)
            if (
                not asset_id.startswith(source_evidence_id + ":frame:")
                or asset_id in seen_ids
                or not _FRAME_RELATIVE.fullmatch(relative)
                or not _SHA256.fullmatch(sha)
                or byte_length <= 0
                or source_frame_index < 0
                or not (offset >= previous_offset)
            ):
                raise ValueError("derived_frame_row_binding_invalid")
            seen_ids.add(asset_id)
            previous_offset = offset
            source_path = target / relative
            if (
                not source_path.is_file()
                or source_path.is_symlink()
                or stat.S_IMODE(source_path.stat().st_mode) != 0o600
                or source_path.stat().st_size != byte_length
                or hashlib.sha256(source_path.read_bytes()).hexdigest() != sha
            ):
                raise ValueError("derived_frame_file_binding_invalid")
            captured_iso = str(row.get("captured_at") or "")
            try:
                parsed = datetime.fromisoformat(captured_iso.replace("Z", "+00:00"))
            except ValueError as exc:
                raise ValueError("derived_frame_timestamp_invalid") from exc
            if parsed.tzinfo is None:
                raise ValueError("derived_frame_timestamp_timezone_required")

            destination = self.root / "assets" / f"{sha}.png"
            _write_private_bytes(destination, source_path.read_bytes())
            tags = [
                "real_field",
                "phone_capture",
                f"phase:{manifest.get('phase')}",
                f"view:{manifest.get('view')}",
                f"partner_org:{assignment.get('organization_id')}",
                "server_sealed_source",
                "server_derived_frame",
                "evaluation_external_probe",
                f"source_video_evidence:{source_evidence_id}",
            ]
            if manifest.get("qualified_technician_confirmed") is True:
                tags.append("qualified_technician")
            if rights.get("training_permission") is True:
                tags.append("partner_training_permission_recorded_not_admitted")
            assets.append(
                FieldDatasetAsset(
                    asset_id=asset_id,
                    uri=str(destination),
                    split="external_probe",
                    media_kind="video_frame",
                    license=str(rights.get("agreement_reference") or ""),
                    attribution=str(rights.get("legal_name") or ""),
                    manufacturer=str(assignment.get("manufacturer") or ""),
                    model=str(assignment.get("model") or ""),
                    equipment_type="",
                    annotations_uri="",
                    domain_tags=tuple(tags),
                    source_sha256=sha,
                    site_id=str(assignment.get("site_id") or ""),
                    equipment_instance_id=str(assignment.get("equipment_instance_id") or ""),
                    capture_session_id=str(assignment.get("assignment_id") or ""),
                    captured_at=f"{source_capture_time}+{offset:.6f}s",
                    contributor_id=technician_id,
                    annotation_status="unreviewed",
                    sequence_id=source_evidence_id,
                    frame_index=source_frame_index,
                    parent_asset_id=source_evidence_id,
                )
            )
        return tuple(assets)

    def _admit_frame_assets(self, assets: tuple[FieldDatasetAsset, ...]) -> FieldDatasetManifest:
        if not assets:
            raise ValueError("derived_frame_assets_empty")
        current = self._load_manifest()
        by_id = {asset.asset_id: asset for asset in current.assets}
        existing = [asset.asset_id in by_id for asset in assets]
        if any(existing) and not all(existing):
            raise ValueError("derived_frame_partial_admission_state")
        if all(existing):
            for asset in assets:
                if asdict(by_id[asset.asset_id]) != asdict(asset):
                    raise ValueError("derived_frame_asset_id_binding_mismatch")
            return current

        updated = FieldDatasetManifest(
            dataset_id=current.dataset_id,
            version=f"admission-{len(current.assets) + len(assets):08d}",
            assets=tuple(current.assets) + assets,
            intended_use=current.intended_use,
            split_policy=dict(current.split_policy),
            provenance=dict(current.provenance),
        )
        problems = tuple(updated.validate())
        if problems:
            raise ValueError("derived_frame_dataset_admission_invalid:" + ",".join(problems))
        _write_private_json_replace(self.manifest_path, updated.as_dict())
        return updated
