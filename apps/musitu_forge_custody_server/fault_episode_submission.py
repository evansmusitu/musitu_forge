from __future__ import annotations

import re
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

from core.forge1.field_dataset import FieldDatasetManifest, load_field_manifest
from core.forge1.field_pilot import (
    FaultEpisodeLedger,
    FieldFaultEpisode,
    RepairOutcomeEvidence,
)

_SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,179}$")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _ids(value: Any, name: str, *, required: bool = True) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise ValueError(f"{name}_list_required")
    if required and not value:
        raise ValueError(f"{name}_required")
    if len(value) > 128:
        raise ValueError(f"{name}_too_many")
    rows = tuple(str(item or "").strip() for item in value)
    if any(not _SAFE_ID.fullmatch(item) for item in rows):
        raise ValueError(f"{name}_unsafe")
    if len(set(rows)) != len(rows):
        raise ValueError(f"{name}_duplicate")
    return rows


def _text(value: Any, name: str, *, maximum: int) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"{name}_required")
    if len(text) > maximum:
        raise ValueError(f"{name}_too_long")
    return text


def _sequence_offset(value: str) -> float | None:
    if "+" not in value or not value.endswith("s"):
        return None
    try:
        return float(value.rsplit("+", 1)[1][:-1])
    except ValueError:
        return None


class FaultEpisodeSubmissionStore:
    """Submit V9 fault episodes using already-admitted field-dataset evidence.

    Physical identity, contributor identity, sequence references, and repair
    verification duration are derived from the qualified dataset. The caller
    cannot supply or override those trust-bearing fields.
    """

    def __init__(
        self,
        *,
        root: str | Path,
        field_dataset_manifest_path: str | Path,
        release_root: str | Path | None = None,
    ) -> None:
        self.root = Path(root).expanduser().resolve()
        self.manifest_path = Path(field_dataset_manifest_path).expanduser().resolve()
        if not self.manifest_path.is_file() or self.manifest_path.is_symlink():
            raise ValueError("fault_episode_field_dataset_manifest_invalid")
        if stat.S_IMODE(self.manifest_path.stat().st_mode) != 0o600:
            raise PermissionError("fault_episode_field_dataset_manifest_permissions")
        if release_root is not None:
            release = Path(release_root).expanduser().resolve()
            for candidate in (self.root, self.manifest_path):
                try:
                    candidate.relative_to(release)
                except ValueError:
                    pass
                else:
                    raise ValueError("fault_episode_state_must_be_outside_release")
        self.ledger = FaultEpisodeLedger(self.root)
        problems = tuple(self.ledger.verify_ledger())
        if problems:
            raise ValueError("fault_episode_existing_ledger_invalid:" + ",".join(problems))

    def _manifest(self) -> FieldDatasetManifest:
        manifest = load_field_manifest(self.manifest_path, verify_digest=True)
        problems = tuple(manifest.validate())
        if problems:
            raise ValueError("fault_episode_field_dataset_invalid:" + ",".join(problems))
        return manifest

    def submit(self, *, technician_id: str, body: Mapping[str, Any]) -> dict[str, Any]:
        if body.get("schema") != "musitu.forge.fault_episode_submission.v1":
            raise ValueError("fault_episode_submission_schema_invalid")
        technician = str(technician_id or "").strip()
        if not _SAFE_ID.fullmatch(technician):
            raise ValueError("fault_episode_technician_id_invalid")
        episode_id = str(body.get("episode_id") or "").strip()
        if not _SAFE_ID.fullmatch(episode_id):
            raise ValueError("fault_episode_id_invalid")
        expected_prior = int(body.get("expected_prior_revision") or 0)
        prior = self.ledger._rows(episode_id)  # noqa: SLF001 - optimistic revision guard
        if expected_prior != len(prior):
            raise ValueError("fault_episode_revision_conflict")

        healthy = _ids(body.get("healthy_asset_ids"), "healthy_asset_ids")
        fault = _ids(body.get("fault_asset_ids"), "fault_asset_ids")
        intervention = _ids(body.get("intervention_asset_ids"), "intervention_asset_ids")
        post_repair = _ids(body.get("post_repair_asset_ids"), "post_repair_asset_ids")
        verification = _ids(body.get("verification_asset_ids"), "verification_asset_ids")
        all_ids = healthy + fault + intervention + post_repair + verification
        if len(set(all_ids)) != len(all_ids):
            raise ValueError("fault_episode_asset_reused_across_phases")

        manifest = self._manifest()
        by_id = {asset.asset_id: asset for asset in manifest.assets}
        selected = []
        for asset_id in all_ids:
            asset = by_id.get(asset_id)
            if asset is None:
                raise ValueError(f"fault_episode_unknown_asset:{asset_id}")
            if asset.split != "external_probe":
                raise ValueError(f"fault_episode_asset_not_external_probe:{asset_id}")
            selected.append(asset)
        first = selected[0]
        if not first.site_id or not first.equipment_instance_id:
            raise ValueError("fault_episode_physical_identity_missing")
        for asset in selected:
            if asset.site_id != first.site_id or asset.equipment_instance_id != first.equipment_instance_id:
                raise ValueError("fault_episode_physical_identity_mismatch")
            if asset.contributor_id != technician:
                raise PermissionError("fault_episode_contributor_mismatch")
            if asset.manufacturer != first.manufacturer or asset.model != first.model:
                raise ValueError("fault_episode_equipment_identity_mismatch")

        verification_seconds = self._verification_seconds(
            [by_id[asset_id] for asset_id in verification]
        )
        outcome_raw = body.get("outcome")
        if not isinstance(outcome_raw, Mapping):
            raise ValueError("repair_outcome_object_required")
        outcome_name = str(outcome_raw.get("outcome") or "").strip()
        recurrence = outcome_raw.get("recurrence_observed")
        if recurrence is not None and not isinstance(recurrence, bool):
            raise ValueError("repair_outcome_recurrence_invalid")
        measurements = outcome_raw.get("measurements") or {}
        if not isinstance(measurements, Mapping):
            raise ValueError("repair_outcome_measurements_invalid")
        notes = str(outcome_raw.get("notes") or "")
        if len(notes) > 4000:
            raise ValueError("repair_outcome_notes_too_long")
        outcome = RepairOutcomeEvidence(
            outcome=outcome_name,
            verified_at=_now(),
            verification_seconds=verification_seconds,
            verification_asset_ids=verification,
            measurements=dict(measurements),
            recurrence_observed=bool(recurrence),
            notes=notes,
        )

        repair_actions_raw = body.get("repair_actions")
        if not isinstance(repair_actions_raw, list) or not repair_actions_raw:
            raise ValueError("repair_actions_required")
        if len(repair_actions_raw) > 32:
            raise ValueError("repair_actions_too_many")
        repair_actions = tuple(
            _text(item, "repair_action", maximum=1000) for item in repair_actions_raw
        )
        sequence_ids = tuple(
            sorted({asset.sequence_id for asset in selected if asset.sequence_id})
        )
        episode = FieldFaultEpisode(
            episode_id=episode_id,
            site_id=first.site_id,
            equipment_instance_id=first.equipment_instance_id,
            contributor_id=technician,
            manufacturer=first.manufacturer,
            model=first.model,
            healthy_asset_ids=healthy,
            fault_asset_ids=fault,
            intervention_asset_ids=intervention,
            post_repair_asset_ids=post_repair,
            sequence_ids=sequence_ids,
            fault_state=_text(body.get("fault_state"), "fault_state", maximum=2000),
            root_cause=_text(body.get("root_cause"), "root_cause", maximum=2000),
            repair_actions=repair_actions,
            outcome=outcome,
            expert_consensus_refs=(),
            created_at=_now(),
        )
        revision = self.ledger.submit(episode, manifest)
        ledger_problems = tuple(self.ledger.verify_ledger())
        if ledger_problems:
            raise RuntimeError("fault_episode_ledger_post_submit_invalid:" + ",".join(ledger_problems))
        return {
            "schema": "musitu.forge.fault_episode_submission_result.v1",
            "status": "RECORDED",
            "episode_id": episode_id,
            "revision": revision.revision,
            "semantic_digest": episode.semantic_digest,
            "ground_truth_digest": episode.ground_truth_digest,
            "record_hash": revision.record_hash,
            "field_dataset_manifest_digest": manifest.digest,
            "verification_seconds_derived": verification_seconds,
            "sequence_ids": list(sequence_ids),
            "expert_consensus_attached": False,
            "real_external_evaluation_receipt_attached": False,
            "recorded_at": _now(),
        }

    @staticmethod
    def _verification_seconds(assets: Sequence[Any]) -> float:
        by_sequence: dict[str, list[float]] = {}
        for asset in assets:
            if asset.media_kind != "video_frame" or not asset.sequence_id:
                continue
            offset = _sequence_offset(str(asset.captured_at or ""))
            if offset is None:
                continue
            by_sequence.setdefault(asset.sequence_id, []).append(offset)
        spans = [max(rows) - min(rows) for rows in by_sequence.values() if len(rows) >= 2]
        return max(spans) if spans else 0.0
