from __future__ import annotations

import hashlib
import secrets
from datetime import timezone
from typing import Any, Mapping, Protocol

from .upload_custody import (
    UploadCustodyStore,
    VideoDerivationPending,
    _iso,
    _now,
    _read_private_json,
    _write_private_json,
)


class VideoDerivationRuntime(Protocol):
    def derive(
        self,
        *,
        record: Mapping[str, Any],
        chunk_root: str,
    ) -> dict[str, Any]: ...


class DerivedUploadCustodyStore(UploadCustodyStore):
    """Upload custody that seals video only after qualified frame derivation.

    With no derivation runtime configured, video commit preserves the existing
    HTTP-425 path through VideoDerivationPending. Still-image behavior is
    inherited unchanged from UploadCustodyStore.
    """

    def __init__(self, *args: Any, derivation_runtime: VideoDerivationRuntime | None = None, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.derivation_runtime = derivation_runtime

    def _commit_locked(
        self,
        session_id: str,
        technician_id: str,
        request: Mapping[str, Any],
    ) -> dict[str, Any]:
        record = self._checked_session(session_id, technician_id)
        if record["media_kind"] == "image":
            return super()._commit_locked(session_id, technician_id, request)
        if request.get("schema") != "musitu.forge.custody_commit_request.v1":
            raise ValueError("commit_schema_invalid")
        for field in (
            "evidence_id",
            "asset_sha256",
            "envelope_sha256",
            "manifest_sha256",
        ):
            if str(request.get(field) or "") != str(record[field]):
                raise ValueError(f"commit_{field}_mismatch")

        if record.get("state") not in ("UPLOADING", "SERVER_SEALED"):
            raise ValueError("upload_session_not_committable")
        if int(record["next_chunk_index"]) != int(record["chunk_count"]):
            raise ValueError("upload_incomplete")

        asset_hasher = hashlib.sha256()
        for index in range(int(record["chunk_count"])):
            path = self._chunk_root(session_id) / f"{index:08d}.bin"
            if not path.is_file() or path.is_symlink():
                raise ValueError("chunk_missing")
            asset_hasher.update(path.read_bytes())
        if asset_hasher.hexdigest() != record["asset_sha256"]:
            raise ValueError("asset_sha256_reassembly_mismatch")

        status = self._authority_status(technician_id, record["manifest"])
        derivation: dict[str, Any] | None = None
        if record["media_kind"] == "video":
            runtime = self.derivation_runtime
            if runtime is None:
                raise VideoDerivationPending(
                    "video_derivation_runtime_not_qualified"
                )
            derivation = runtime.derive(
                record=record,
                chunk_root=str(self._chunk_root(session_id)),
            )
            self._validate_derivation(record, derivation)

        # Revalidate the derivation from the qualified runtime before
        # recovering any previously signed video receipt. Do not accept
        # a merely present file as proof of custody.
        receipt_path = self._receipt_path(str(record["evidence_id"]))
        if receipt_path.exists() or record.get("state") == "SERVER_SEALED":
            return self._recover_video_receipt(record, derivation)

        receipt: dict[str, Any] = {
            "schema": "musitu.forge.custody_receipt.v1",
            "receipt_id": secrets.token_urlsafe(18),
            "evidence_id": record["evidence_id"],
            "asset_sha256": record["asset_sha256"],
            "envelope_sha256": record["envelope_sha256"],
            "manifest_sha256": record["manifest_sha256"],
            "custody_status": "SERVER_SEALED",
            "committed_at": _iso(_now()),
            "authority_snapshot_sha256": status["custody_snapshot_sha256"],
        }
        if derivation is not None:
            receipt.update(
                {
                    "video_sequence_plan_sha256": derivation[
                        "video_sequence_plan_sha256"
                    ],
                    "video_sequence_derivation_status": derivation[
                        "derivation_status"
                    ],
                    "derived_frame_count": derivation["derived_frame_count"],
                    "derived_frames_manifest_sha256": derivation[
                        "manifest_sha256"
                    ],
                    "video_derivation_runtime": derivation["runtime"],
                    "v9_temporal_span_seconds": derivation[
                        "v9_temporal_span_seconds"
                    ],
                }
            )

        signed = self.receipt_signer.sign_envelope(
            receipt,
            schema="musitu.forge.signed_custody_receipt.v1",
        )
        response = {
            "schema": signed["schema"],
            "receipt": signed["payload"],
            "signature": signed["signature"],
        }
        try:
            _write_private_json(receipt_path, response)
        except FileExistsError:
            return self._recover_video_receipt(record, derivation)
        record["state"] = "SERVER_SEALED"
        record["receipt_id"] = receipt["receipt_id"]
        if derivation is not None:
            record["derived_frames_manifest_sha256"] = derivation[
                "manifest_sha256"
            ]
        _write_private_json(
            self._session_path(session_id),
            record,
            replace=True,
        )
        return response

    def _recover_video_receipt(
        self, record: dict[str, Any], derivation: Mapping[str, Any] | None,
    ) -> dict[str, Any]:
        if record.get("media_kind") != "video" or derivation is None:
            raise ValueError("video_receipt_recovery_requires_derivation")
        response = self._existing_bound_receipt(record)
        payload = response["receipt"]
        fields = {
            "video_sequence_plan_sha256": derivation["video_sequence_plan_sha256"],
            "video_sequence_derivation_status": derivation["derivation_status"],
            "derived_frame_count": derivation["derived_frame_count"],
            "derived_frames_manifest_sha256": derivation["manifest_sha256"],
            "video_derivation_runtime": derivation["runtime"],
            "v9_temporal_span_seconds": derivation["v9_temporal_span_seconds"],
        }
        for name, value in fields.items():
            if payload.get(name) != value:
                raise ValueError("existing_video_receipt_derivation_mismatch:" + name)
        if record.get("state") == "SERVER_SEALED":
            if record.get("derived_frames_manifest_sha256") != derivation["manifest_sha256"]:
                raise ValueError("sealed_video_session_derivation_mismatch")
            return response
        record["state"] = "SERVER_SEALED"
        record["receipt_id"] = payload["receipt_id"]
        record["derived_frames_manifest_sha256"] = derivation["manifest_sha256"]
        _write_private_json(self._session_path(str(record["session_id"])), record, replace=True)
        return response

    def _validate_derivation(
        self,
        record: Mapping[str, Any],
        derivation: Mapping[str, Any],
    ) -> None:
        manifest = record.get("manifest")
        if not isinstance(manifest, Mapping):
            raise ValueError("video_derivation_source_manifest_missing")
        plan = manifest.get("video_sequence_plan")
        if not isinstance(plan, Mapping):
            raise ValueError("video_sequence_plan_required")
        if derivation.get("schema") != "musitu.forge.derived_frame_manifest.v1":
            raise ValueError("derived_frame_manifest_schema_invalid")
        if derivation.get("derivation_status") != "DERIVED_AND_VALIDATED":
            raise ValueError("video_derivation_not_validated")
        if derivation.get("source_evidence_id") != record.get("evidence_id"):
            raise ValueError("video_derivation_evidence_binding_mismatch")
        if derivation.get("source_asset_sha256") != record.get("asset_sha256"):
            raise ValueError("video_derivation_asset_binding_mismatch")
        if derivation.get("video_sequence_plan_sha256") != plan.get("plan_sha256"):
            raise ValueError("video_derivation_plan_binding_mismatch")
        if derivation.get("protocol_digest") != self.bridge.required_protocol_digest:
            raise ValueError("video_derivation_protocol_binding_mismatch")
        if derivation.get("phase") != manifest.get("phase") or derivation.get(
            "view"
        ) != manifest.get("view"):
            raise ValueError("video_derivation_requirement_binding_mismatch")

        required = int(plan.get("required_frame_count") or 0)
        derived = int(derivation.get("derived_frame_count") or 0)
        frames = derivation.get("frames")
        if required <= 0 or derived < required or not isinstance(frames, list):
            raise ValueError("video_derivation_frame_count_insufficient")
        if len(frames) != derived:
            raise ValueError("video_derivation_frame_count_binding_mismatch")

        manifest_sha = str(derivation.get("manifest_sha256") or "")
        if len(manifest_sha) != 64 or any(
            char not in "0123456789abcdef" for char in manifest_sha
        ):
            raise ValueError("derived_frame_manifest_sha256_invalid")
        span = float(derivation.get("v9_temporal_span_seconds") or 0.0)
        protocol_minimum = float(
            derivation.get("protocol_minimum_duration_seconds") or 0.0
        )
        if span < protocol_minimum:
            raise ValueError("video_derivation_temporal_span_insufficient")
        if not isinstance(derivation.get("runtime"), Mapping):
            raise ValueError("video_derivation_runtime_fingerprint_missing")
