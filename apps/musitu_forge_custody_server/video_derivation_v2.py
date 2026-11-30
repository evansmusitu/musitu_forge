from __future__ import annotations

import hashlib
import json
import math
import os
import re
import shutil
import stat
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

_SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,179}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_VIDEO_SUFFIXES = {".mp4", ".mov", ".webm", ".mkv"}
_FRAME_RELATIVE = re.compile(r"^frames/frame-[0-9]{3}\.png$")
_REQUIREMENTS = {
    ("fault", "fault_walkaround"): (4, 10.0),
    ("intervention", "repair_step"): (2, 0.0),
    ("verification", "verification_run"): (4, 30.0),
}


def _canonical(payload: Any) -> bytes:
    def normalize(value: Any) -> Any:
        if isinstance(value, Mapping):
            return {str(k): normalize(value[k]) for k in sorted(value, key=str)}
        if isinstance(value, (list, tuple)):
            return [normalize(v) for v in value]
        return value
    return json.dumps(normalize(payload), sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")


def _sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _private_dir(path: Path) -> None:
    if path.exists() and path.is_symlink():
        raise ValueError("video_derivation_state_symlink_rejected")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path, 0o700)


def _write_private(path: Path, data: bytes) -> None:
    _private_dir(path.parent)
    if path.exists():
        if not path.is_file() or path.is_symlink() or stat.S_IMODE(path.stat().st_mode) != 0o600:
            raise PermissionError("video_derivation_existing_file_invalid")
        if _sha_file(path) != _sha_bytes(data):
            raise ValueError("video_derivation_existing_file_binding_mismatch")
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


def _binary(path: str | Path, expected_sha256: str, label: str) -> tuple[Path, str]:
    p = Path(path).expanduser().resolve()
    if not p.is_file() or p.is_symlink() or not os.access(p, os.X_OK):
        raise ValueError(f"{label}_binary_invalid")
    expected = str(expected_sha256 or "").lower()
    if not _SHA256.fullmatch(expected):
        raise ValueError(f"{label}_expected_sha256_invalid")
    actual = _sha_file(p)
    if actual != expected:
        raise ValueError(f"{label}_sha256_mismatch")
    result = subprocess.run(
        [str(p), "-version"],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=10,
        text=True,
    )
    first = result.stdout.splitlines()[0].strip() if result.stdout else ""
    if not first:
        raise ValueError(f"{label}_version_unavailable")
    return p, first


class QualifiedVideoDerivationRuntime:
    """Deterministic, source-pinned + binary-pinned video -> V9 frame derivation."""

    def __init__(
        self,
        *,
        root: str | Path,
        ffmpeg_path: str | Path,
        ffmpeg_sha256: str,
        ffprobe_path: str | Path,
        ffprobe_sha256: str,
        required_protocol_digest: str,
        adapter_source_sha256: str,
        release_root: str | Path | None = None,
        maximum_duration_seconds: float = 300.0,
        maximum_pixels: int = 4096 * 2160,
        maximum_decoded_frames: int = 100_000,
    ) -> None:
        source_path = Path(__file__).resolve()
        if not source_path.is_file() or source_path.is_symlink():
            raise ValueError("video_derivation_adapter_source_invalid")
        expected_adapter_sha = str(adapter_source_sha256 or "").lower()
        if not _SHA256.fullmatch(expected_adapter_sha):
            raise ValueError("video_derivation_adapter_source_sha256_invalid")
        actual_adapter_sha = _sha_file(source_path)
        if actual_adapter_sha != expected_adapter_sha:
            raise ValueError("video_derivation_adapter_source_sha256_mismatch")
        self.adapter_source_sha256 = expected_adapter_sha

        self.root = Path(root).expanduser().resolve()
        _private_dir(self.root)
        if release_root is not None:
            release = Path(release_root).expanduser().resolve()
            try:
                self.root.relative_to(release)
            except ValueError:
                pass
            else:
                raise ValueError("video_derivation_state_must_be_outside_release")
        self.ffmpeg_path, self.ffmpeg_version = _binary(
            ffmpeg_path, ffmpeg_sha256, "ffmpeg"
        )
        self.ffprobe_path, self.ffprobe_version = _binary(
            ffprobe_path, ffprobe_sha256, "ffprobe"
        )
        self.ffmpeg_sha256 = ffmpeg_sha256.lower()
        self.ffprobe_sha256 = ffprobe_sha256.lower()
        protocol = str(required_protocol_digest or "").lower()
        if not _SHA256.fullmatch(protocol):
            raise ValueError("video_derivation_protocol_digest_invalid")
        self.required_protocol_digest = protocol
        self.maximum_duration_seconds = float(maximum_duration_seconds)
        self.maximum_pixels = int(maximum_pixels)
        self.maximum_decoded_frames = int(maximum_decoded_frames)
        if (
            self.maximum_duration_seconds <= 0
            or self.maximum_pixels <= 0
            or self.maximum_decoded_frames <= 1
        ):
            raise ValueError("video_derivation_resource_limit_invalid")

    @property
    def runtime_fingerprint(self) -> dict[str, Any]:
        return {
            "schema": "musitu.forge.video_derivation_runtime.v2",
            "adapter_source_sha256": self.adapter_source_sha256,
            "ffmpeg_sha256": self.ffmpeg_sha256,
            "ffprobe_sha256": self.ffprobe_sha256,
            "ffmpeg_version": self.ffmpeg_version,
            "ffprobe_version": self.ffprobe_version,
        }

    def _validate_plan(self, manifest: Mapping[str, Any]) -> tuple[dict[str, Any], int, float]:
        plan_raw = manifest.get("video_sequence_plan")
        if not isinstance(plan_raw, Mapping):
            raise ValueError("video_sequence_plan_required")
        plan = dict(plan_raw)
        if plan.get("schema") != "musitu.forge.video_sequence_plan.v1":
            raise ValueError("video_sequence_plan_schema_invalid")
        if plan.get("protocol_digest") != self.required_protocol_digest:
            raise ValueError("video_sequence_plan_protocol_mismatch")
        if plan.get("source_media_kind") != "video" or plan.get("derived_media_kind") != "video_frame":
            raise ValueError("video_sequence_plan_media_kind_invalid")
        if plan.get("derivation_status") != "SERVER_DERIVATION_REQUIRED":
            raise ValueError("video_sequence_plan_derivation_status_invalid")
        phase = str(plan.get("phase") or "")
        view = str(plan.get("view") or "")
        expected = _REQUIREMENTS.get((phase, view))
        if expected is None:
            raise ValueError("video_sequence_plan_requirement_unknown")
        required_count, protocol_minimum = expected
        if int(plan.get("required_frame_count") or 0) != required_count:
            raise ValueError("video_sequence_plan_frame_count_mismatch")
        if phase != str(manifest.get("phase") or "") or view != str(manifest.get("view") or ""):
            raise ValueError("video_sequence_plan_manifest_binding_mismatch")
        unsigned = dict(plan)
        supplied_sha = str(unsigned.pop("plan_sha256", ""))
        if not _SHA256.fullmatch(supplied_sha) or _sha_bytes(_canonical(unsigned)) != supplied_sha:
            raise ValueError("video_sequence_plan_sha256_mismatch")
        minimum = float(plan.get("minimum_duration_seconds") or 0.0)
        if not math.isfinite(minimum) or minimum <= 0:
            raise ValueError("video_sequence_plan_minimum_duration_invalid")
        if protocol_minimum > 0 and abs(minimum - protocol_minimum) > 1e-9:
            raise ValueError("video_sequence_plan_protocol_duration_mismatch")
        if protocol_minimum == 0:
            explicit_protocol = float(plan.get("protocol_minimum_duration_seconds") or 0.0)
            if explicit_protocol != 0.0 or minimum > 1.0:
                raise ValueError("video_sequence_plan_zero_duration_floor_invalid")
        offsets = plan.get("sample_offsets_seconds")
        if not isinstance(offsets, list) or len(offsets) != required_count:
            raise ValueError("video_sequence_plan_offsets_invalid")
        previous = -1.0
        for raw in offsets:
            value = float(raw)
            if not math.isfinite(value) or value <= previous or value < 0 or value >= minimum:
                raise ValueError("video_sequence_plan_offset_invalid")
            previous = value
        return plan, required_count, protocol_minimum

    def _run_json(self, args: Sequence[str], *, timeout: int = 30) -> dict[str, Any]:
        result = subprocess.run(
            list(args),
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
        )
        try:
            value = json.loads(result.stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("video_derivation_probe_json_invalid") from exc
        if not isinstance(value, dict):
            raise ValueError("video_derivation_probe_object_required")
        return value

    def _probe(self, source: Path) -> tuple[float, int, int, str, list[tuple[int, float]]]:
        info = self._run_json(
            [
                str(self.ffprobe_path),
                "-v", "error",
                "-select_streams", "v:0",
                "-show_entries", "stream=width,height,codec_name:format=duration",
                "-of", "json",
                str(source),
            ]
        )
        streams = info.get("streams")
        if not isinstance(streams, list) or len(streams) != 1 or not isinstance(streams[0], Mapping):
            raise ValueError("video_derivation_single_video_stream_required")
        stream = streams[0]
        width = int(stream.get("width") or 0)
        height = int(stream.get("height") or 0)
        codec = str(stream.get("codec_name") or "")
        if width <= 0 or height <= 0 or width * height > self.maximum_pixels or not codec:
            raise ValueError("video_derivation_stream_geometry_invalid")
        format_row = info.get("format")
        if not isinstance(format_row, Mapping):
            raise ValueError("video_derivation_format_missing")
        duration = float(format_row.get("duration") or 0.0)
        if not math.isfinite(duration) or duration <= 0 or duration > self.maximum_duration_seconds:
            raise ValueError("video_derivation_source_duration_invalid")

        frame_info = self._run_json(
            [
                str(self.ffprobe_path),
                "-v", "error",
                "-select_streams", "v:0",
                "-show_entries", "frame=best_effort_timestamp_time",
                "-of", "json",
                str(source),
            ],
            timeout=60,
        )
        raw_frames = frame_info.get("frames")
        if not isinstance(raw_frames, list) or len(raw_frames) < 2:
            raise ValueError("video_derivation_insufficient_decoded_frames")
        if len(raw_frames) > self.maximum_decoded_frames:
            raise ValueError("video_derivation_decoded_frame_limit_exceeded")
        timestamps: list[tuple[int, float]] = []
        for index, row in enumerate(raw_frames):
            if not isinstance(row, Mapping) or row.get("best_effort_timestamp_time") is None:
                continue
            value = float(row["best_effort_timestamp_time"])
            if math.isfinite(value):
                timestamps.append((index, value))
        if len(timestamps) < 2:
            raise ValueError("video_derivation_frame_timestamps_missing")
        origin = timestamps[0][1]
        normalized = [(idx, ts - origin) for idx, ts in timestamps]
        previous = -math.inf
        for _, value in normalized:
            if value < previous - 1e-9:
                raise ValueError("video_derivation_frame_timestamps_nonmonotonic")
            previous = value
        return duration, width, height, codec, normalized

    @staticmethod
    def _nearest(frames: Sequence[tuple[int, float]], target: float) -> tuple[int, float]:
        return min(frames, key=lambda row: (abs(row[1] - target), row[1], row[0]))

    def _extract_frames(
        self,
        *,
        source: Path,
        selected: Sequence[tuple[int, float]],
        output_dir: Path,
    ) -> list[Path]:
        _private_dir(output_dir)
        indices = [row[0] for row in selected]
        expression = "+".join(f"eq(n\\,{index})" for index in indices)
        pattern = output_dir / "frame-%03d.png"
        subprocess.run(
            [
                str(self.ffmpeg_path),
                "-nostdin",
                "-hide_banner",
                "-loglevel", "error",
                "-i", str(source),
                "-map_metadata", "-1",
                "-an", "-sn", "-dn",
                "-vf", f"select={expression},format=rgb24",
                "-fps_mode", "vfr",
                "-c:v", "png",
                "-compression_level", "9",
                str(pattern),
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=120,
        )
        outputs = sorted(output_dir.glob("frame-*.png"))
        if len(outputs) != len(selected):
            raise ValueError("video_derivation_extracted_frame_count_mismatch")
        for path in outputs:
            if path.is_symlink() or not path.is_file():
                raise ValueError("video_derivation_frame_output_invalid")
            os.chmod(path, 0o600)
        return outputs

    def _existing(self, target: Path, *, source_sha: str, plan_sha: str) -> dict[str, Any] | None:
        manifest_path = target / "DERIVED_FRAMES_MANIFEST.json"
        if not manifest_path.exists():
            return None
        if manifest_path.is_symlink() or stat.S_IMODE(manifest_path.stat().st_mode) != 0o600:
            raise PermissionError("video_derivation_manifest_permissions_invalid")
        payload = json.loads(manifest_path.read_text(encoding="utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("video_derivation_manifest_invalid")
        supplied = str(payload.get("manifest_sha256") or "")
        unsigned = dict(payload)
        unsigned.pop("manifest_sha256", None)
        if not _SHA256.fullmatch(supplied) or _sha_bytes(_canonical(unsigned)) != supplied:
            raise ValueError("video_derivation_manifest_sha256_mismatch")
        if payload.get("source_asset_sha256") != source_sha or payload.get("video_sequence_plan_sha256") != plan_sha:
            raise ValueError("video_derivation_existing_binding_mismatch")
        if payload.get("runtime") != self.runtime_fingerprint:
            raise ValueError("video_derivation_runtime_fingerprint_mismatch")
        frames = payload.get("frames")
        if not isinstance(frames, list) or not frames:
            raise ValueError("video_derivation_manifest_frames_invalid")
        if int(payload.get("derived_frame_count") or 0) != len(frames):
            raise ValueError("video_derivation_manifest_frame_count_mismatch")
        previous_offset = -1.0
        for row in frames:
            if not isinstance(row, Mapping):
                raise ValueError("video_derivation_manifest_frame_invalid")
            offset = float(row.get("actual_offset_seconds") or 0.0)
            if not math.isfinite(offset) or offset < previous_offset:
                raise ValueError("video_derivation_manifest_frame_offset_invalid")
            previous_offset = offset
            relative = str(row.get("relative_path") or "")
            if not _FRAME_RELATIVE.fullmatch(relative):
                raise ValueError("video_derivation_frame_relative_path_invalid")
            path = target / relative
            if not path.is_file() or path.is_symlink() or stat.S_IMODE(path.stat().st_mode) != 0o600:
                raise PermissionError("video_derivation_frame_permissions_invalid")
            if _sha_file(path) != row.get("sha256"):
                raise ValueError("video_derivation_frame_sha256_mismatch")
            captured = str(row.get("captured_at") or "")
            try:
                parsed = datetime.fromisoformat(captured.replace("Z", "+00:00"))
            except ValueError as exc:
                raise ValueError("video_derivation_frame_captured_at_invalid") from exc
            if parsed.tzinfo is None:
                raise ValueError("video_derivation_frame_captured_at_timezone_required")
        return payload

    def derive(self, *, record: Mapping[str, Any], chunk_root: str | Path) -> dict[str, Any]:
        if record.get("media_kind") != "video":
            raise ValueError("video_derivation_source_media_kind_invalid")
        evidence_id = str(record.get("evidence_id") or "")
        if not _SAFE_ID.fullmatch(evidence_id):
            raise ValueError("video_derivation_evidence_id_invalid")
        manifest = record.get("manifest")
        if not isinstance(manifest, Mapping):
            raise ValueError("video_derivation_manifest_required")
        manifest_copy = dict(manifest)
        supplied_manifest_sha = str(manifest_copy.pop("manifest_sha256", ""))
        record_manifest_sha = str(record.get("manifest_sha256") or "")
        if supplied_manifest_sha != record_manifest_sha:
            raise ValueError("video_derivation_manifest_sha256_binding_mismatch")
        if not _SHA256.fullmatch(supplied_manifest_sha) or _sha_bytes(_canonical(manifest_copy)) != supplied_manifest_sha:
            raise ValueError("video_derivation_manifest_sha256_mismatch")
        if manifest.get("evidence_id") != evidence_id:
            raise ValueError("video_derivation_manifest_evidence_id_mismatch")
        if manifest.get("media_kind") != "video":
            raise ValueError("video_derivation_manifest_media_kind_invalid")
        if manifest.get("permission_confirmed") is not True or manifest.get("safety_confirmed") is not True:
            raise ValueError("video_derivation_capture_safety_required")
        privacy = manifest.get("privacy_review")
        if not isinstance(privacy, Mapping):
            raise ValueError("video_derivation_privacy_review_required")
        if (
            privacy.get("status") != "APPROVED"
            or privacy.get("human_review_confirmed") is not True
            or privacy.get("review_method") != "HUMAN_FULL_CLIP_CONFIRMATION"
            or privacy.get("reviewer_asserted_no_sensitive_content") is not True
        ):
            raise ValueError("video_derivation_privacy_review_invalid")
        captured_at = str(manifest.get("captured_at") or "")
        try:
            parsed_capture = datetime.fromisoformat(captured_at.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("video_derivation_captured_at_invalid") from exc
        if parsed_capture.tzinfo is None:
            raise ValueError("video_derivation_captured_at_timezone_required")
        plan, required_count, protocol_minimum = self._validate_plan(manifest)
        if plan.get("server_must_validate_source_duration") is not True or plan.get("server_must_hash_every_derived_frame") is not True or plan.get("server_receipt_must_confirm_derivation") is not True:
            raise ValueError("video_sequence_plan_server_requirements_invalid")
        if plan.get("phase") == "intervention" and manifest.get("qualified_technician_confirmed") is not True:
            raise ValueError("video_derivation_qualified_technician_required")
        source_sha = str(record.get("asset_sha256") or "")
        if not _SHA256.fullmatch(source_sha):
            raise ValueError("video_derivation_source_sha256_invalid")
        if manifest.get("asset_sha256") != source_sha:
            raise ValueError("video_derivation_manifest_asset_sha256_mismatch")
        chunk_count = int(record.get("chunk_count") or 0)
        byte_length = int(record.get("byte_length") or 0)
        if chunk_count <= 0 or byte_length <= 0:
            raise ValueError("video_derivation_chunk_geometry_invalid")
        chunk_dir = Path(chunk_root).resolve()
        if not chunk_dir.is_dir() or chunk_dir.is_symlink():
            raise ValueError("video_derivation_chunk_root_invalid")

        plan_sha = str(plan["plan_sha256"])
        target = self.root / "derivations" / source_sha / plan_sha
        existing = self._existing(target, source_sha=source_sha, plan_sha=plan_sha)
        if existing is not None:
            return existing

        staging: Path | None = Path(tempfile.mkdtemp(prefix="derive-", dir=self.root))
        os.chmod(staging, 0o700)
        try:
            assert staging is not None
            suffix = Path(str(manifest.get("original_name") or "")).suffix.lower()
            if suffix not in _VIDEO_SUFFIXES:
                suffix = ".video"
            source = staging / f"source{suffix}"
            hasher = hashlib.sha256()
            written = 0
            with source.open("xb") as output:
                os.chmod(source, 0o600)
                for index in range(chunk_count):
                    path = chunk_dir / f"{index:08d}.bin"
                    if not path.is_file() or path.is_symlink() or stat.S_IMODE(path.stat().st_mode) != 0o600:
                        raise PermissionError("video_derivation_chunk_invalid")
                    data = path.read_bytes()
                    output.write(data)
                    hasher.update(data)
                    written += len(data)
                output.flush()
                os.fsync(output.fileno())
            if written != byte_length or hasher.hexdigest() != source_sha:
                raise ValueError("video_derivation_source_reassembly_mismatch")

            duration, width, height, codec, frames = self._probe(source)
            minimum = float(plan["minimum_duration_seconds"])
            if duration + 1e-6 < minimum:
                raise ValueError("video_derivation_source_too_short")
            sample_offsets = [float(x) for x in plan["sample_offsets_seconds"]]
            selected_by_index: dict[int, float] = {}
            for target_offset in sample_offsets:
                idx, offset = self._nearest(frames, target_offset)
                selected_by_index[idx] = offset
            if len(selected_by_index) < required_count:
                raise ValueError("video_derivation_required_samples_not_distinct")
            if protocol_minimum > 0:
                first_idx, first_offset = frames[0]
                eligible_end = [row for row in frames if row[1] - first_offset >= protocol_minimum]
                if not eligible_end:
                    raise ValueError("video_derivation_v9_temporal_coverage_insufficient")
                end_idx, end_offset = eligible_end[0]
                selected_by_index[first_idx] = first_offset
                selected_by_index[end_idx] = end_offset
            selected = sorted(selected_by_index.items())
            temporal_span = selected[-1][1] - selected[0][1]
            if protocol_minimum > 0 and temporal_span + 1e-9 < protocol_minimum:
                raise ValueError("video_derivation_v9_temporal_span_invalid")

            frame_dir = staging / "frames"
            outputs = self._extract_frames(source=source, selected=selected, output_dir=frame_dir)
            derived_rows: list[dict[str, Any]] = []
            for ordinal, ((source_index, actual_offset), path) in enumerate(zip(selected, outputs), start=1):
                data_sha = _sha_file(path)
                relative = f"frames/{path.name}"
                derived_rows.append(
                    {
                        "asset_id": f"{evidence_id}:frame:{ordinal:03d}",
                        "source_frame_index": source_index,
                        "actual_offset_seconds": round(actual_offset, 6),
                        "captured_at": (
                            parsed_capture.astimezone(timezone.utc)
                            + timedelta(seconds=actual_offset)
                        ).isoformat(),
                        "sha256": data_sha,
                        "byte_length": path.stat().st_size,
                        "relative_path": relative,
                    }
                )

            payload = {
                "schema": "musitu.forge.derived_frame_manifest.v1",
                "source_evidence_id": evidence_id,
                "source_asset_sha256": source_sha,
                "video_sequence_plan_sha256": plan_sha,
                "protocol_digest": self.required_protocol_digest,
                "phase": plan["phase"],
                "view": plan["view"],
                "derivation_status": "DERIVED_AND_VALIDATED",
                "required_frame_count": required_count,
                "derived_frame_count": len(derived_rows),
                "protocol_minimum_duration_seconds": protocol_minimum,
                "source_duration_seconds": duration,
                "v9_temporal_span_seconds": temporal_span,
                "source_video": {
                    "codec": codec,
                    "width": width,
                    "height": height,
                },
                "runtime": self.runtime_fingerprint,
                "frames": derived_rows,
            }
            payload["manifest_sha256"] = _sha_bytes(_canonical(payload))
            _write_private(staging / "DERIVED_FRAMES_MANIFEST.json", _canonical(payload) + b"\n")

            _private_dir(target.parent)
            if target.exists():
                raise FileExistsError("video_derivation_target_race")
            os.replace(staging, target)
            staging = None
            return payload
        finally:
            if staging is not None and staging.exists():
                shutil.rmtree(staging, ignore_errors=True)
