from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import stat
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping

from .authority_bridge import (
    ExternalEd25519Signer,
    QualifiedFieldPilotAuthorityBridge,
    canonical_bytes,
)

_SAFE_SESSION_ID = re.compile(r"^[A-Za-z0-9_-]{20,128}$")
_SAFE_EVIDENCE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,179}$")


class VideoDerivationPending(RuntimeError):
    """Raw video is present but its qualified frame derivation is unavailable."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat()


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _require_sha256(value: Any, error: str) -> str:
    text = str(value or "").strip().lower()
    if len(text) != 64 or any(char not in "0123456789abcdef" for char in text):
        raise ValueError(error)
    return text


def _require_session_id(value: Any) -> str:
    text = str(value or "").strip()
    if not _SAFE_SESSION_ID.fullmatch(text):
        raise ValueError("upload_session_id_invalid")
    return text


def _require_evidence_id(value: Any) -> str:
    text = str(value or "").strip()
    if not _SAFE_EVIDENCE_ID.fullmatch(text):
        raise ValueError("evidence_id_invalid")
    return text


def _private_dir(path: Path) -> None:
    if path.exists() and path.is_symlink():
        raise ValueError("state_symlink_rejected")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path, 0o700)


def _write_private_json(
    path: Path,
    payload: Mapping[str, Any],
    *,
    replace: bool = False,
) -> None:
    _private_dir(path.parent)
    if path.is_symlink():
        raise ValueError("state_file_symlink_rejected")
    data = (
        json.dumps(dict(payload), sort_keys=True, separators=(",", ":")) + "\n"
    ).encode("utf-8")
    if not replace:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(path, flags, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        return

    fd, temporary = tempfile.mkstemp(prefix=".tmp-", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, data)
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


def _read_private_json(path: Path) -> dict[str, Any]:
    if (
        not path.is_file()
        or path.is_symlink()
        or stat.S_IMODE(path.stat().st_mode) != 0o600
    ):
        raise PermissionError("state_record_invalid")
    decoded = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(decoded, dict):
        raise ValueError("state_record_json_object_required")
    return decoded


class UploadCustodyStore:
    """External, private chunk custody for the universal client.

    This is custody transport, not field-evidence admission. The store re-checks
    the qualified partner/technician/assignment chain at initiate, resume, every
    chunk, and commit. It only seals still-image bytes today. Raw video remains
    unsealed until a separately qualified frame-derivation runtime is admitted.
    """

    def __init__(
        self,
        *,
        root: str | Path,
        bridge: QualifiedFieldPilotAuthorityBridge,
        receipt_signer: ExternalEd25519Signer,
        release_root: str | Path | None = None,
        session_ttl: timedelta = timedelta(hours=2),
    ) -> None:
        self.root = Path(root).expanduser().resolve()
        self.bridge = bridge
        self.receipt_signer = receipt_signer
        self.session_ttl = session_ttl
        if session_ttl <= timedelta(minutes=1) or session_ttl > timedelta(days=1):
            raise ValueError("upload_session_ttl_out_of_bounds")
        if release_root is not None:
            release = Path(release_root).expanduser().resolve()
            try:
                self.root.relative_to(release)
            except ValueError:
                pass
            else:
                raise ValueError("upload_state_must_be_outside_release")
        _private_dir(self.root)
        _private_dir(self.root / "sessions")
        _private_dir(self.root / "receipts")

    def _session_path(self, session_id: str) -> Path:
        safe = _require_session_id(session_id)
        return self.root / "sessions" / f"{safe}.json"

    def _chunk_root(self, session_id: str) -> Path:
        safe = _require_session_id(session_id)
        return self.root / "sessions" / f"{safe}.chunks"

    def _receipt_path(self, evidence_id: str) -> Path:
        safe = _require_evidence_id(evidence_id)
        filename = hashlib.sha256(safe.encode("utf-8")).hexdigest() + ".json"
        return self.root / "receipts" / filename

    def _load(self, session_id: str) -> dict[str, Any]:
        return _read_private_json(self._session_path(session_id))

    def _authority_status(
        self,
        technician_id: str,
        manifest: Mapping[str, Any],
    ) -> dict[str, Any]:
        assignment = manifest.get("assignment")
        if not isinstance(assignment, Mapping):
            raise ValueError("assignment_required")
        if assignment.get("technician_id") != technician_id:
            raise PermissionError("assignment_technician_mismatch")
        if assignment.get("protocol_digest") != self.bridge.required_protocol_digest:
            raise PermissionError("assignment_protocol_mismatch")
        status = self.bridge.authority_status(
            technician_id=technician_id,
            assignment_id=str(assignment.get("assignment_id") or ""),
        )
        if not (
            status["partner_active"]
            and status["technician_active"]
            and status["assignment_active"]
        ):
            raise PermissionError("assignment_revoked_or_inactive")
        return status

    def initiate(
        self,
        technician_id: str,
        body: Mapping[str, Any],
    ) -> dict[str, Any]:
        if body.get("schema") != "musitu.forge.custody_upload_intent.v1":
            raise ValueError("upload_intent_schema_invalid")
        manifest = body.get("manifest")
        if not isinstance(manifest, Mapping):
            raise ValueError("manifest_required")
        manifest = dict(manifest)
        supplied_manifest_sha = _require_sha256(
            body.get("manifest_sha256"), "manifest_sha256_invalid"
        )
        if manifest.get("manifest_sha256") != supplied_manifest_sha:
            raise ValueError("manifest_sha256_duplicate_mismatch")
        manifest_without_sha = dict(manifest)
        manifest_without_sha.pop("manifest_sha256", None)
        actual_manifest_sha = hashlib.sha256(
            canonical_bytes(manifest_without_sha)
        ).hexdigest()
        if actual_manifest_sha != supplied_manifest_sha:
            raise ValueError("manifest_sha256_mismatch")

        evidence_id = _require_evidence_id(manifest.get("evidence_id"))
        asset_sha = _require_sha256(manifest.get("asset_sha256"), "asset_sha256_invalid")
        envelope_sha = _require_sha256(
            manifest.get("envelope_sha256"), "envelope_sha256_invalid"
        )
        byte_length = int(manifest.get("byte_length") or 0)
        if byte_length <= 0 or byte_length > 512 * 1024 * 1024:
            raise ValueError("byte_length_invalid")

        chunk_size = int(body.get("chunk_size") or 0)
        chunk_count = int(body.get("chunk_count") or 0)
        if chunk_size != 512 * 1024:
            raise ValueError("chunk_size_not_authorized")
        expected_count = (byte_length + chunk_size - 1) // chunk_size
        if chunk_count <= 0 or chunk_count != expected_count:
            raise ValueError("chunk_geometry_invalid")

        privacy = manifest.get("privacy_review")
        if not isinstance(privacy, Mapping):
            raise ValueError("privacy_review_required")
        if privacy.get("status") != "APPROVED" or privacy.get("human_review_confirmed") is not True:
            raise ValueError("privacy_review_required")

        media_kind = str(manifest.get("media_kind") or "")
        if media_kind not in {"image", "video"}:
            raise ValueError("media_kind_invalid")
        if media_kind == "image":
            if privacy.get("metadata_reencoded") is not True or privacy.get("sanitized_sha256") != asset_sha:
                raise ValueError("image_privacy_binding_invalid")
        else:
            plan = manifest.get("video_sequence_plan")
            if not isinstance(plan, Mapping):
                raise ValueError("video_sequence_plan_required")
            if plan.get("derivation_status") != "SERVER_DERIVATION_REQUIRED":
                raise ValueError("video_sequence_plan_required")

        status = self._authority_status(technician_id, manifest)
        session_id = secrets.token_urlsafe(24)
        _require_session_id(session_id)
        created = _now()
        expires = created + self.session_ttl
        record = {
            "schema": "musitu.forge.upload_session_record.v1",
            "session_id": session_id,
            "technician_id": technician_id,
            "evidence_id": evidence_id,
            "manifest": manifest,
            "manifest_sha256": supplied_manifest_sha,
            "asset_sha256": asset_sha,
            "envelope_sha256": envelope_sha,
            "media_kind": media_kind,
            "byte_length": byte_length,
            "chunk_size": chunk_size,
            "chunk_count": chunk_count,
            "next_chunk_index": 0,
            "created_at": _iso(created),
            "expires_at": _iso(expires),
            "state": "UPLOADING",
            "authority_snapshot_sha256": status["custody_snapshot_sha256"],
        }
        _private_dir(self._chunk_root(session_id))
        _write_private_json(self._session_path(session_id), record)
        return self._public_session(record)

    def _checked_session(self, session_id: str, technician_id: str) -> dict[str, Any]:
        record = self._load(session_id)
        if record.get("technician_id") != technician_id:
            raise PermissionError("upload_session_technician_mismatch")
        expires = datetime.fromisoformat(str(record["expires_at"]))
        if expires <= _now():
            raise PermissionError("upload_session_expired")
        self._authority_status(technician_id, record["manifest"])
        return record

    @staticmethod
    def _public_session(record: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "schema": "musitu.forge.custody_upload_session.v1",
            "session_id": record["session_id"],
            "evidence_id": record["evidence_id"],
            "next_chunk_index": record["next_chunk_index"],
            "chunk_count": record["chunk_count"],
            "expires_at": record["expires_at"],
        }

    def resume(self, session_id: str, technician_id: str) -> dict[str, Any]:
        return self._public_session(self._checked_session(session_id, technician_id))

    def put_chunk(
        self,
        session_id: str,
        technician_id: str,
        index: int,
        data: bytes,
        chunk_sha256: str,
    ) -> None:
        record = self._checked_session(session_id, technician_id)
        if record.get("state") != "UPLOADING":
            raise ValueError("upload_session_not_writable")
        if index < 0 or index >= int(record["chunk_count"]):
            raise ValueError("chunk_index_invalid")
        next_index = int(record["next_chunk_index"])
        if index > next_index:
            raise ValueError("chunk_index_not_next")
        chunk_size = int(record["chunk_size"])
        chunk_count = int(record["chunk_count"])
        byte_length = int(record["byte_length"])
        expected_size = chunk_size if index < chunk_count - 1 else byte_length - chunk_size * (chunk_count - 1)
        if len(data) != expected_size:
            raise ValueError("chunk_size_mismatch")
        expected_sha = _require_sha256(chunk_sha256, "chunk_sha256_invalid")
        if _sha256_bytes(data) != expected_sha:
            raise ValueError("chunk_sha256_mismatch")

        target = self._chunk_root(session_id) / f"{index:08d}.bin"
        if target.exists():
            if (
                not target.is_file()
                or target.is_symlink()
                or target.stat().st_size != expected_size
                or _sha256_bytes(target.read_bytes()) != expected_sha
            ):
                raise ValueError("existing_chunk_binding_mismatch")
            if index == next_index:
                record["next_chunk_index"] = index + 1
                _write_private_json(self._session_path(session_id), record, replace=True)
            return
        if index < next_index:
            raise ValueError("acknowledged_chunk_missing")

        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(target, flags, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        record["next_chunk_index"] = index + 1
        _write_private_json(self._session_path(session_id), record, replace=True)

    def _existing_bound_receipt(self, record: Mapping[str, Any]) -> dict[str, Any]:
        import base64
        from cryptography.exceptions import InvalidSignature

        response = _read_private_json(self._receipt_path(str(record["evidence_id"])))
        if response.get("schema") != "musitu.forge.signed_custody_receipt.v1":
            raise ValueError("existing_receipt_schema_mismatch")
        payload = response.get("receipt")
        signature = response.get("signature")
        if not isinstance(payload, dict) or not isinstance(signature, dict):
            raise ValueError("existing_receipt_format_invalid")
        if record.get("media_kind") not in ("image", "video") or payload.get("schema") != "musitu.forge.custody_receipt.v1" or payload.get("custody_status") != "SERVER_SEALED":
            raise ValueError("existing_receipt_state_mismatch")
        for field in ("evidence_id", "asset_sha256", "envelope_sha256", "manifest_sha256"):
            if payload.get(field) != record[field]:
                raise PermissionError("existing_receipt_binding_mismatch")
        receipt_id = payload.get("receipt_id")
        if not isinstance(receipt_id, str) or not receipt_id or (record.get("state") == "SERVER_SEALED" and record.get("receipt_id") != receipt_id):
            raise ValueError("existing_receipt_identity_mismatch")
        if signature.get("key_id") != self.receipt_signer.key_id or signature.get("algorithm") != "Ed25519":
            raise ValueError("existing_receipt_signer_mismatch")
        try:
            raw = base64.b64decode(signature["value_base64"], validate=True)
            self.receipt_signer._key().public_key().verify(raw, canonical_bytes(payload))
        except (InvalidSignature, KeyError, TypeError, ValueError) as exc:
            raise ValueError("existing_receipt_signature_invalid") from exc
        return response

    def commit(
        self,
        session_id: str,
        technician_id: str,
        request: Mapping[str, Any],
    ) -> dict[str, Any]:
        record = self._checked_session(session_id, technician_id)
        if request.get("schema") != "musitu.forge.custody_commit_request.v1":
            raise ValueError("commit_schema_invalid")
        for field in ("evidence_id", "asset_sha256", "envelope_sha256", "manifest_sha256"):
            if str(request.get(field) or "") != str(record[field]):
                raise ValueError(f"commit_{field}_mismatch")
        if record.get("state") == "SERVER_SEALED":
            return self._existing_bound_receipt(record)
        if record.get("state") != "UPLOADING":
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
        if record["media_kind"] == "video":
            raise VideoDerivationPending("video_derivation_runtime_not_qualified")

        receipt = {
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
        signed = self.receipt_signer.sign_envelope(receipt, schema="musitu.forge.signed_custody_receipt.v1")
        response = {
            "schema": signed["schema"],
            "receipt": signed["payload"],
            "signature": signed["signature"],
        }
        try:
            _write_private_json(self._receipt_path(str(record["evidence_id"])), response)
        except FileExistsError:
            # A previous attempt may have sealed the receipt before updating
            # the session. Reuse only the original, authenticated exact binding.
            response = self._existing_bound_receipt(record)
        record["state"] = "SERVER_SEALED"
        record["receipt_id"] = response["receipt"]["receipt_id"]
        _write_private_json(self._session_path(session_id), record, replace=True)
        return response
