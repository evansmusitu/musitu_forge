from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import stat
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping

from .authority_bridge import QualifiedFieldPilotAuthorityBridge


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat()


def _parse_aware(name: str, value: Any) -> datetime:
    text = str(value or "").strip()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{name}_invalid") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{name}_timezone_required")
    return parsed.astimezone(timezone.utc)


def _private_dir(path: Path) -> None:
    if path.exists() and path.is_symlink():
        raise ValueError("private_state_symlink_rejected")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path, 0o700)


def _private_file(path: Path) -> None:
    if not path.is_file() or path.is_symlink():
        raise ValueError("private_file_must_be_regular_non_symlink")
    if stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise PermissionError(
            "private_file_permissions_must_deny_group_and_other"
        )


def _atomic_private_json(path: Path, payload: Mapping[str, Any]) -> None:
    _private_dir(path.parent)
    if path.exists() or path.is_symlink():
        raise FileExistsError(path.name)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        data = (
            json.dumps(dict(payload), sort_keys=True, separators=(",", ":"))
            + "\n"
        ).encode("utf-8")
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


@dataclass(frozen=True)
class DeviceSession:
    token: str
    technician_id: str
    expires_at: datetime


class DeviceSessionAuthority:
    """External-state device activation and short-lived bearer sessions.

    Activation registry and runtime session state must live outside the immutable
    product release. The server stores only SHA-256 of bearer tokens, never raw
    bearer tokens. Session revocation is append-only: an immutable marker is
    added without deleting or rewriting the original session record.
    """

    def __init__(
        self,
        *,
        bridge: QualifiedFieldPilotAuthorityBridge,
        activation_registry_path: str | Path,
        state_root: str | Path,
        release_root: str | Path | None = None,
        session_ttl: timedelta = timedelta(hours=8),
    ) -> None:
        self.bridge = bridge
        self.activation_registry_path = Path(
            activation_registry_path
        ).expanduser().resolve()
        self.state_root = Path(state_root).expanduser().resolve()
        self.session_ttl = session_ttl
        if session_ttl <= timedelta(minutes=1) or session_ttl > timedelta(days=2):
            raise ValueError("session_ttl_out_of_bounds")
        if release_root is not None:
            root = Path(release_root).expanduser().resolve()
            for path in (self.activation_registry_path, self.state_root):
                try:
                    path.relative_to(root)
                except ValueError:
                    pass
                else:
                    raise ValueError(
                        "device_authority_state_must_be_outside_release"
                    )
        _private_file(self.activation_registry_path)
        _private_dir(self.state_root)
        _private_dir(self.state_root / "used_activations")
        _private_dir(self.state_root / "sessions")
        _private_dir(self.state_root / "revoked_sessions")

    @staticmethod
    def activation_digest(code: str) -> str:
        text = code.strip()
        if len(text) < 24 or len(text) > 256:
            raise ValueError("activation_code_invalid")
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    @staticmethod
    def _token_digest(bearer_token: str) -> str:
        token = bearer_token.strip()
        if len(token) < 32:
            raise PermissionError("bearer_token_invalid")
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def _registry(self) -> dict[str, dict[str, Any]]:
        _private_file(self.activation_registry_path)
        document = json.loads(
            self.activation_registry_path.read_text(encoding="utf-8")
        )
        if document.get("schema") != "musitu.forge.activation_registry.v1":
            raise ValueError("activation_registry_schema_invalid")
        rows: dict[str, dict[str, Any]] = {}
        for item in document.get("activations") or []:
            if not isinstance(item, Mapping):
                raise ValueError("activation_registry_row_invalid")
            digest = str(item.get("activation_code_sha256") or "").lower()
            if len(digest) != 64 or any(
                char not in "0123456789abcdef" for char in digest
            ):
                raise ValueError("activation_registry_digest_invalid")
            if digest in rows:
                raise ValueError("activation_registry_duplicate")
            rows[digest] = dict(item)
        return rows

    def activate(
        self,
        *,
        activation_code: str,
        device_label: str,
    ) -> DeviceSession:
        digest = self.activation_digest(activation_code)
        row = self._registry().get(digest)
        if row is None:
            raise PermissionError("activation_code_not_authorized")
        used_path = self.state_root / "used_activations" / f"{digest}.json"
        if used_path.exists():
            raise PermissionError("activation_code_already_used")
        technician_id = str(row.get("technician_id") or "").strip()
        if not technician_id or not self.bridge.store.technician_is_active(
            technician_id
        ):
            raise PermissionError("activation_technician_not_active")
        not_after = _parse_aware("activation_not_after", row.get("not_after"))
        now = _now()
        if not_after <= now:
            raise PermissionError("activation_code_expired")
        label = device_label.strip()
        if not label or len(label) > 120:
            raise ValueError("device_label_invalid")

        try:
            _atomic_private_json(
                used_path,
                {
                    "schema": "musitu.forge.used_activation.v1",
                    "activation_code_sha256": digest,
                    "technician_id": technician_id,
                    "device_label": label,
                    "used_at": _iso(now),
                },
            )
        except FileExistsError as exc:
            # The optimistic exists() check above improves the common error
            # path, but O_EXCL is the actual one-time-use authority under a
            # concurrent activation race. Normalize that loser to the same
            # external authorization error rather than leaking a filesystem or
            # unrelated upload-conflict error through the HTTP layer.
            raise PermissionError("activation_code_already_used") from exc
        token = secrets.token_urlsafe(48)
        token_digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        expires = min(now + self.session_ttl, not_after)
        _atomic_private_json(
            self.state_root / "sessions" / f"{token_digest}.json",
            {
                "schema": "musitu.forge.device_session_record.v1",
                "token_sha256": token_digest,
                "technician_id": technician_id,
                "created_at": _iso(now),
                "expires_at": _iso(expires),
            },
        )
        return DeviceSession(
            token=token,
            technician_id=technician_id,
            expires_at=expires,
        )

    def _revocation_identity(self, digest: str) -> str | None:
        path = self.state_root / "revoked_sessions" / f"{digest}.json"
        if not path.exists() and not path.is_symlink():
            return None
        if not path.is_file() or path.is_symlink():
            raise PermissionError("bearer_revocation_marker_invalid")
        if stat.S_IMODE(path.stat().st_mode) != 0o600:
            raise PermissionError("bearer_revocation_marker_permissions_invalid")
        try:
            row = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PermissionError("bearer_revocation_marker_invalid") from exc
        if row.get("schema") != "musitu.forge.revoked_device_session.v1":
            raise PermissionError("bearer_revocation_marker_invalid")
        if not hmac.compare_digest(
            str(row.get("token_sha256") or ""),
            digest,
        ):
            raise PermissionError("bearer_revocation_marker_hash_mismatch")
        technician_id = str(row.get("technician_id") or "").strip()
        if not technician_id:
            raise PermissionError("bearer_revocation_marker_technician_missing")
        if str(row.get("reason") or "") != "device_logout":
            raise PermissionError("bearer_revocation_marker_reason_invalid")
        _parse_aware("session_revoked_at", row.get("revoked_at"))
        return technician_id

    def _session_details(
        self,
        bearer_token: str,
        *,
        reject_revoked: bool,
    ) -> tuple[str, str]:
        digest = self._token_digest(bearer_token)
        path = self.state_root / "sessions" / f"{digest}.json"
        if not path.is_file() or path.is_symlink():
            raise PermissionError("bearer_session_unknown")
        if stat.S_IMODE(path.stat().st_mode) != 0o600:
            raise PermissionError("bearer_session_permissions_invalid")
        try:
            row = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PermissionError("bearer_session_invalid") from exc
        if row.get("schema") != "musitu.forge.device_session_record.v1":
            raise PermissionError("bearer_session_invalid")
        if not hmac.compare_digest(
            str(row.get("token_sha256") or ""),
            digest,
        ):
            raise PermissionError("bearer_session_hash_mismatch")
        if _parse_aware("session_expires_at", row.get("expires_at")) <= _now():
            raise PermissionError("bearer_session_expired")
        technician_id = str(row.get("technician_id") or "").strip()
        if not technician_id:
            raise PermissionError("bearer_session_technician_missing")
        revoked_technician = self._revocation_identity(digest)
        if revoked_technician is not None:
            if revoked_technician != technician_id:
                raise PermissionError("bearer_revocation_marker_binding_mismatch")
            if reject_revoked:
                raise PermissionError("bearer_session_revoked")
        return technician_id, digest

    def _session_identity(self, bearer_token: str) -> str:
        """Validate bearer integrity/expiry/revocation and return its technician.

        This intentionally does not assert that the technician is still active.
        It exists so the revocation-status endpoint can cryptographically report
        a negative authority state to the already-bound device after technician
        or assignment revocation. A bearer that is itself explicitly revoked is
        never eligible for that exception.
        """

        technician_id, _ = self._session_details(
            bearer_token,
            reject_revoked=True,
        )
        return technician_id

    def identify_for_authority_status(self, bearer_token: str) -> str:
        """Return the technician bound to a still-valid, non-revoked session."""

        return self._session_identity(bearer_token)

    def authenticate(self, bearer_token: str) -> str:
        technician_id = self._session_identity(bearer_token)
        if not self.bridge.store.technician_is_active(technician_id):
            raise PermissionError("bearer_technician_revoked")
        return technician_id

    def revoke_session(
        self,
        bearer_token: str,
        *,
        reason: str = "device_logout",
    ) -> str:
        """Append an immutable marker revoking exactly one bearer session.

        Technician activity is intentionally not required: an already-bound
        device can still revoke its own session after technician revocation.
        The session itself must still exist, be unexpired and pass its stored
        SHA-256 binding checks. Repeated revocation is idempotent.
        """

        if reason != "device_logout":
            raise ValueError("session_revocation_reason_invalid")
        technician_id, digest = self._session_details(
            bearer_token,
            reject_revoked=False,
        )
        marker = self.state_root / "revoked_sessions" / f"{digest}.json"
        existing = self._revocation_identity(digest)
        if existing is not None:
            if existing != technician_id:
                raise PermissionError("bearer_revocation_marker_binding_mismatch")
            return technician_id
        payload = {
            "schema": "musitu.forge.revoked_device_session.v1",
            "token_sha256": digest,
            "technician_id": technician_id,
            "revoked_at": _iso(_now()),
            "reason": reason,
        }
        try:
            _atomic_private_json(marker, payload)
        except FileExistsError:
            existing = self._revocation_identity(digest)
            if existing != technician_id:
                raise PermissionError("bearer_revocation_marker_binding_mismatch")
        return technician_id
