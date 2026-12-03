from __future__ import annotations

import hashlib
import json
import os
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.forge1.field_pilot_custody import FieldPilotCustodyError, FieldPilotCustodyStore

_SHA256 = __import__("re").compile(r"^[0-9a-f]{64}$")


def canonical_bytes(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(
        dict(payload),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")


def sha256_json(payload: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_bytes(payload)).hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _safe_id(name: str, value: Any) -> str:
    text = str(value or "").strip()
    allowed = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._:-"
    if not text or len(text) > 128 or any(char not in allowed for char in text):
        raise FieldPilotCustodyError(f"{name}_unsafe")
    return text


class QualifiedFieldPilotAuthorityBridge:
    """Read-only app authority projection over the qualified custody chain.

    It never enrolls or revokes partners or technicians. Those owner-authorized
    operations remain in FieldPilotCustodyStore. The bridge only projects a
    verified active state into mobile-client payloads.
    """

    def __init__(
        self,
        store: FieldPilotCustodyStore,
        *,
        required_protocol_digest: str,
    ) -> None:
        digest = str(required_protocol_digest or "").strip().lower()
        if not _SHA256.fullmatch(digest):
            raise FieldPilotCustodyError("required_protocol_digest_invalid_sha256")
        self.store = store
        self.required_protocol_digest = digest

    def _verified_state(self):
        problems = tuple(self.store.verify())
        if problems:
            raise FieldPilotCustodyError(
                "custody_chain_invalid:" + ",".join(problems)
            )
        # Intentional descendant projection over the qualified store's verified
        # state. No caller-supplied enrollment identifiers are trusted here.
        return self.store._state()  # noqa: SLF001

    def assignments_for_technician(
        self,
        technician_id: str,
    ) -> list[dict[str, Any]]:
        technician_id = _safe_id("technician_id", technician_id)
        partners, technicians, assignments = self._verified_state()
        tech = technicians.get(technician_id) or {}
        if not tech.get("active"):
            return []
        organization_id = str(tech.get("organization_id") or "")
        if not partners.get(organization_id, {}).get("active"):
            return []
        rows: list[dict[str, Any]] = []
        for assignment_id, payload in assignments.items():
            row = dict(payload)
            if row.get("technician_id") != technician_id:
                continue
            if row.get("organization_id") != organization_id:
                continue
            if row.get("protocol_digest") != self.required_protocol_digest:
                continue
            if assignment_id != row.get("assignment_id"):
                raise FieldPilotCustodyError(
                    "capture_assignment_identity_mismatch"
                )
            rows.append(row)
        rows.sort(
            key=lambda row: (
                str(row.get("assigned_at") or ""),
                str(row.get("assignment_id") or ""),
            )
        )
        return rows

    def authority_status(
        self,
        *,
        technician_id: str,
        assignment_id: str,
    ) -> dict[str, Any]:
        technician_id = _safe_id("technician_id", technician_id)
        assignment_id = _safe_id("assignment_id", assignment_id)
        partners, technicians, assignments = self._verified_state()
        tech = technicians.get(technician_id) or {}
        organization_id = str(tech.get("organization_id") or "")
        partner_active = bool(
            organization_id and partners.get(organization_id, {}).get("active")
        )
        technician_active = bool(tech.get("active")) and partner_active
        assignment = assignments.get(assignment_id) or {}
        assignment_active = bool(
            technician_active
            and assignment.get("technician_id") == technician_id
            and assignment.get("organization_id") == organization_id
            and assignment.get("protocol_digest") == self.required_protocol_digest
        )
        snapshot = self.store.snapshot()
        payload = {
            "schema": "musitu.forge.authority_status.v1",
            "protocol_digest": self.required_protocol_digest,
            "organization_id": organization_id,
            "technician_id": technician_id,
            "assignment_id": assignment_id,
            "partner_active": partner_active,
            "technician_active": technician_active,
            "assignment_active": assignment_active,
            "custody_snapshot_sha256": snapshot["snapshot_sha256"],
            "custody_ledger_event_count": snapshot["ledger_event_count"],
            "checked_at": _now(),
        }
        return {**payload, "status_sha256": sha256_json(payload)}


@dataclass(frozen=True)
class ExternalEd25519Signer:
    key_id: str
    private_key_path: Path
    release_root: Path | None = None

    def __post_init__(self) -> None:
        _safe_id("key_id", self.key_id)
        path = self.private_key_path.expanduser().absolute()
        if ".." in path.parts:
            raise ValueError("signing_private_key_path_traversal_denied")
        object.__setattr__(self, "private_key_path", path)
        if self.release_root is not None:
            root = self.release_root.expanduser().resolve()
            try:
                path.relative_to(root)
            except ValueError:
                pass
            else:
                raise ValueError("signing_private_key_must_be_outside_release")
        # Validate the actual opened file at initialization, and again at
        # each signing operation. Never resolve away a symlink before testing.
        self._read_key_bytes()

    def _read_key_bytes(self) -> bytes:
        path = self.private_key_path
        if not (hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY")
                and os.open in os.supports_dir_fd):
            raise ValueError("secure_signing_key_open_unavailable")
        directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        fd = os.open(path.anchor, directory_flags)
        try:
            for part in path.parts[1:-1]:
                child = os.open(part, directory_flags, dir_fd=fd)
                os.close(fd)
                fd = child
            key_fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            with os.fdopen(key_fd, "rb") as handle:
                info = os.fstat(handle.fileno())
                if not stat.S_ISREG(info.st_mode):
                    raise ValueError("signing_private_key_must_be_regular_non_symlink_file")
                if stat.S_IMODE(info.st_mode) & 0o077:
                    raise PermissionError("signing_private_key_permissions_must_deny_group_and_other")
                return handle.read()
        finally:
            os.close(fd)

    def _key(self) -> Ed25519PrivateKey:
        raw = self._read_key_bytes()
        key = serialization.load_pem_private_key(raw, password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise TypeError("signing_private_key_must_be_ed25519")
        return key

    def sign_envelope(
        self,
        payload: Mapping[str, Any],
        *,
        schema: str,
    ) -> dict[str, Any]:
        import base64

        signature = self._key().sign(canonical_bytes(payload))
        return {
            "schema": schema,
            "payload": dict(payload),
            "signature": {
                "algorithm": "Ed25519",
                "key_id": self.key_id,
                "value_base64": base64.b64encode(signature).decode("ascii"),
            },
        }
