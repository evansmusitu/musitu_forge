from __future__ import annotations

import hashlib
import importlib
import os
import ssl
import stat
import sys
from datetime import timedelta
from pathlib import Path


def _required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"{name}_required")
    return value


def _path(name: str, *, file: bool = False, directory: bool = False) -> Path:
    path = Path(_required(name)).expanduser().resolve()
    if path.is_symlink():
        raise RuntimeError(f"{name}_symlink_rejected")
    if file and not path.is_file():
        raise RuntimeError(f"{name}_file_required")
    if directory and not path.is_dir():
        raise RuntimeError(f"{name}_directory_required")
    return path


def _bounded_int(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.environ.get(name, str(default)).strip()
    try:
        value = int(raw)
    except ValueError as exc:
        raise RuntimeError(f"{name}_invalid") from exc
    if value < minimum or value > maximum:
        raise RuntimeError(f"{name}_out_of_bounds")
    return value


def _server_resource_kwargs() -> dict[str, int]:
    return {
        "max_request_workers": _bounded_int(
            "FORGE_MAX_REQUEST_WORKERS", 32, 1, 256
        ),
        "request_queue_size": _bounded_int(
            "FORGE_REQUEST_QUEUE_SIZE", 64, 1, 1024
        ),
        "socket_timeout_seconds": _bounded_int(
            "FORGE_SOCKET_TIMEOUT_SECONDS", 30, 1, 300
        ),
    }


def _wrap_server_tls_socket(server, cert_path: Path, key_path: Path) -> None:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile=cert_path, keyfile=key_path)
    server.socket = context.wrap_socket(
        server.socket,
        server_side=True,
        do_handshake_on_connect=False,
    )


def _private_key_file(name: str) -> Path:
    path = _path(name, file=True)
    if stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise RuntimeError(f"{name}_permissions_must_deny_group_and_other")
    return path


def _required_sha256(name: str) -> str:
    value = _required(name).lower()
    if len(value) != 64 or any(char not in "0123456789abcdef" for char in value):
        raise RuntimeError(f"{name}_invalid_sha256")
    return value


def _qualified_custody_store(qualified_core_root: Path):
    core_dir = qualified_core_root / "core"
    forge_dir = core_dir / "forge1"
    module_path = forge_dir / "field_pilot_custody.py"
    for name, path in (
        ("qualified_core_core", core_dir),
        ("qualified_core_forge1", forge_dir),
        ("qualified_core_field_pilot_custody", module_path),
    ):
        if path.is_symlink():
            raise RuntimeError(f"{name}_symlink_rejected")
    if not module_path.is_file():
        raise RuntimeError("qualified_core_field_pilot_custody_missing")

    expected_sha = _required_sha256("FORGE_QUALIFIED_CORE_FIELD_PILOT_SHA256")
    actual_sha = hashlib.sha256(module_path.read_bytes()).hexdigest()
    if actual_sha != expected_sha:
        raise RuntimeError("qualified_core_field_pilot_custody_sha256_mismatch")

    root_text = str(qualified_core_root)
    sys.path[:] = [entry for entry in sys.path if entry != root_text]
    sys.path.insert(0, root_text)
    importlib.invalidate_caches()
    for module_name in tuple(sys.modules):
        if module_name == "core" or module_name.startswith("core."):
            del sys.modules[module_name]

    module = importlib.import_module("core.forge1.field_pilot_custody")
    resolved = Path(module.__file__ or "").resolve()
    expected_resolved = module_path.resolve()
    if resolved != expected_resolved:
        raise RuntimeError("qualified_core_import_provenance_mismatch")
    imported_sha = hashlib.sha256(resolved.read_bytes()).hexdigest()
    if imported_sha != expected_sha:
        raise RuntimeError("qualified_core_import_sha256_mismatch")
    return module.FieldPilotCustodyStore


def _qualified_review_classes(qualified_core_root: Path):
    forge_dir = qualified_core_root / "core" / "forge1"
    pilot_path = forge_dir / "field_pilot.py"
    dataset_path = forge_dir / "field_dataset.py"
    for name, path in (
        ("qualified_core_field_pilot", pilot_path),
        ("qualified_core_field_dataset", dataset_path),
    ):
        if path.is_symlink():
            raise RuntimeError(f"{name}_symlink_rejected")
        if not path.is_file():
            raise RuntimeError(f"{name}_missing")

    expected_pilot_sha = _required_sha256(
        "FORGE_QUALIFIED_CORE_REVIEW_FIELD_PILOT_SHA256"
    )
    expected_dataset_sha = _required_sha256(
        "FORGE_QUALIFIED_CORE_REVIEW_FIELD_DATASET_SHA256"
    )
    if hashlib.sha256(pilot_path.read_bytes()).hexdigest() != expected_pilot_sha:
        raise RuntimeError("qualified_core_review_field_pilot_sha256_mismatch")
    if hashlib.sha256(dataset_path.read_bytes()).hexdigest() != expected_dataset_sha:
        raise RuntimeError("qualified_core_review_field_dataset_sha256_mismatch")

    module = importlib.import_module("core.forge1.field_pilot")
    resolved = Path(module.__file__ or "").resolve()
    if resolved != pilot_path.resolve():
        raise RuntimeError("qualified_core_review_import_provenance_mismatch")
    if hashlib.sha256(resolved.read_bytes()).hexdigest() != expected_pilot_sha:
        raise RuntimeError("qualified_core_review_import_sha256_mismatch")

    dataset_module = importlib.import_module("core.forge1.field_dataset")
    dataset_resolved = Path(dataset_module.__file__ or "").resolve()
    if dataset_resolved != dataset_path.resolve():
        raise RuntimeError("qualified_core_review_dataset_import_provenance_mismatch")
    if hashlib.sha256(dataset_resolved.read_bytes()).hexdigest() != expected_dataset_sha:
        raise RuntimeError("qualified_core_review_dataset_import_sha256_mismatch")

    return (
        module.ExpertCredentialCustodyStore,
        module.ExpertEpisodeReviewLedger,
    )


def _qualified_field_dataset_classes(qualified_core_root: Path):
    dataset_path = qualified_core_root / "core" / "forge1" / "field_dataset.py"
    if dataset_path.is_symlink():
        raise RuntimeError("qualified_core_field_dataset_symlink_rejected")
    if not dataset_path.is_file():
        raise RuntimeError("qualified_core_field_dataset_missing")
    expected_sha = _required_sha256("FORGE_QUALIFIED_CORE_FIELD_DATASET_SHA256")
    if hashlib.sha256(dataset_path.read_bytes()).hexdigest() != expected_sha:
        raise RuntimeError("qualified_core_field_dataset_sha256_mismatch")
    module = importlib.import_module("core.forge1.field_dataset")
    resolved = Path(module.__file__ or "").resolve()
    if resolved != dataset_path.resolve():
        raise RuntimeError("qualified_core_field_dataset_import_provenance_mismatch")
    if hashlib.sha256(resolved.read_bytes()).hexdigest() != expected_sha:
        raise RuntimeError("qualified_core_field_dataset_import_sha256_mismatch")
    return (
        module.FieldDatasetAsset,
        module.FieldDatasetManifest,
        module.load_field_manifest,
    )


def build_server():
    qualified_core_root = _path("FORGE_QUALIFIED_CORE_ROOT", directory=True)
    FieldPilotCustodyStore = _qualified_custody_store(qualified_core_root)

    package = __package__ or "apps.musitu_forge_custody_server"
    package_module = sys.modules.get(package)
    for suffix in (
        "authority_bridge",
        "field_dataset_admission",
        "review_projection",
        "session_authority",
        "upload_custody",
        "http_api",
    ):
        sys.modules.pop(f"{package}.{suffix}", None)
        if package_module is not None and hasattr(package_module, suffix):
            delattr(package_module, suffix)
    importlib.invalidate_caches()

    authority_bridge_module = importlib.import_module(f"{package}.authority_bridge")
    from .authority_bridge import ExternalEd25519Signer, QualifiedFieldPilotAuthorityBridge
    from .field_dataset_admission import FieldDatasetAdmissionStore
    from .http_api import ForgeMobileAuthorityRuntime, ForgeMobileAuthorityServer
    from .review_projection import QualifiedReviewStatusProjection
    from .session_authority import DeviceSessionAuthority
    from .upload_custody import UploadCustodyStore

    if authority_bridge_module.FieldPilotCustodyStore is not FieldPilotCustodyStore:
        raise RuntimeError("custody_adapter_core_provenance_mismatch")

    release_root = _path("FORGE_RELEASE_ROOT", directory=True)
    protocol_digest = _required("FORGE_PROTOCOL_DIGEST").lower()
    custody_root = _path("FORGE_FIELD_CUSTODY_ROOT", directory=True)
    activation_registry = _path("FORGE_ACTIVATION_REGISTRY", file=True)
    session_state = Path(_required("FORGE_SESSION_STATE_ROOT")).expanduser().resolve()
    upload_state = Path(_required("FORGE_UPLOAD_STATE_ROOT")).expanduser().resolve()

    store = FieldPilotCustodyStore(custody_root)
    bridge = QualifiedFieldPilotAuthorityBridge(
        store,
        required_protocol_digest=protocol_digest,
    )
    assignment_signer = ExternalEd25519Signer(
        _required("FORGE_ASSIGNMENT_SIGNING_KEY_ID"),
        _private_key_file("FORGE_ASSIGNMENT_SIGNING_KEY_FILE"),
        release_root,
    )
    receipt_signer = ExternalEd25519Signer(
        _required("FORGE_RECEIPT_SIGNING_KEY_ID"),
        _private_key_file("FORGE_RECEIPT_SIGNING_KEY_FILE"),
        release_root,
    )
    sessions = DeviceSessionAuthority(
        bridge=bridge,
        activation_registry_path=activation_registry,
        state_root=session_state,
        release_root=release_root,
        session_ttl=timedelta(
            minutes=_bounded_int("FORGE_DEVICE_SESSION_TTL_MINUTES", 480, 2, 2880)
        ),
    )
    uploads = UploadCustodyStore(
        root=upload_state,
        bridge=bridge,
        receipt_signer=receipt_signer,
        release_root=release_root,
        session_ttl=timedelta(
            minutes=_bounded_int("FORGE_UPLOAD_SESSION_TTL_MINUTES", 120, 2, 1440)
        ),
    )

    field_dataset_admission = None
    field_dataset_root_raw = os.environ.get("FORGE_FIELD_DATASET_ROOT", "").strip()
    if field_dataset_root_raw:
        FieldDatasetAsset, FieldDatasetManifest, load_field_manifest = (
            _qualified_field_dataset_classes(qualified_core_root)
        )
        field_dataset_module = importlib.import_module(
            f"{package}.field_dataset_admission"
        )
        if (
            field_dataset_module.FieldDatasetAsset is not FieldDatasetAsset
            or field_dataset_module.FieldDatasetManifest is not FieldDatasetManifest
            or field_dataset_module.load_field_manifest is not load_field_manifest
        ):
            raise RuntimeError("field_dataset_adapter_core_provenance_mismatch")
        field_dataset_admission = FieldDatasetAdmissionStore(
            root=Path(field_dataset_root_raw).expanduser().resolve(),
            upload_root=upload_state,
            bridge=bridge,
            receipt_signer=receipt_signer,
            release_root=release_root,
        )

    credential_root_raw = os.environ.get(
        "FORGE_EXPERT_CREDENTIAL_CUSTODY_ROOT", ""
    ).strip()
    review_root_raw = os.environ.get("FORGE_EXPERT_REVIEW_CUSTODY_ROOT", "").strip()
    if bool(credential_root_raw) != bool(review_root_raw):
        raise RuntimeError("expert_review_custody_roots_must_be_configured_together")

    review_projection = None
    if credential_root_raw:
        ExpertCredentialCustodyStore, ExpertEpisodeReviewLedger = (
            _qualified_review_classes(qualified_core_root)
        )
        credential_root = _path(
            "FORGE_EXPERT_CREDENTIAL_CUSTODY_ROOT",
            directory=True,
        )
        review_root = _path(
            "FORGE_EXPERT_REVIEW_CUSTODY_ROOT",
            directory=True,
        )
        credential_store = ExpertCredentialCustodyStore(credential_root)
        review_ledger = ExpertEpisodeReviewLedger(
            review_root,
            credential_store.to_network(),
            credential_custody=credential_store,
        )
        review_projection = QualifiedReviewStatusProjection(
            credential_store=credential_store,
            review_ledger=review_ledger,
            required_protocol_digest=protocol_digest,
        )

    runtime = ForgeMobileAuthorityRuntime(
        bridge=bridge,
        sessions=sessions,
        assignment_signer=assignment_signer,
        uploads=uploads,
        review_projection=review_projection,
        review_signer=receipt_signer,
        field_dataset_admission=field_dataset_admission,
        field_dataset_signer=receipt_signer,
    )

    host = os.environ.get("FORGE_BIND_HOST", "127.0.0.1").strip() or "127.0.0.1"
    port = _bounded_int("FORGE_BIND_PORT", 8787, 1, 65535)
    server = ForgeMobileAuthorityServer(
        (host, port),
        runtime,
        **_server_resource_kwargs(),
    )

    cert_raw = os.environ.get("FORGE_TLS_CERT_FILE", "").strip()
    key_raw = os.environ.get("FORGE_TLS_KEY_FILE", "").strip()
    if bool(cert_raw) != bool(key_raw):
        server.server_close()
        raise RuntimeError("forge_tls_cert_and_key_must_be_configured_together")
    if cert_raw:
        cert_path = Path(cert_raw).expanduser().resolve()
        key_path = Path(key_raw).expanduser().resolve()
        if not cert_path.is_file() or cert_path.is_symlink():
            server.server_close()
            raise RuntimeError("forge_tls_certificate_invalid")
        if not key_path.is_file() or key_path.is_symlink():
            server.server_close()
            raise RuntimeError("forge_tls_private_key_invalid")
        if stat.S_IMODE(key_path.stat().st_mode) & 0o077:
            server.server_close()
            raise RuntimeError("forge_tls_private_key_permissions_invalid")
        _wrap_server_tls_socket(server, cert_path, key_path)
    elif host not in {"127.0.0.1", "::1", "localhost"}:
        server.server_close()
        raise RuntimeError("non_loopback_bind_requires_tls")

    return server


def main() -> int:
    server = build_server()
    scheme = "https" if isinstance(server.socket, ssl.SSLSocket) else "http"
    host, port = server.server_address[:2]
    print(
        f"MUSITU FORGE custody authority listening on {scheme}://{host}:{port} "
        "production_authorized=false",
        flush=True,
    )
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        return 0
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
