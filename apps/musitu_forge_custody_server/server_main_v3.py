from __future__ import annotations

import hashlib
import importlib
import os
from pathlib import Path

from . import server_main as base_server_main
from . import server_main_v2
from .fault_http_api import FaultAwareForgeMobileAuthorityHandler


def _qualified_fault_classes(qualified_core_root: Path):
    pilot_path = qualified_core_root / "core" / "forge1" / "field_pilot.py"
    if pilot_path.is_symlink() or not pilot_path.is_file():
        raise RuntimeError("qualified_core_fault_field_pilot_missing_or_symlink")
    expected = base_server_main._required_sha256(  # noqa: SLF001
        "FORGE_QUALIFIED_CORE_FAULT_FIELD_PILOT_SHA256"
    )
    if hashlib.sha256(pilot_path.read_bytes()).hexdigest() != expected:
        raise RuntimeError("qualified_core_fault_field_pilot_sha256_mismatch")
    module = importlib.import_module("core.forge1.field_pilot")
    resolved = Path(module.__file__ or "").resolve()
    if resolved != pilot_path.resolve():
        raise RuntimeError("qualified_core_fault_field_pilot_import_provenance_mismatch")
    if hashlib.sha256(resolved.read_bytes()).hexdigest() != expected:
        raise RuntimeError("qualified_core_fault_field_pilot_import_sha256_mismatch")
    dataset_classes = base_server_main._qualified_field_dataset_classes(  # noqa: SLF001
        qualified_core_root
    )
    return module, dataset_classes


def build_server():
    server = server_main_v2.build_server()
    server.RequestHandlerClass = FaultAwareForgeMobileAuthorityHandler
    server.runtime.fault_episode_submission = None
    root_raw = os.environ.get("FORGE_FAULT_EPISODE_ROOT", "").strip()
    if not root_raw:
        return server
    try:
        current_admission = server.runtime.field_dataset_admission
        if current_admission is None:
            raise RuntimeError("fault_episode_requires_field_dataset_admission")
        qualified_root = Path(
            os.environ["FORGE_QUALIFIED_CORE_ROOT"].strip()
        ).expanduser().resolve()
        pilot_module, dataset_classes = _qualified_fault_classes(qualified_root)
        from . import fault_episode_submission as fault_module
        from .fault_episode_submission import FaultEpisodeSubmissionStore

        FieldDatasetAsset, FieldDatasetManifest, load_field_manifest = dataset_classes
        if (
            fault_module.FaultEpisodeLedger is not pilot_module.FaultEpisodeLedger
            or fault_module.FieldFaultEpisode is not pilot_module.FieldFaultEpisode
            or fault_module.RepairOutcomeEvidence is not pilot_module.RepairOutcomeEvidence
            or fault_module.FieldDatasetManifest is not FieldDatasetManifest
            or fault_module.load_field_manifest is not load_field_manifest
        ):
            raise RuntimeError("fault_episode_adapter_core_provenance_mismatch")
        release_root = Path(
            os.environ["FORGE_RELEASE_ROOT"].strip()
        ).expanduser().resolve()
        server.runtime.fault_episode_submission = FaultEpisodeSubmissionStore(
            root=Path(root_raw).expanduser().resolve(),
            field_dataset_manifest_path=current_admission.manifest_path,
            release_root=release_root,
        )
        return server
    except Exception:
        server.server_close()
        raise


def main() -> int:
    server = build_server()
    try:
        from .server_main_v2 import main as _unused_main  # noqa: F401
        scheme = "https" if server.socket.__class__.__module__ == "ssl" else "http"
        host, port = server.server_address[:2]
        derivation_enabled = bool(
            getattr(server.runtime.uploads, "derivation_runtime", None)
        )
        fault_enabled = server.runtime.fault_episode_submission is not None
        print(
            f"MUSITU FORGE custody authority listening on {scheme}://{host}:{port} "
            f"video_derivation_enabled={str(derivation_enabled).lower()} "
            f"fault_episode_submission_enabled={str(fault_enabled).lower()} "
            "production_authorized=false",
            flush=True,
        )
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        return 0
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
