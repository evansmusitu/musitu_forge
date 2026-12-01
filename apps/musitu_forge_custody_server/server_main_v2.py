from __future__ import annotations

import os
import ssl
from pathlib import Path

from . import server_main as base_server_main

_VIDEO_ENV = (
    "FORGE_VIDEO_DERIVATION_ROOT",
    "FORGE_VIDEO_DERIVATION_ADAPTER_SHA256",
    "FORGE_FFMPEG_FILE",
    "FORGE_FFMPEG_SHA256",
    "FORGE_FFPROBE_FILE",
    "FORGE_FFPROBE_SHA256",
)


def _video_configured() -> bool:
    values = [os.environ.get(name, "").strip() for name in _VIDEO_ENV]
    if any(values) and not all(values):
        raise RuntimeError("video_derivation_configuration_must_be_complete")
    return all(values)


def build_server():
    server = base_server_main.build_server()
    try:
        if not _video_configured():
            return server

        from .derived_field_dataset_admission import DerivedFieldDatasetAdmissionStore
        from .derived_upload_custody import DerivedUploadCustodyStore
        from .video_derivation_v2 import QualifiedVideoDerivationRuntime

        current = server.runtime.uploads
        if current is None:
            raise RuntimeError("custody_upload_store_not_configured")

        release_root = Path(
            os.environ["FORGE_RELEASE_ROOT"].strip()
        ).expanduser().resolve()
        derivation = QualifiedVideoDerivationRuntime(
            root=Path(
                os.environ["FORGE_VIDEO_DERIVATION_ROOT"].strip()
            ).expanduser().resolve(),
            ffmpeg_path=Path(
                os.environ["FORGE_FFMPEG_FILE"].strip()
            ).expanduser().resolve(),
            ffmpeg_sha256=os.environ["FORGE_FFMPEG_SHA256"].strip(),
            ffprobe_path=Path(
                os.environ["FORGE_FFPROBE_FILE"].strip()
            ).expanduser().resolve(),
            ffprobe_sha256=os.environ["FORGE_FFPROBE_SHA256"].strip(),
            required_protocol_digest=current.bridge.required_protocol_digest,
            adapter_source_sha256=os.environ[
                "FORGE_VIDEO_DERIVATION_ADAPTER_SHA256"
            ].strip(),
            release_root=release_root,
        )
        server.runtime.uploads = DerivedUploadCustodyStore(
            root=current.root,
            bridge=current.bridge,
            receipt_signer=current.receipt_signer,
            release_root=release_root,
            session_ttl=current.session_ttl,
            derivation_runtime=derivation,
        )

        current_admission = server.runtime.field_dataset_admission
        if current_admission is not None:
            server.runtime.field_dataset_admission = DerivedFieldDatasetAdmissionStore(
                root=current_admission.root,
                upload_root=current_admission.upload_root,
                bridge=current_admission.bridge,
                receipt_signer=current_admission.receipt_signer,
                release_root=release_root,
                derivation_root=derivation.root,
            )
        return server
    except Exception:
        server.server_close()
        raise


def main() -> int:
    server = build_server()
    scheme = "https" if isinstance(server.socket, ssl.SSLSocket) else "http"
    host, port = server.server_address[:2]
    derivation_enabled = bool(
        getattr(server.runtime.uploads, "derivation_runtime", None)
    )
    print(
        f"MUSITU FORGE custody authority listening on {scheme}://{host}:{port} "
        f"video_derivation_enabled={str(derivation_enabled).lower()} "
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
