from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.forge1.field_pilot_custody import (
    CaptureAssignmentEvidence,
    FieldPilotCustodyStore,
    PartnerEnrollmentEvidence,
    TechnicianEnrollmentEvidence,
)

from .authority_bridge import (
    ExternalEd25519Signer,
    QualifiedFieldPilotAuthorityBridge,
    canonical_bytes,
)
from .http_api import ForgeMobileAuthorityRuntime, ForgeMobileAuthorityServer
from .session_authority import DeviceSessionAuthority
from .upload_custody import UploadCustodyStore

PROTOCOL = "c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de"


def setup_custody(root: Path) -> FieldPilotCustodyStore:
    store = FieldPilotCustodyStore(root / "custody")
    store.enroll_partner(
        PartnerEnrollmentEvidence(
            organization_id="org-1",
            legal_name="Partner",
            agreement_reference="agreement:1",
            agreement_sha256="b" * 64,
            rights_template_version="rights:1",
            agreement_effective_at="2026-09-12T06:00:00+00:00",
            authorized_signatory_reference="sig:1",
            evaluation_permission=True,
            training_permission=False,
            redistribution_permission=False,
            retention_terms="retain",
            revocation_terms="revoke",
        )
    )
    store.enroll_technician(
        TechnicianEnrollmentEvidence(
            technician_id="tech-1",
            organization_id="org-1",
            qualification_reference="cred:1",
            qualification_sha256="c" * 64,
            qualification_scope=("solar",),
            safety_acknowledgement_reference="safety:1",
            safety_acknowledgement_sha256="d" * 64,
            capture_training_completed_at="2026-09-12T06:10:00+00:00",
            device_id="device-1",
        )
    )
    store.assign_capture(
        CaptureAssignmentEvidence(
            assignment_id="assignment-1",
            organization_id="org-1",
            technician_id="tech-1",
            site_id="site-1",
            equipment_instance_id="eq-1",
            manufacturer="Victron",
            model="Quattro",
            protocol_digest=PROTOCOL,
            assigned_at="2026-09-12T06:20:00+00:00",
        ),
        required_protocol_digest=PROTOCOL,
    )
    assert store.verify() == ()
    return store


def signer(
    root: Path,
    release: Path,
    name: str,
) -> tuple[ExternalEd25519Signer, Ed25519PrivateKey]:
    private = Ed25519PrivateKey.generate()
    path = root / f"{name}.pem"
    path.write_bytes(
        private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    os.chmod(path, 0o600)
    return ExternalEd25519Signer(name, path, release), private


def registry(root: Path, code: str) -> Path:
    path = root / "activation.json"
    path.write_text(
        json.dumps(
            {
                "schema": "musitu.forge.activation_registry.v1",
                "activations": [
                    {
                        "activation_code_sha256": hashlib.sha256(
                            code.encode()
                        ).hexdigest(),
                        "technician_id": "tech-1",
                        "not_after": (
                            datetime.now(timezone.utc) + timedelta(hours=2)
                        ).isoformat(),
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    os.chmod(path, 0o600)
    return path


def manifest(
    media: bytes,
    kind: str,
    evidence_id: str,
) -> tuple[dict, str]:
    asset_sha = hashlib.sha256(media).hexdigest()
    value: dict = {
        "evidence_id": evidence_id,
        "asset_sha256": asset_sha,
        "envelope_sha256": "e" * 64,
        "byte_length": len(media),
        "media_kind": kind,
        "assignment": {
            "assignment_id": "assignment-1",
            "organization_id": "org-1",
            "technician_id": "tech-1",
            "protocol_digest": PROTOCOL,
        },
        "privacy_review": {
            "status": "APPROVED",
            "human_review_confirmed": True,
        },
    }
    if kind == "image":
        value["privacy_review"].update(
            {
                "metadata_reencoded": True,
                "sanitized_sha256": asset_sha,
            }
        )
    else:
        value["video_sequence_plan"] = {
            "derivation_status": "SERVER_DERIVATION_REQUIRED",
        }
    manifest_sha = hashlib.sha256(canonical_bytes(value)).hexdigest()
    value["manifest_sha256"] = manifest_sha
    return value, manifest_sha


def activate(conn: http.client.HTTPConnection, code: str) -> dict[str, str]:
    conn.request(
        "POST",
        "/v1/device/session",
        body=json.dumps(
            {
                "schema": "musitu.forge.device_activation_request.v1",
                "activation_code": code,
                "device_label": "realcore-test",
                "protocol_digest": PROTOCOL,
            }
        ),
        headers={
            "Content-Type": "application/json",
            "X-MUSITU-Client-Protocol": PROTOCOL,
        },
    )
    response = conn.getresponse()
    body = json.loads(response.read())
    assert response.status == 201, (response.status, body)
    return {
        "Authorization": f"Bearer {body['access_token']}",
        "X-MUSITU-Client-Protocol": PROTOCOL,
    }


def initiate(
    conn: http.client.HTTPConnection,
    auth: dict[str, str],
    manifest_value: dict,
    manifest_sha: str,
) -> tuple[dict, dict[str, str]]:
    headers = {**auth, "Content-Type": "application/json"}
    body = {
        "schema": "musitu.forge.custody_upload_intent.v1",
        "manifest": manifest_value,
        "manifest_sha256": manifest_sha,
        "chunk_size": 512 * 1024,
        "chunk_count": 1,
    }
    conn.request("POST", "/v1/custody/uploads", json.dumps(body), headers)
    response = conn.getresponse()
    payload = json.loads(response.read())
    assert response.status == 201, (response.status, payload)
    return payload, headers


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        release = root / "release"
        release.mkdir()
        custody = setup_custody(root)
        bridge = QualifiedFieldPilotAuthorityBridge(
            custody,
            required_protocol_digest=PROTOCOL,
        )
        assignment_signer, _ = signer(root, release, "assignment-key")
        receipt_signer, receipt_private = signer(root, release, "receipt-key")
        code = "activation-code-with-at-least-24-chars"
        sessions = DeviceSessionAuthority(
            bridge=bridge,
            activation_registry_path=registry(root, code),
            state_root=root / "session-state",
            release_root=release,
        )
        uploads = UploadCustodyStore(
            root=root / "upload-state",
            bridge=bridge,
            receipt_signer=receipt_signer,
            release_root=release,
        )
        runtime = ForgeMobileAuthorityRuntime(
            bridge=bridge,
            sessions=sessions,
            assignment_signer=assignment_signer,
            uploads=uploads,
        )
        server = ForgeMobileAuthorityServer(("127.0.0.1", 0), runtime)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        conn = http.client.HTTPConnection(
            "127.0.0.1",
            server.server_address[1],
            timeout=5,
        )
        try:
            auth = activate(conn, code)
            conn.request(
                "GET",
                "/v1/field/assignments?technician_id=tech-1",
                headers=auth,
            )
            response = conn.getresponse()
            batch = json.loads(response.read())
            assert response.status == 200 and len(batch["assignments"]) == 1

            media = b"privacy-reviewed-image-realcore"
            image_manifest, image_manifest_sha = manifest(
                media,
                "image",
                "evidence-image-realcore",
            )
            upload, headers = initiate(
                conn,
                auth,
                image_manifest,
                image_manifest_sha,
            )
            session_id = upload["session_id"]
            conn.request(
                "GET",
                f"/v1/custody/uploads/{session_id}",
                headers=auth,
            )
            response = conn.getresponse()
            resumed = json.loads(response.read())
            assert response.status == 200 and resumed["next_chunk_index"] == 0

            chunk_headers = {
                **auth,
                "Content-Type": "application/octet-stream",
                "X-MUSITU-Chunk-SHA256": hashlib.sha256(media).hexdigest(),
            }
            for _ in range(2):
                conn.request(
                    "PUT",
                    f"/v1/custody/uploads/{session_id}/chunks/0",
                    media,
                    chunk_headers,
                )
                response = conn.getresponse()
                response.read()
                assert response.status == 204

            commit = {
                "schema": "musitu.forge.custody_commit_request.v1",
                "evidence_id": image_manifest["evidence_id"],
                "asset_sha256": image_manifest["asset_sha256"],
                "envelope_sha256": image_manifest["envelope_sha256"],
                "manifest_sha256": image_manifest_sha,
            }
            conn.request(
                "POST",
                f"/v1/custody/uploads/{session_id}/commit",
                json.dumps(commit),
                headers,
            )
            response = conn.getresponse()
            sealed_1 = json.loads(response.read())
            assert response.status == 201
            receipt_private.public_key().verify(
                base64.b64decode(sealed_1["signature"]["value_base64"]),
                canonical_bytes(sealed_1["receipt"]),
            )
            conn.request(
                "POST",
                f"/v1/custody/uploads/{session_id}/commit",
                json.dumps(commit),
                headers,
            )
            response = conn.getresponse()
            sealed_2 = json.loads(response.read())
            assert response.status == 201 and sealed_1 == sealed_2

            try:
                uploads.resume("../unsafe-session", "tech-1")
                raise AssertionError("unsafe session accepted")
            except ValueError as exc:
                assert str(exc) == "upload_session_id_invalid"

            code_2 = "activation-code-second-at-least-24-chars"
            sessions.activation_registry_path = registry(root, code_2)
            auth_2 = activate(conn, code_2)
            video = b"raw-video-realcore"
            video_manifest, video_manifest_sha = manifest(
                video,
                "video",
                "evidence-video-realcore",
            )
            video_upload, video_headers = initiate(
                conn,
                auth_2,
                video_manifest,
                video_manifest_sha,
            )
            video_session_id = video_upload["session_id"]
            video_chunk_headers = {
                **auth_2,
                "Content-Type": "application/octet-stream",
                "X-MUSITU-Chunk-SHA256": hashlib.sha256(video).hexdigest(),
            }
            conn.request(
                "PUT",
                f"/v1/custody/uploads/{video_session_id}/chunks/0",
                video,
                video_chunk_headers,
            )
            response = conn.getresponse()
            response.read()
            assert response.status == 204
            video_commit = {
                "schema": "musitu.forge.custody_commit_request.v1",
                "evidence_id": video_manifest["evidence_id"],
                "asset_sha256": video_manifest["asset_sha256"],
                "envelope_sha256": video_manifest["envelope_sha256"],
                "manifest_sha256": video_manifest_sha,
            }
            conn.request(
                "POST",
                f"/v1/custody/uploads/{video_session_id}/commit",
                json.dumps(video_commit),
                video_headers,
            )
            response = conn.getresponse()
            pending = json.loads(response.read())
            assert response.status == 425
            assert pending["error"] == "video_derivation_runtime_not_qualified"

            revocation_image = b"revocation-image"
            revocation_manifest, revocation_manifest_sha = manifest(
                revocation_image,
                "image",
                "evidence-revocation-realcore",
            )
            revocation_upload, _ = initiate(
                conn,
                auth_2,
                revocation_manifest,
                revocation_manifest_sha,
            )
            custody.revoke_partner(
                "org-1",
                revocation_reference="rev:test",
                reason="ended",
            )
            assert custody.verify() == ()
            conn.request(
                "GET",
                f"/v1/custody/uploads/{revocation_upload['session_id']}",
                headers=auth_2,
            )
            response = conn.getresponse()
            error = json.loads(response.read())
            assert response.status == 401, (response.status, error)

            snapshot = custody.snapshot()
            print("QUALIFIED_CORE_UPLOAD_HTTP_REGRESSION_PASS")
            print("CUSTODY_SNAPSHOT", snapshot["snapshot_sha256"])
            print("LEDGER_EVENTS", snapshot["ledger_event_count"])
        finally:
            conn.close()
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    main()
