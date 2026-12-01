"""Focused still-image commit recovery; actual store/files/signing, fixture authority only."""
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
core = types.ModuleType("core.forge1.field_pilot_custody")
core.FieldPilotCustodyError = type("FieldPilotCustodyError", (Exception,), {})
core.FieldPilotCustodyStore = type("FieldPilotCustodyStore", (), {})
with patch.dict(sys.modules, {"core.forge1.field_pilot_custody": core}):
    from apps.musitu_forge_custody_server import upload_custody as upload
    from apps.musitu_forge_custody_server import derived_upload_custody as derived
    from apps.musitu_forge_custody_server.authority_bridge import ExternalEd25519Signer, canonical_bytes

class Authority:
    required_protocol_digest = "a" * 64
    active = True
    def authority_status(self, **kwargs):
        return dict(partner_active=self.active, technician_active=self.active, assignment_active=self.active, custody_snapshot_sha256="b" * 64)

class CommitRecovery(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        key = Ed25519PrivateKey.generate()
        p = self.root / "key.pem"
        p.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        p.chmod(0o600)
        self.signer = ExternalEd25519Signer("fixture", p)
        self.bridge = Authority()

    def prepare(self, cls, root, tech="tech-1", data=b"image", *, video=False, runtime=None):
        store = cls(root=root, bridge=self.bridge, receipt_signer=self.signer, **({"derivation_runtime": runtime} if video else {}))
        digest = hashlib.sha256(data).hexdigest()
        manifest = dict(evidence_id="evidence-1", asset_sha256=digest, envelope_sha256="e"*64, byte_length=len(data), media_kind="image", assignment=dict(assignment_id="assignment-1", technician_id=tech, protocol_digest="a"*64), privacy_review=dict(status="APPROVED", human_review_confirmed=True, metadata_reencoded=True, sanitized_sha256=digest))
        if video:
            manifest.update(media_kind="video", phase="healthy", view="full_equipment", video_sequence_plan=dict(derivation_status="SERVER_DERIVATION_REQUIRED", plan_sha256="c"*64, required_frame_count=1))
        m = hashlib.sha256(canonical_bytes(manifest)).hexdigest()
        manifest["manifest_sha256"] = m
        session = store.initiate(tech, dict(schema="musitu.forge.custody_upload_intent.v1", manifest=manifest, manifest_sha256=m, chunk_size=512*1024, chunk_count=1))["session_id"]
        store.put_chunk(session, tech, 0, data, digest)
        request = dict(schema="musitu.forge.custody_commit_request.v1", evidence_id="evidence-1", asset_sha256=digest, envelope_sha256="e"*64, manifest_sha256=m)
        return store, session, request

    def test_recover_after_receipt_written_before_session_update(self):
        for cls in (upload.UploadCustodyStore, derived.DerivedUploadCustodyStore):
            with self.subTest(store=cls.__name__):
                root = self.root / cls.__name__
                store, sid, request = self.prepare(cls, root)
                original = upload._write_private_json
                def fail_session(path, payload, **kwargs):
                    if path == store._session_path(sid) and payload.get("state") == "SERVER_SEALED":
                        raise OSError("simulated crash before session state update")
                    return original(path, payload, **kwargs)
                with patch.object(upload, "_write_private_json", side_effect=fail_session), patch.object(derived, "_write_private_json", side_effect=fail_session):
                    with self.assertRaisesRegex(OSError, "simulated crash"):
                        store.commit(sid, "tech-1", request)
                expected = upload._read_private_json(store._receipt_path("evidence-1"))
                restarted = cls(root=root, bridge=self.bridge, receipt_signer=self.signer)
                self.assertEqual(restarted.commit(sid, "tech-1", request), expected)
                self.assertEqual(restarted.commit(sid, "tech-1", request), expected)
                self.assertEqual(restarted._load(sid)["state"], "SERVER_SEALED")

    def test_conflicting_receipt_not_reused_for_other_technician(self):
        root = self.root / "collision"
        store, sid, request = self.prepare(upload.UploadCustodyStore, root)
        receipt = store.commit(sid, "tech-1", request)
        second, sid2, req2 = self.prepare(upload.UploadCustodyStore, root, tech="tech-2")
        with self.assertRaises((PermissionError, ValueError, FileExistsError)):
            second.commit(sid2, "tech-2", req2)
        self.assertEqual(upload._read_private_json(store._receipt_path("evidence-1")), receipt)

    def test_video_commit_recovery_preserves_derivation_binding(self):
        class Runtime:
            def derive(self, *, record, chunk_root):
                return dict(schema="musitu.forge.derived_frame_manifest.v1", derivation_status="DERIVED_AND_VALIDATED", source_evidence_id=record["evidence_id"], source_asset_sha256=record["asset_sha256"], video_sequence_plan_sha256="c"*64, protocol_digest="a"*64, phase="healthy", view="full_equipment", derived_frame_count=1, frames=[{}], manifest_sha256="d"*64, v9_temporal_span_seconds=2.0, protocol_minimum_duration_seconds=1.0, runtime={"fixture": True})
        cls = derived.DerivedUploadCustodyStore
        root = self.root / "video"
        store, sid, request = self.prepare(cls, root, data=b"fixture-video", video=True, runtime=Runtime())
        original = derived._write_private_json
        def fail_session(path, payload, **kwargs):
            if path == store._session_path(sid) and payload.get("state") == "SERVER_SEALED":
                raise OSError("simulated crash")
            return original(path, payload, **kwargs)
        with patch.object(derived, "_write_private_json", side_effect=fail_session):
            with self.assertRaisesRegex(OSError, "simulated crash"):
                store.commit(sid, "tech-1", request)
        expected = upload._read_private_json(store._receipt_path("evidence-1"))
        restarted = cls(root=root, bridge=self.bridge, receipt_signer=self.signer, derivation_runtime=Runtime())
        self.assertEqual(restarted.commit(sid, "tech-1", request), expected)
        self.assertEqual(restarted._load(sid)["derived_frames_manifest_sha256"], "d"*64)
        self.assertEqual(restarted.commit(sid, "tech-1", request), expected)
        # The sealed retry must not accept locally tampered receipts.
        changed = dict(expected)
        changed["receipt"] = {**expected["receipt"], "derived_frames_manifest_sha256": "f"*64}
        original(restarted._receipt_path("evidence-1"), changed, replace=True)
        with self.assertRaises((ValueError, PermissionError)):
            restarted.commit(sid, "tech-1", request)

    def test_revocation_blocks_retry(self):
        root = self.root / "revoked"
        store, sid, req = self.prepare(upload.UploadCustodyStore, root)
        store.commit(sid, "tech-1", req)
        self.bridge.active = False
        with self.assertRaises(PermissionError):
            store.commit(sid, "tech-1", req)

if __name__ == "__main__":
    unittest.main()
