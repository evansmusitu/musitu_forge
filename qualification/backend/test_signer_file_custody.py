"""Focused real signer filesystem tests. Only unavailable core authority import is stubbed."""
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

# The signer has no core dependency at execution time. The exact-runtime suite
# separately verifies the real core integration. No signer or crypto mock.
core = types.ModuleType("core.forge1.field_pilot_custody")
core.FieldPilotCustodyError = type("FieldPilotCustodyError", (Exception,), {})
core.FieldPilotCustodyStore = type("FieldPilotCustodyStore", (), {})
source = Path(__file__).resolve().parents[2] / "apps/musitu_forge_custody_server/authority_bridge.py"
spec = importlib.util.spec_from_file_location("forge_signer_custody_unit", source)
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
with patch.dict(sys.modules, {"core.forge1.field_pilot_custody": core}):
    spec.loader.exec_module(module)
Signer = module.ExternalEd25519Signer

class SignerFileCustody(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.release = self.root / "release"
        self.release.mkdir()
        self.key = self.root / "owner.pem"
        self.private = Ed25519PrivateKey.generate()
        self.key.write_bytes(self.private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        self.key.chmod(0o600)

    def test_real_owner_key_still_signs(self):
        import base64
        signer = Signer("owner", self.key, self.release)
        result = signer.sign_envelope({"fixture": True}, schema="signed.fixture")
        self.private.public_key().verify(base64.b64decode(result["signature"]["value_base64"]), module.canonical_bytes(result["payload"]))

    def test_symlink_at_creation_denied(self):
        alias = self.root / "alias.pem"
        alias.symlink_to(self.key)
        with self.assertRaises((ValueError, PermissionError, OSError)):
            Signer("owner", alias, self.release)

    def test_replaced_key_symlink_denied_at_sign_time(self):
        signer = Signer("owner", self.key, self.release)
        other = self.root / "other.pem"
        self.key.rename(other)
        self.key.symlink_to(other)
        with self.assertRaises((ValueError, PermissionError, OSError)):
            signer.sign_envelope({"fixture": True}, schema="signed.fixture")

    def test_permission_change_denied_at_sign_time(self):
        signer = Signer("owner", self.key, self.release)
        self.key.chmod(0o644)
        with self.assertRaises((ValueError, PermissionError, OSError)):
            signer.sign_envelope({"fixture": True}, schema="signed.fixture")

    def test_parent_symlink_denied_at_creation(self):
        directory = self.root / "real"
        directory.mkdir()
        target = directory / "owner.pem"
        self.key.rename(target)
        alias = self.root / "alias"
        alias.symlink_to(directory, target_is_directory=True)
        with self.assertRaises((ValueError, PermissionError, OSError)):
            Signer("owner", alias / "owner.pem", self.release)

    def test_parent_replaced_after_initialization_denied(self):
        directory = self.root / "keys"
        directory.mkdir()
        target = directory / "owner.pem"
        self.key.rename(target)
        signer = Signer("owner", target, self.release)
        other = self.root / "moved"
        directory.rename(other)
        directory.symlink_to(other, target_is_directory=True)
        with self.assertRaises((ValueError, PermissionError, OSError)):
            signer.sign_envelope({"fixture": True}, schema="signed.fixture")

if __name__ == "__main__":
    unittest.main()
