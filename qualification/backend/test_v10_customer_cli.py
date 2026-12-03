"""Real subprocess tests for the V10 read-only customer candidate entrypoint."""
import json,subprocess,sys,unittest,shutil,tempfile
from pathlib import Path

SCRIPT=Path("/opt/forge/app/qualification/backend/v10_candidate_gate.py")
BUNDLE=Path("/opt/forge/out")
RELEASE="artifact.release.musitu-forge-v10-metadata-candidate"

def invoke(command,*extra):
    return subprocess.run([sys.executable,"-S",str(SCRIPT),command,*extra],capture_output=True,text=True,timeout=120,check=False)

class CustomerCLI(unittest.TestCase):
    def test_version_and_status_use_v10_registry(self):
        version=invoke("version")
        self.assertEqual(version.returncode,0,"V10_VERSION_COMMAND_NOT_AVAILABLE")
        v=json.loads(version.stdout)
        self.assertEqual(v["registry_id"],RELEASE)
        self.assertFalse(v["production_authorized"])
        status=invoke("status")
        self.assertEqual(status.returncode,0,"V10_STATUS_COMMAND_NOT_AVAILABLE")
        s=json.loads(status.stdout)
        self.assertEqual(s["registry_id"],RELEASE)
        self.assertEqual(s["ledger_sha256"],"2c2ca6f2c9756cc5299bd4a3c6164cfe83d435958844e6a7a557ec4f9453a124")
        self.assertTrue(s["ledger"]["integrity_valid"])
        self.assertTrue(s["ledger"]["unchanged_by_status"])
        self.assertTrue(s["unified_registry"]["ready"])
        self.assertFalse(s["production_authorized"])

    def test_mastery_status_uses_fresh_evidence(self):
        result=invoke("forge-mastery-status")
        self.assertEqual(result.returncode,0,"V10_MASTERY_STATUS_COMMAND_NOT_AVAILABLE")
        s=json.loads(result.stdout)
        self.assertTrue(s["passed"])
        self.assertEqual(s["mastery_evidence_sha256"],"a4ba12b7e8db7b4be247463585bb0fcb6389c0b0795ef81f3cb97f51c1c3df0c")
        self.assertFalse(s["production_authorized"])

    def test_tampered_bundle_blocks_status(self):
        # Dedicated disposable qualification output, not production state.
        file=BUNDLE/"overlay/V10_SOURCE_MANIFEST.json"
        original=file.read_bytes()
        try:
            file.write_bytes(original+b" ")
            result=invoke("status")
            self.assertNotEqual(result.returncode,0)
            self.assertIn("METADATA_HASH_DENIED",result.stdout+result.stderr)
            self.assertNotIn('"integrity_valid": true',result.stdout.lower())
        finally:
            file.write_bytes(original)

    def test_promotion_command_is_not_exposed(self):
        self.assertNotEqual(invoke("admit").returncode,0)

if __name__=="__main__":unittest.main()
