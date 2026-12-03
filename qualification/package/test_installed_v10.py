"""Verify actual installed private runtime package; run on disposable Linux runner."""
import json,subprocess,sys,unittest
from pathlib import Path
PKG=Path("/opt/musitu/forge-v10")
CLI=Path("/usr/bin/musitu-forge-v10")

def run(*args,timeout=120):
    return subprocess.run(args,capture_output=True,text=True,timeout=timeout,check=False)

class InstalledPackage(unittest.TestCase):
    def test_installation_and_commands(self):
        self.assertTrue(CLI.is_file(),"V10_INSTALLABLE_LAUNCHER_MISSING")
        self.assertTrue(PKG.is_dir(),"V10_INSTALLATION_MISSING")
        for command in ("version","self-check","status","forge-mastery-status"):
            with self.subTest(command=command):
                p=run(str(CLI),command)
                self.assertEqual(p.returncode,0,"INSTALLED_COMMAND_FAILED:"+command)
                data=json.loads(p.stdout)
                self.assertEqual(data["registry_id"],"artifact.release.musitu-forge-v10-metadata-candidate")
                self.assertFalse(data["production_authorized"])
                if command=="status":
                    self.assertTrue(data["ledger"]["integrity_valid"])
                    self.assertTrue(data["ledger"]["unchanged_by_status"])
                if command in ("self-check","forge-mastery-status"):
                    self.assertTrue(data["passed"])
    def test_installation_denies_unqualified_dispatch(self):
        self.assertTrue(CLI.is_file(),"V10_INSTALLABLE_LAUNCHER_MISSING")
        self.assertNotEqual(run(str(CLI),"admit").returncode,0)
    def test_installed_bundle_tamper_denied(self):
        self.assertTrue(CLI.is_file(),"V10_INSTALLABLE_LAUNCHER_MISSING")
        f=PKG/"bundle/overlay/V10_SOURCE_MANIFEST.json"
        original=f.read_bytes()
        try:
            f.write_bytes(original+b" ")
            r=run(str(CLI),"status")
            self.assertNotEqual(r.returncode,0)
            self.assertIn("METADATA_HASH_DENIED",r.stdout+r.stderr)
        finally:
            f.write_bytes(original)
if __name__=="__main__":unittest.main(verbosity=2)
