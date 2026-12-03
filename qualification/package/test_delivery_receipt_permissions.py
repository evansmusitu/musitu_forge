"""Run the actual workflow shell step as the unprivileged CI runner.

Only the remote delivery program is substituted; root-owned build directory,
shell redirection, receipt copying and validation use real filesystem behavior.
No GitHub credentials or network operations are used.
"""
import json,os,subprocess,tempfile,textwrap,unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
WORKFLOW=ROOT/".github/workflows/forge-v10-private-main-delivery.yml"
class ReceiptPermissions(unittest.TestCase):
    def test_delivery_receipts_written_without_package_directory_write_access(self):
        self.assertNotEqual(os.geteuid(),0,"test must run as unprivileged CI runner")
        text=WORKFLOW.read_text()
        step=text.split("      - name: Deliver exact installed package into an authenticated unpublished draft\n",1)[1].split("      - name: Retain only non-sensitive receipt\n",1)[0]
        script=textwrap.dedent(step.split("        run: |\n",1)[1])
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);build=root/"forge-package";build.mkdir()
            original=build/"PACKAGE_BUILD_RECEIPT.json"
            original.write_text('{"fixture":true}\n')
            original.chmod(0o644)
            subprocess.run(["sudo","chown","root:root",str(build),str(original)],check=True)
            subprocess.run(["sudo","chmod","0755",str(build)],check=True)
            self.assertFalse(os.access(build,os.W_OK))
            tools=root/"bin";tools.mkdir()
            fake=tools/"sudo"
            fake.write_text("#!/bin/bash\nset -eu\n[[ \"$1\" == --preserve-env=* && \"$2\" == python3 && \"$3\" == qualification/package/private_delivery.py && \"$4\" == deliver ]]\nprintf '%s\\n' '{\"authenticated_byte_readback\":true,\"anonymous_access_denied\":true,\"draft\":true}'\n")
            fake.chmod(0o700)
            env={**os.environ,"PATH":str(tools)+":"+os.environ["PATH"],"RUNNER_TEMP":str(root),"GITHUB_SHA":"a"*40}
            try:
                result=subprocess.run(["bash","-c",script],env=env,capture_output=True,text=True)
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertIn("PRIVATE_DELIVERY_READBACK=PASS",result.stdout)
                receipt_dir=root/"forge-delivery-receipts"
                self.assertEqual((receipt_dir/"PACKAGE_BUILD_RECEIPT.json").read_bytes(),original.read_bytes())
                self.assertTrue(json.loads((receipt_dir/"PRIVATE_DELIVERY_RECEIPT.json").read_text())["draft"])
                self.assertFalse((build/"PRIVATE_DELIVERY_RECEIPT.json").exists())
            finally:
                subprocess.run(["sudo","chown","-R",f"{os.getuid()}:{os.getgid()}",str(build)],check=True)
if __name__=="__main__":unittest.main(verbosity=2)
