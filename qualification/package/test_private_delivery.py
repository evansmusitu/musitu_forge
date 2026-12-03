"""Behavioral tests for private delivery receipt and byte binding."""
import hashlib,json,os,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
import private_delivery as delivery
SCRIPT=Path(__file__).with_name("private_delivery.py")
class Delivery(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        self.package=self.root/"musitu-forge-v10-private_10.0.0~private1_amd64.deb"
        subprocess.run(["dpkg-deb","--root-owner-group","--build",str(self.make_package()),str(self.package)],check=True,capture_output=True)
        self.commit="a"*40
        self.receipt=self.root/"PACKAGE_BUILD_RECEIPT.json"
        self.data={"schema":"musitu.forge.v10.private_package_build.v1","source_commit":self.commit,"package":self.package.name,"package_sha256":hashlib.sha256(self.package.read_bytes()).hexdigest(),"package_bytes":self.package.stat().st_size,"architecture":"amd64","runtime_gate":True,"customer_cli_tests":4,"installation_verified":True,"installed_regressions_passed":3,"uninstall_verified":True,"distribution_authorized":False,"production_authorized":False,"tree_audit":{"complete_private_pem_scan_passed":True}}
        self.save()
    def make_package(self):
        p=self.root/"stage";(p/"DEBIAN").mkdir(parents=True)
        (p/"DEBIAN/control").write_text("Package: musitu-forge-v10-private\nVersion: 10.0.0~private1\nArchitecture: amd64\nMaintainer: Fixture <fixture@example.invalid>\nDescription: Fixture only\n")
        return p
    def save(self):self.receipt.write_text(json.dumps(self.data))
    def invoke(self,command="verify-only"):
        return subprocess.run([sys.executable,str(SCRIPT),command,"--package",str(self.package),"--receipt",str(self.receipt),"--commit",self.commit],capture_output=True,text=True)
    def test_exact_bytes_and_install_receipt(self):
        r=self.invoke();self.assertEqual(r.returncode,0,"PRIVATE_DELIVERY_VERIFY_NOT_AVAILABLE")
        self.assertTrue(json.loads(r.stdout)["package_verified"])
    def test_tampered_and_unqualified_denied(self):
        self.data["installation_verified"]=False;self.save()
        r=self.invoke();self.assertNotEqual(r.returncode,0);self.assertIn("DELIVERY_QUALIFICATION_DENIED",r.stderr)
        self.data["installation_verified"]=True;self.save()
        with self.package.open("ab") as f:f.write(b"x")
        r=self.invoke();self.assertNotEqual(r.returncode,0);self.assertIn("DELIVERY_PACKAGE_BYTES_DENIED",r.stderr)
    def test_delivery_not_allowed_off_protected_main(self):
        r=self.invoke("deliver")
        self.assertNotEqual(r.returncode,0);self.assertIn("DELIVERY_PROTECTED_MAIN_DENIED",r.stderr)
    def test_delivery_accepts_provider_normalized_name_only_with_exact_bytes(self):
        tag="forge-v10-private-"+self.commit+"-42"
        draft=dict(id=100,draft=True,published_at=None,tag_name=tag,target_commitish=self.commit,assets=[])
        asset=dict(id=101,name="musitu-forge-v10-private_10.0.0.private1_amd64.deb",state="uploaded",size=self.data["package_bytes"],digest="sha256:"+self.data["package_sha256"])
        for changed,expected in [({},True),({"name":"unrelated.deb"},False),({"digest":"sha256:"+"0"*64},False),({"size":asset["size"]+1},False)]:
            final={**draft,"assets":[{**asset,**changed}]}
            with patch.object(delivery,"main_authority",return_value="42"),patch.object(delivery,"verify_current_main"),patch.object(delivery,"verify_owner_access"),patch.object(delivery,"anonymous_denied",return_value=True),patch.object(delivery,"gh",side_effect=[draft,draft,final,final]),patch.object(delivery.subprocess,"run") as run:
                def provider_command(args,**kwargs):
                    if "Accept: application/octet-stream" in args:
                        kwargs["stdout"].write(self.package.read_bytes())
                    return SimpleNamespace(returncode=0)
                run.side_effect=provider_command
                if expected:
                    result=delivery.deliver(self.package,self.data,self.commit)
                    self.assertEqual(result["asset_id"],101)
                    self.assertTrue(result["authenticated_byte_readback"])
                    self.assertEqual(result["package"],self.package.name)
                else:
                    with self.assertRaisesRegex(ValueError,"DELIVERY_ASSET_METADATA_DENIED"):
                        delivery.deliver(self.package,self.data,self.commit)
                    self.assertEqual(run.call_count,1)
if __name__=="__main__":unittest.main(verbosity=2)
