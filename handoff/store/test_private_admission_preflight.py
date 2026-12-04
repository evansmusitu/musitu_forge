"""Offline tests for private draft package preflight; actual Debian fixture bytes."""
import hashlib,json,subprocess,tempfile,unittest,zipfile
from pathlib import Path
import forge_store_admission as admission
import private_admission_preflight as preflight

COMMIT="a"*40
RUN=42
WORKFLOW=77
REPO_ID=1475546994
NAME="musitu-forge-v10-private_10.0.0~private1_amd64.deb"
class PrivatePreflight(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.root=Path(temp.name);self.package=self.root/NAME
        stage=self.root/"stage";(stage/"DEBIAN").mkdir(parents=True)
        (stage/"DEBIAN/control").write_text("Package: musitu-forge-v10-private\nVersion: 10.0.0~private1\nArchitecture: amd64\nMaintainer: Fixture <fixture@example.invalid>\nDescription: Fixture only\n")
        subprocess.run(["dpkg-deb","--root-owner-group","--build",str(stage),str(self.package)],check=True,capture_output=True)
        self.sha=hashlib.sha256(self.package.read_bytes()).hexdigest();self.size=self.package.stat().st_size
        self.build=dict(schema="musitu.forge.v10.private_package_build.v1",source_commit=COMMIT,package=NAME,package_sha256=self.sha,package_bytes=self.size,architecture="amd64",runtime_gate=True,customer_cli_tests=4,installation_verified=True,installed_regressions_passed=3,uninstall_verified=True,distribution_authorized=False,production_authorized=False,tree_audit={"complete_private_pem_scan_passed":True})
        self.delivery=dict(schema="musitu.forge.v10.private_delivery.v1",source_commit=COMMIT,build_run_id=RUN,release_id=100,asset_id=101,package=NAME,package_sha256=self.sha,package_bytes=self.size,authenticated_byte_readback=True,anonymous_access_denied=True,draft=True,production_authorized=False,public_distribution_authorized=False)
        self.run=dict(id=RUN,workflow_id=WORKFLOW,head_sha=COMMIT,head_branch="main",head_repository={"id":REPO_ID},status="completed",conclusion="success",event="workflow_dispatch",path=".github/workflows/forge-v10-private-main-delivery.yml")
        self.release=dict(id=100,draft=True,published_at=None,tag_name="forge-v10-private-"+COMMIT+"-"+str(RUN),target_commitish=COMMIT,assets=[dict(id=101,name=NAME,state="uploaded",size=self.size,digest="sha256:"+self.sha)])
        self.archive=self.root/"receipt.zip"
    def bundle(self,extra=None):
        with zipfile.ZipFile(self.archive,"w") as z:
            z.writestr("PACKAGE_BUILD_RECEIPT.json",json.dumps(self.build))
            z.writestr("PRIVATE_DELIVERY_RECEIPT.json",json.dumps(self.delivery))
            if extra:z.writestr(extra,b"x")
        return "sha256:"+hashlib.sha256(self.archive.read_bytes()).hexdigest()
    def test_exact_private_draft_binds_real_package_bytes(self):
        digest=self.bundle()
        result=preflight.verify_candidate(self.run,RUN,WORKFLOW,COMMIT,self.archive,digest,self.release,self.package,anonymous_denied=lambda endpoint:True)
        self.assertEqual(result,{"artifactSha256":self.sha,"artifactBytes":self.size})
    def test_public_or_mismatched_draft_is_denied(self):
        digest=self.bundle()
        for run,release,anonymous in [(self.run,{**self.release,"draft":False},True),(self.run,self.release,False),({**self.run,"event":"push"},self.release,True),({**self.run,"path":".github/workflows/other.yml"},self.release,True),(self.run,{**self.release,"assets":[{**self.release["assets"][0],"id":102}]},True)]:
            with self.assertRaises(ValueError):
                preflight.verify_candidate(run,RUN,WORKFLOW,COMMIT,self.archive,digest,release,self.package,anonymous_denied=lambda endpoint:anonymous)
    def test_tampered_receipts_and_bytes_are_denied(self):
        for change in [{"build_run_id":43},{"authenticated_byte_readback":False},{"package_sha256":"b"*64},{"public_distribution_authorized":True}]:
            old=self.delivery;self.delivery={**old,**change}
            with self.assertRaises(ValueError):
                preflight.verify_candidate(self.run,RUN,WORKFLOW,COMMIT,self.archive,self.bundle(),self.release,self.package,anonymous_denied=lambda _:True)
            self.delivery=old
        digest=self.bundle(extra="NON_DISTRIBUTABLE_QUALIFICATION_BUILD.txt")
        with self.assertRaises(ValueError):
            preflight.verify_candidate(self.run,RUN,WORKFLOW,COMMIT,self.archive,digest,self.release,self.package,anonymous_denied=lambda _:True)
        digest=self.bundle()
        with self.package.open("ab") as f:f.write(b"x")
        with self.assertRaises(ValueError):
            preflight.verify_candidate(self.run,RUN,WORKFLOW,COMMIT,self.archive,digest,self.release,self.package,anonymous_denied=lambda _:True)
    def test_authenticated_retrieval_validates_before_downloading_package(self):
        digest=self.bundle()
        artifact={"id":55,"name":"forge-private-main-package-receipt","expired":False,"size_in_bytes":self.archive.stat().st_size,"digest":digest,"workflow_run":{"id":RUN,"head_sha":COMMIT,"repository_id":REPO_ID,"head_repository_id":REPO_ID,"head_branch":"main"}}
        prefix="repos/evansmusitu/musitu_forge/"
        calls=[]
        def provider(path):
            calls.append(("get",path))
            if path==prefix+"branches/main":return {"protected":True,"commit":{"sha":COMMIT}}
            if path==prefix+"actions/runs/42":return self.run
            if path.startswith(prefix+"actions/runs/42/artifacts?"):return {"total_count":1,"artifacts":[artifact]}
            if path==prefix+"releases/100":return self.release
            self.fail("Unexpected provider request")
        def download(path,dest,limit):
            calls.append(("download",path))
            if path==prefix+"actions/artifacts/55/zip":raw=self.archive.read_bytes()
            elif path==prefix+"releases/assets/101":raw=self.package.read_bytes()
            else:self.fail("Unexpected download")
            self.assertLessEqual(len(raw),limit)
            dest.write_bytes(raw);dest.chmod(0o600)
        self.assertTrue(callable(getattr(preflight,"retrieve_candidate",None)),"PRIVATE_PROVIDER_RETRIEVAL_NOT_IMPLEMENTED")
        result=preflight.retrieve_candidate(RUN,WORKFLOW,COMMIT,provider=provider,download=download,anonymous_denied=lambda _:True)
        self.assertEqual(result,{"artifactSha256":self.sha,"artifactBytes":self.size})
        self.assertIn(("download",prefix+"releases/assets/101"),calls)
        calls.clear();self.release["draft"]=False
        with self.assertRaises(ValueError):
            preflight.retrieve_candidate(RUN,WORKFLOW,COMMIT,provider=provider,download=download,anonymous_denied=lambda _:True)
        self.assertNotIn(("download",prefix+"releases/assets/101"),calls)
        calls.clear();self.release["draft"]=True
        with self.assertRaises(ValueError):
            preflight.retrieve_candidate(RUN,WORKFLOW,COMMIT,provider=provider,download=download,anonymous_denied=lambda _:False)
        self.assertNotIn(("download",prefix+"releases/assets/101"),calls)

    def test_provider_normalized_asset_name_preserves_local_debian_identity(self):
        self.release["assets"][0]["name"]="musitu-forge-v10-private_10.0.0.private1_amd64.deb"
        digest=self.bundle()
        result=preflight.verify_candidate(self.run,RUN,WORKFLOW,COMMIT,self.archive,digest,self.release,self.package,anonymous_denied=lambda _:True)
        self.assertEqual(result,{"artifactSha256":self.sha,"artifactBytes":self.size})
        self.release["assets"][0]["name"]="unrelated.deb"
        with self.assertRaises(ValueError):
            preflight.verify_candidate(self.run,RUN,WORKFLOW,COMMIT,self.archive,digest,self.release,self.package,anonymous_denied=lambda _:True)


    def test_failed_provider_request_reports_safe_stage_without_exception_text(self):
        import contextlib,io,os
        from unittest.mock import patch
        err=io.StringIO()
        env={"GITHUB_REPOSITORY":"evansmusitu/musitu_forge","GITHUB_REPOSITORY_ID":"1475546994","GITHUB_REF":"refs/heads/main","GITHUB_REF_PROTECTED":"true","GITHUB_SHA":COMMIT,"GITHUB_EVENT_NAME":"workflow_dispatch"}
        with patch.dict(os.environ,env,clear=True),patch("sys.argv",["preflight","--run-id",str(RUN),"--commit",COMMIT]),patch.object(preflight,"gh_json",side_effect=RuntimeError("SECRET_SHOULD_NOT_APPEAR")),contextlib.redirect_stderr(err):
            self.assertEqual(preflight.main(),1)
        self.assertIn("FORGE_PRIVATE_RETRIEVAL_DENIED: WORKFLOW_METADATA",err.getvalue())
        self.assertNotIn("SECRET_SHOULD_NOT_APPEAR",err.getvalue())

    def test_historical_delivery_requires_exact_protected_verifier_and_ancestor(self):
        verifier="b"*40
        digest=self.bundle()
        artifact={"id":55,"name":"forge-private-main-package-receipt","expired":False,"size_in_bytes":self.archive.stat().st_size,"digest":digest,"workflow_run":{"id":RUN,"head_sha":COMMIT,"repository_id":REPO_ID,"head_repository_id":REPO_ID,"head_branch":"main"}}
        prefix="repos/evansmusitu/musitu_forge/"
        main_sha=verifier
        ancestor={"status":"ahead","behind_by":0,"ahead_by":1,"merge_base_commit":{"sha":COMMIT},"base_commit":{"sha":COMMIT}}
        downloads=[]
        def provider(path):
            if path==prefix+"branches/main":return {"protected":True,"commit":{"sha":main_sha}}
            if path==prefix+"compare/"+COMMIT+"..."+verifier:return ancestor
            if path==prefix+"actions/runs/42":return self.run
            if path.startswith(prefix+"actions/runs/42/artifacts?"):return {"total_count":1,"artifacts":[artifact]}
            if path==prefix+"releases/100":return self.release
            self.fail("Unexpected provider request: "+path)
        def download(path,dest,limit):
            downloads.append(path)
            dest.write_bytes(self.archive.read_bytes() if path==prefix+"actions/artifacts/55/zip" else self.package.read_bytes())
        kwargs=dict(provider=provider,download=download,anonymous_denied=lambda _:True,verifier_commit=verifier)
        self.assertEqual(preflight.retrieve_candidate(RUN,WORKFLOW,COMMIT,**kwargs),{"artifactSha256":self.sha,"artifactBytes":self.size})
        downloads.clear()
        ancestor["status"]="diverged"
        with self.assertRaises(ValueError):preflight.retrieve_candidate(RUN,WORKFLOW,COMMIT,**kwargs)
        self.assertEqual(downloads,[])
        ancestor["status"]="ahead"
        main_sha="c"*40
        with self.assertRaises(ValueError):preflight.retrieve_candidate(RUN,WORKFLOW,COMMIT,**kwargs)
        self.assertEqual(downloads,[])


    def test_receipt_transport_follows_signed_redirect_without_forwarding_token(self):
        import io,os,urllib.error
        from unittest.mock import patch
        self.bundle()
        raw=self.archive.read_bytes()
        target=self.root/"download.zip"
        calls=[]
        class Response(io.BytesIO):
            status=200
        class Opener:
            def open(self,req,timeout):
                calls.append(req)
                if len(calls)==1:
                    raise urllib.error.HTTPError(req.full_url,302,"Found",{"Location":"https://productionresultssa.blob.core.windows.net/test.zip?sig=fixture"},io.BytesIO())
                return Response(raw)
        with patch.dict(os.environ,{"GH_TOKEN":"fixture-token"}),patch("urllib.request.build_opener",return_value=Opener()):
            preflight.download_authenticated("repos/evansmusitu/musitu_forge/actions/artifacts/55/zip",target,len(raw))
        self.assertEqual(target.read_bytes(),raw)
        self.assertEqual(calls[0].get_header("Authorization"),"Bearer fixture-token")
        self.assertIsNone(calls[1].get_header("Authorization"))
        self.assertEqual(calls[0].get_header("Accept"),"application/vnd.github+json")
        self.assertEqual(target.stat().st_mode & 0o777,0o600)

    def test_receipt_transport_denies_untrusted_redirect_and_oversize(self):
        import io,os,urllib.error
        from unittest.mock import patch
        target=self.root/"download.zip"
        class Response(io.BytesIO):
            status=200
        class Opener:
            def __init__(self,mode):self.mode=mode;self.calls=0
            def open(self,req,timeout):
                self.calls+=1
                if self.mode=="redirect":
                    raise urllib.error.HTTPError(req.full_url,302,"Found",{"Location":"https://example.invalid/private.zip"},io.BytesIO())
                return Response(b"123456")
        for mode,expected in [("redirect","REDIRECT_HOST"),("oversize","SIZE_LIMIT")]:
            opener=Opener(mode)
            with patch.dict(os.environ,{"GH_TOKEN":"fixture-token"}),patch("urllib.request.build_opener",return_value=opener):
                with self.assertRaisesRegex(ValueError,expected):
                    preflight.download_authenticated("repos/evansmusitu/musitu_forge/actions/artifacts/55/zip",target,5)
            self.assertEqual(opener.calls,1)
            self.assertFalse(target.exists())


    def test_private_metadata_distinguishes_asset_mismatch_and_anonymous_denial(self):
        import copy
        release=copy.deepcopy(self.release)
        release["assets"][0]["digest"]="sha256:"+"0"*64
        with self.assertRaisesRegex(ValueError,"PRIVATE_ASSET_METADATA"):
            preflight.verify_private_metadata(self.build,self.delivery,release,RUN,COMMIT,lambda _:True)
        with self.assertRaisesRegex(ValueError,"ANONYMOUS_DRAFT_NOT_DENIED"):
            preflight.verify_private_metadata(self.build,self.delivery,self.release,RUN,COMMIT,lambda _:False)
        with self.assertRaisesRegex(ValueError,"ANONYMOUS_ASSET_NOT_DENIED"):
            preflight.verify_private_metadata(self.build,self.delivery,self.release,RUN,COMMIT,lambda endpoint:"/assets/" not in endpoint)

    def test_anonymous_probe_requires_actual_404_and_never_sends_token(self):
        import io,os,urllib.error
        from unittest.mock import patch
        endpoint="repos/evansmusitu/musitu_forge/releases/100"
        seen=[]
        class Opener:
            def __init__(self,status):self.status=status
            def open(self,req,timeout):
                seen.append(req)
                if self.status==200:return io.BytesIO()
                raise urllib.error.HTTPError(req.full_url,self.status,"fixture",{},io.BytesIO())
        with patch.dict(os.environ,{"GH_TOKEN":"secret-fixture"}):
            for status in (404,403,429,200,302,500):
                with patch("urllib.request.build_opener",return_value=Opener(status)):
                    if status==404:self.assertTrue(preflight.probe_anonymous_denial(endpoint))
                    else:
                        with self.assertRaisesRegex(ValueError,"ANONYMOUS_HTTP_"+str(status)):
                            preflight.probe_anonymous_denial(endpoint)
        self.assertEqual(len(seen),6)
        self.assertTrue(all(r.get_header("Authorization") is None for r in seen))

if __name__=="__main__":unittest.main(verbosity=2)
