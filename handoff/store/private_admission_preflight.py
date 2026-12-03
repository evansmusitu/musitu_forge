"""Verify owner-only draft bytes before a separately authorized metadata admission.

This module has no token exchange, enrollment, publication or admission writes.
Its result is package identity, not distribution authorization.
"""
import argparse,json,os,re,resource,stat,subprocess,sys,tempfile,urllib.parse,urllib.request,urllib.error,zipfile
from pathlib import Path
from forge_store_admission import validate_run,choose_artifact,gh_json,hash_stream,require,positive,DIGEST
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from qualification.package import private_delivery as delivery

WORKFLOW_PATH=".github/workflows/forge-v10-private-main-delivery.yml"
NAMES={"PACKAGE_BUILD_RECEIPT.json","PRIVATE_DELIVERY_RECEIPT.json"}
MAX_RECEIPT=65536

def strict_object(items):
    result={}
    for key,value in items:
        require(key not in result)
        result[key]=value
    return result

def read_receipts(archive,expected_digest):
    require(archive.is_file() and not archive.is_symlink() and 0<archive.stat().st_size<=2*MAX_RECEIPT)
    with archive.open("rb") as f:digest,_=hash_stream(f)
    require(expected_digest=="sha256:"+digest)
    try:
        with zipfile.ZipFile(archive) as z:
            entries=z.infolist()
            require(len(entries)==2 and {x.filename for x in entries}==NAMES)
            documents={}
            for item in entries:
                require(not item.is_dir() and not item.flag_bits&1 and stat.S_IFMT(item.external_attr>>16) in (0,stat.S_IFREG) and 0<item.file_size<=MAX_RECEIPT)
                with z.open(item) as stream:raw=stream.read(MAX_RECEIPT+1)
                require(len(raw)==item.file_size)
                value=json.loads(raw,object_pairs_hook=strict_object)
                require(isinstance(value,dict))
                documents[item.filename]=value
            return documents["PACKAGE_BUILD_RECEIPT.json"],documents["PRIVATE_DELIVERY_RECEIPT.json"]
    except (OSError,RuntimeError,zipfile.BadZipFile,UnicodeError,TypeError):
        raise ValueError("PRIVATE_PREFLIGHT_RECEIPT_DENIED") from None

def verify_private_metadata(build,proof,release,run_id,commit,anonymous_denied):
    require(proof.get("schema")=="musitu.forge.v10.private_delivery.v1" and proof.get("source_commit")==commit and type(proof.get("build_run_id")) is int and proof["build_run_id"]==run_id)
    require(positive(proof.get("release_id")) and positive(proof.get("asset_id")))
    require(proof.get("authenticated_byte_readback") is True and proof.get("anonymous_access_denied") is True and proof.get("draft") is True and proof.get("production_authorized") is False and proof.get("public_distribution_authorized") is False)
    require(build.get("package")==proof.get("package")==delivery.NAME and isinstance(build.get("package_sha256"),str) and DIGEST.fullmatch(build["package_sha256"]) and build["package_sha256"]==proof.get("package_sha256"))
    require(positive(build.get("package_bytes")) and build["package_bytes"]<=delivery.MAX_BYTES and type(proof.get("package_bytes")) is int and build["package_bytes"]==proof["package_bytes"])
    delivery.verify_draft(release,"forge-v10-private-"+commit+"-"+str(run_id),commit)
    require(release["id"]==proof["release_id"])
    assets=release.get("assets")
    require(isinstance(assets,list) and len(assets)==1 and isinstance(assets[0],dict))
    a=assets[0]
    require(type(a.get("id")) is int and a["id"]==proof["asset_id"] and a.get("name") in delivery.PROVIDER_ASSET_NAMES and a.get("state")=="uploaded" and type(a.get("size")) is int and a["size"]==build["package_bytes"] and a.get("digest")=="sha256:"+build["package_sha256"])
    require(anonymous_denied(f"repos/{delivery.REPO}/releases/{release['id']}") is True and anonymous_denied(f"repos/{delivery.REPO}/releases/assets/{a['id']}") is True)
    return a

def verify_candidate(run,run_id,workflow_id,commit,archive,expected_digest,release,package,*,anonymous_denied):
    validate_run(run,run_id,workflow_id,commit)
    require(run.get("event")=="workflow_dispatch" and run.get("path")==WORKFLOW_PATH)
    build,proof=read_receipts(archive,expected_digest)
    verify_private_metadata(build,proof,release,run_id,commit,anonymous_denied)
    with tempfile.TemporaryDirectory(prefix="forge-preflight-receipt-") as temp:
        receipt=Path(temp)/"PACKAGE_BUILD_RECEIPT.json"
        receipt.write_text(json.dumps(build))
        delivery.verify_package(package,receipt,commit)
    return {"artifactSha256":build["package_sha256"],"artifactBytes":build["package_bytes"]}

class ReadbackFailure(ValueError):
    """Only constant stage labels may reach public workflow logs."""

def checked(stage, operation):
    try:
        return operation()
    except ReadbackFailure:
        raise
    except Exception:
        raise ReadbackFailure(stage) from None

def retrieve_candidate(run_id,workflow_id,commit,*,provider,download,anonymous_denied,verifier_commit=None):
    prefix="repos/"+delivery.REPO+"/"
    verifier=commit if verifier_commit is None else verifier_commit
    require(re.fullmatch(r"[a-f0-9]{40}",commit) and re.fullmatch(r"[a-f0-9]{40}",verifier))
    def current_main():
        branch=provider(prefix+"branches/main")
        require(branch.get("protected") is True and branch.get("commit",{}).get("sha")==verifier)
    checked("PROTECTED_MAIN",current_main)
    if verifier!=commit:
        # A readback-only verifier may advance after a delivery. The exact
        # historical delivery must be an ancestor of the exact protected verifier.
        # No admission or publication authority is created by this exception.
        def ancestry():
            comparison=provider(prefix+"compare/"+commit+"..."+verifier)
            require(comparison.get("status")=="ahead" and comparison.get("behind_by")==0 and positive(comparison.get("ahead_by")) and comparison.get("base_commit",{}).get("sha")==commit and comparison.get("merge_base_commit",{}).get("sha")==commit)
        checked("DELIVERY_ANCESTRY",ancestry)
    def qualified_run():
        run=provider(prefix+"actions/runs/"+str(run_id))
        validate_run(run,run_id,workflow_id,commit)
        require(run.get("event")=="workflow_dispatch" and run.get("path")==WORKFLOW_PATH)
        return run
    run=checked("DELIVERY_RUN_METADATA",qualified_run)
    name="forge-private-main-package-receipt"
    def qualified_artifact():
        artifacts=provider(prefix+"actions/runs/"+str(run_id)+"/artifacts?"+urllib.parse.urlencode({"name":name,"per_page":100}))
        artifact=choose_artifact(artifacts,name,run_id,commit)
        require(artifact["size_in_bytes"]<=2*MAX_RECEIPT)
        return artifact
    artifact=checked("RECEIPT_METADATA",qualified_artifact)
    with tempfile.TemporaryDirectory(prefix="forge-private-preflight-") as temp:
        root=Path(temp);archive=root/"receipt.zip"
        checked("RECEIPT_DOWNLOAD",lambda:download(prefix+"actions/artifacts/"+str(artifact["id"])+"/zip",archive,2*MAX_RECEIPT))
        def qualified_receipts():
            require(archive.is_file() and not archive.is_symlink() and archive.stat().st_size==artifact["size_in_bytes"])
            build,proof=read_receipts(archive,artifact["digest"])
            require(positive(proof.get("release_id")))
            return build,proof
        build,proof=checked("RECEIPT_ARCHIVE",qualified_receipts)
        endpoint=prefix+"releases/"+str(proof["release_id"])
        release=checked("RELEASE_METADATA",lambda:provider(endpoint))
        asset=checked("PRIVATE_METADATA",lambda:verify_private_metadata(build,proof,release,run_id,commit,anonymous_denied))
        checked("PROTECTED_MAIN",current_main)
        package=root/delivery.NAME
        checked("PACKAGE_DOWNLOAD",lambda:download(prefix+"releases/assets/"+str(asset["id"]),package,build["package_bytes"]))
        final_release=checked("FINAL_RELEASE_METADATA",lambda:provider(endpoint))
        result=checked("PACKAGE_VERIFICATION",lambda:verify_candidate(run,run_id,workflow_id,commit,archive,artifact["digest"],final_release,package,anonymous_denied=anonymous_denied))
        checked("PROTECTED_MAIN",current_main)
        return result

def download_receipt(endpoint,destination,limit):
    # GitHub Actions receipt archives use an authenticated API request followed
    # by a short-lived, signed HTTPS storage URL. Never forward the API token.
    require(limit<=2*MAX_RECEIPT)
    token=os.environ.get("GH_TOKEN","")
    require(bool(re.fullmatch(r"[A-Za-z0-9_.-]+",token)))
    opener=urllib.request.build_opener(delivery.NoRedirect)
    url="https://api.github.com/"+endpoint
    headers={"Authorization":"Bearer "+token,"Accept":"application/vnd.github+json",
             "X-GitHub-Api-Version":"2022-11-28","User-Agent":"MUSITU-private-readback"}
    fd=os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb") as out:
            for hop in range(5):
                try:
                    response=opener.open(urllib.request.Request(url,headers=headers),timeout=60)
                except urllib.error.HTTPError as error:
                    code=error.code
                    location=error.headers.get("Location")
                    error.close()
                    if code not in (301,302,303,307,308):
                        raise ReadbackFailure("RECEIPT_DOWNLOAD_HTTP_"+str(code)) from None
                    if not location:
                        raise ReadbackFailure("RECEIPT_DOWNLOAD_REDIRECT_MISSING")
                    parsed=urllib.parse.urlsplit(location)
                    host=parsed.hostname or ""
                    if (parsed.scheme!="https" or parsed.username is not None or parsed.password is not None or
                        parsed.port not in (None,443) or not (host.endswith(".blob.core.windows.net") or host.endswith(".githubusercontent.com"))):
                        raise ReadbackFailure("RECEIPT_DOWNLOAD_REDIRECT_HOST")
                    url=location
                    headers={"User-Agent":"MUSITU-private-readback"}
                    continue
                with response:
                    if response.status!=200:
                        raise ReadbackFailure("RECEIPT_DOWNLOAD_STATUS")
                    count=0
                    while True:
                        block=response.read(min(65536,limit-count+1))
                        if not block:break
                        count+=len(block)
                        if count>limit:
                            raise ReadbackFailure("RECEIPT_DOWNLOAD_SIZE_LIMIT")
                        out.write(block)
                    if not count:
                        raise ReadbackFailure("RECEIPT_DOWNLOAD_EMPTY")
                return
            raise ReadbackFailure("RECEIPT_DOWNLOAD_REDIRECT_LIMIT")
    except Exception:
        destination.unlink(missing_ok=True)
        raise

def download_authenticated(endpoint,destination,limit):
    # Only exact GitHub repository asset endpoints are allowed. No external
    # URLs, credential logging, retries, or package publication.
    require(re.fullmatch(r"repos/evansmusitu/musitu_forge/(actions/artifacts/[1-9][0-9]{0,19}/zip|releases/assets/[1-9][0-9]{0,19})",endpoint) is not None)
    require(positive(limit) and limit<=delivery.MAX_BYTES)
    if endpoint.startswith('repos/'+delivery.REPO+'/actions/artifacts/'):
        return download_receipt(endpoint,destination,limit)
    def cap_file():
        resource.setrlimit(resource.RLIMIT_FSIZE,(limit,limit))
    fd=os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb") as out:
            p=subprocess.run(["gh","api","-H","Accept: application/octet-stream",endpoint],stdout=out,stderr=subprocess.DEVNULL,timeout=900,check=False,preexec_fn=cap_file)
            require(p.returncode==0)
        require(0<destination.stat().st_size<=limit)
    except Exception:
        destination.unlink(missing_ok=True)
        raise ValueError("PRIVATE_PREFLIGHT_DOWNLOAD_DENIED") from None

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--run-id",type=int,required=True)
    p.add_argument("--commit",required=True)
    p.add_argument("--verifier-commit")
    a=p.parse_args()
    verifier=a.commit if a.verifier_commit is None else a.verifier_commit
    try:
        def authority():
            require(re.fullmatch(r"[a-f0-9]{40}",a.commit) and re.fullmatch(r"[a-f0-9]{40}",verifier))
            require(os.environ.get("GITHUB_REPOSITORY")==delivery.REPO and os.environ.get("GITHUB_REPOSITORY_ID")==delivery.REPO_ID and os.environ.get("GITHUB_REF")=="refs/heads/main" and os.environ.get("GITHUB_REF_PROTECTED")=="true" and os.environ.get("GITHUB_SHA")==verifier and os.environ.get("GITHUB_EVENT_NAME")=="workflow_dispatch")
        checked("VERIFIER_AUTHORITY",authority)
        def qualified_workflow():
            workflow=gh_json("repos/"+delivery.REPO+"/actions/workflows/forge-v10-private-main-delivery.yml")
            require(workflow.get("path")==WORKFLOW_PATH and workflow.get("state")=="active" and positive(workflow.get("id")))
            return workflow
        workflow=checked("WORKFLOW_METADATA",qualified_workflow)
        checked("OWNER_ACCESS",delivery.verify_owner_access)
        result=retrieve_candidate(a.run_id,workflow["id"],a.commit,provider=gh_json,download=download_authenticated,anonymous_denied=delivery.anonymous_denied,verifier_commit=verifier)
        print("FORGE_PRIVATE_RETRIEVAL_VERIFIED="+json.dumps(result,sort_keys=True))
        return 0
    except ReadbackFailure as e:
        print("FORGE_PRIVATE_RETRIEVAL_DENIED: "+str(e),file=sys.stderr)
        return 1
    except Exception:
        print("FORGE_PRIVATE_RETRIEVAL_DENIED: UNCLASSIFIED",file=sys.stderr)
        return 1
if __name__=="__main__":raise SystemExit(main())
