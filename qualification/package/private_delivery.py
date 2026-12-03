#!/usr/bin/env python3
"""Owner-scoped, unpublished GitHub draft delivery; public artifacts are receipts only."""
import argparse,hashlib,json,os,re,subprocess,sys,tempfile,urllib.request,urllib.error
from pathlib import Path

REPO="evansmusitu/musitu_forge"
REPO_ID="1475546994"
NAME="musitu-forge-v10-private_10.0.0~private1_amd64.deb"
# GitHub normalizes "~" to "." in this release asset name. Accept only
# the two exact provider representations of this one package, never a glob.
PROVIDER_ASSET_NAMES=frozenset((NAME,"musitu-forge-v10-private_10.0.0.private1_amd64.deb"))
MAX_BYTES=1073741824

def require(ok,code):
    if not ok:raise ValueError(code)
def sha(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def verify_package(package,receipt,commit):
    require(re.fullmatch(r"[a-f0-9]{40}",commit) is not None,"DELIVERY_COMMIT_DENIED")
    require(receipt.is_file() and not receipt.is_symlink(),"DELIVERY_RECEIPT_DENIED")
    d=json.loads(receipt.read_text())
    require(d.get("schema")=="musitu.forge.v10.private_package_build.v1" and d.get("source_commit")==commit and d.get("package")==NAME and d.get("architecture")=="amd64","DELIVERY_RECEIPT_DENIED")
    require(d.get("runtime_gate") is True and d.get("customer_cli_tests")==4 and d.get("installation_verified") is True and d.get("installed_regressions_passed")==3 and d.get("uninstall_verified") is True and d.get("distribution_authorized") is False and d.get("production_authorized") is False and d.get("tree_audit",{}).get("complete_private_pem_scan_passed") is True,"DELIVERY_QUALIFICATION_DENIED")
    require(package.name==NAME and package.is_file() and not package.is_symlink() and 0<package.stat().st_size<=MAX_BYTES and package.stat().st_size==d.get("package_bytes") and sha(package)==d.get("package_sha256"),"DELIVERY_PACKAGE_BYTES_DENIED")
    require(subprocess.check_output(["dpkg-deb","-f",str(package),"Package"],text=True,stderr=subprocess.DEVNULL).strip()=="musitu-forge-v10-private","DELIVERY_PACKAGE_ID_DENIED")
    require(subprocess.check_output(["dpkg-deb","-f",str(package),"Architecture"],text=True,stderr=subprocess.DEVNULL).strip()=="amd64","DELIVERY_PACKAGE_ARCH_DENIED")
    return d

def gh(endpoint,method="GET",body=None):
    cmd=["gh","api","--method",method,endpoint]
    if body is not None:cmd+=["--input","-"]
    p=subprocess.run(cmd,input=None if body is None else json.dumps(body).encode(),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=60,check=False)
    require(p.returncode==0 and len(p.stdout)<=2097152,"DELIVERY_PROVIDER_REQUEST_DENIED")
    return json.loads(p.stdout)

def main_authority(commit):
    require(os.environ.get("GITHUB_REPOSITORY")==REPO and os.environ.get("GITHUB_REPOSITORY_ID")==REPO_ID and os.environ.get("GITHUB_REF")=="refs/heads/main" and os.environ.get("GITHUB_REF_PROTECTED")=="true" and os.environ.get("GITHUB_EVENT_NAME")=="workflow_dispatch" and os.environ.get("GITHUB_SHA")==commit and os.environ.get("FORGE_PRIVATE_DELIVERY_AUTHORIZED")=="true","DELIVERY_PROTECTED_MAIN_DENIED")
    run=os.environ.get("GITHUB_RUN_ID","")
    require(re.fullmatch(r"[1-9][0-9]{0,19}",run) is not None,"DELIVERY_RUN_ID_DENIED")
    return run

def verify_current_main(commit):
    branch=gh(f"repos/{REPO}/branches/main")
    require(branch.get("protected") is True and branch.get("commit",{}).get("sha")==commit,"DELIVERY_MAIN_CHANGED")
def verify_owner_access():
    r=gh(f"repos/{REPO}")
    require(str(r.get("id"))==REPO_ID and r.get("owner",{}).get("login")=="evansmusitu" and r.get("owner",{}).get("type")=="User","DELIVERY_REPOSITORY_ID_DENIED")
    collaborators=gh(f"repos/{REPO}/collaborators?affiliation=all&per_page=100")
    require(isinstance(collaborators,list) and len(collaborators)<100,"DELIVERY_COLLABORATOR_READBACK_DENIED")
    for person in collaborators:
        perms=person.get("permissions")
        require(isinstance(perms,dict),"DELIVERY_COLLABORATOR_PERMISSIONS_DENIED")
        if any(perms.get(k) is True for k in ("push","maintain","admin")):
            require(person.get("login")=="evansmusitu","DELIVERY_NONOWNER_WRITE_ACCESS_DENIED")
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None
def anonymous_denied(endpoint):
    req=urllib.request.Request("https://api.github.com/"+endpoint,headers={"User-Agent":"MUSITU-private-delivery-audit","Accept":"application/vnd.github+json"})
    try:
        with urllib.request.build_opener(NoRedirect).open(req,timeout=20):
            return False
    except urllib.error.HTTPError as e:return e.code==404
    except Exception:return False
def verify_draft(r,tag,commit):
    require(r.get("draft") is True and r.get("published_at") is None and r.get("tag_name")==tag and r.get("target_commitish")==commit and type(r.get("id")) is int and r["id"]>0,"DELIVERY_DRAFT_READBACK_DENIED")

def deliver(package,d,commit):
    run=main_authority(commit)
    verify_current_main(commit);verify_owner_access()
    tag="forge-v10-private-"+commit+"-"+run
    r=gh(f"repos/{REPO}/releases","POST",{"tag_name":tag,"target_commitish":commit,"name":"PRIVATE FORGE V10 owner candidate — DO NOT PUBLISH","body":"Authenticated owner qualification only. Do not publish this draft or distribute its assets. No commercial release or production authority.","draft":True,"prerelease":True,"make_latest":"false"})
    verify_draft(r,tag,commit)
    rid=r["id"];endpoint=f"repos/{REPO}/releases/{rid}"
    print("PRIVATE_DRAFT_CREATED_ID="+str(rid),file=sys.stderr,flush=True)
    require(anonymous_denied(endpoint),"DELIVERY_ANONYMOUS_DRAFT_DENIAL_NOT_PROVEN")
    current=gh(endpoint);verify_draft(current,tag,commit)
    require(current.get("assets")==[],"DELIVERY_UNEXPECTED_EXISTING_ASSET")
    verify_current_main(commit);verify_owner_access()
    p=subprocess.run(["gh","release","upload",tag,str(package),"--repo",REPO],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=900,check=False)
    require(p.returncode==0,"DELIVERY_UPLOAD_UNCONFIRMED_NO_RETRY")
    r=gh(endpoint);verify_draft(r,tag,commit)
    assets=r.get("assets")
    require(isinstance(assets,list) and len(assets)==1,"DELIVERY_ASSET_COUNT_DENIED")
    a=assets[0];aid=a.get("id")
    require(type(aid) is int and aid>0 and a.get("name") in PROVIDER_ASSET_NAMES and a.get("state")=="uploaded" and a.get("size")==d["package_bytes"] and a.get("digest")=="sha256:"+d["package_sha256"],"DELIVERY_ASSET_METADATA_DENIED")
    asset_endpoint=f"repos/{REPO}/releases/assets/{aid}"
    require(anonymous_denied(endpoint) and anonymous_denied(asset_endpoint),"DELIVERY_ANONYMOUS_ASSET_DENIAL_NOT_PROVEN")
    with tempfile.TemporaryDirectory(prefix="forge-private-readback-") as t:
        p=Path(t)/NAME
        with p.open("xb") as out:
            result=subprocess.run(["gh","api","-H","Accept: application/octet-stream",asset_endpoint],stdout=out,stderr=subprocess.DEVNULL,timeout=900,check=False)
        require(result.returncode==0 and p.stat().st_size==d["package_bytes"] and sha(p)==d["package_sha256"],"DELIVERY_AUTHENTICATED_BYTE_READBACK_DENIED")
    verify_draft(gh(endpoint),tag,commit)
    verify_current_main(commit);verify_owner_access()
    return {"schema":"musitu.forge.v10.private_delivery.v1","source_commit":commit,"build_run_id":int(run),"release_id":rid,"asset_id":aid,"package":NAME,"package_sha256":d["package_sha256"],"package_bytes":d["package_bytes"],"authenticated_byte_readback":True,"anonymous_access_denied":True,"draft":True,"production_authorized":False,"public_distribution_authorized":False}

def main():
    p=argparse.ArgumentParser()
    p.add_argument("command",choices=("verify-only","deliver"))
    p.add_argument("--package",type=Path,required=True);p.add_argument("--receipt",type=Path,required=True);p.add_argument("--commit",required=True)
    a=p.parse_args()
    try:
        if a.command=="deliver":main_authority(a.commit)
        d=verify_package(a.package,a.receipt,a.commit)
        result=deliver(a.package,d,a.commit) if a.command=="deliver" else {"package_verified":True,"package_sha256":d["package_sha256"],"package_bytes":d["package_bytes"]}
        print(json.dumps(result,sort_keys=True))
    except ValueError as e:
        code=str(e)
        print(code if re.fullmatch(r"DELIVERY_[A-Z0-9_]+",code) else "DELIVERY_DENIED",file=sys.stderr)
        return 1
    except Exception:
        print("DELIVERY_DENIED",file=sys.stderr);return 1
    return 0
if __name__=="__main__":raise SystemExit(main())
