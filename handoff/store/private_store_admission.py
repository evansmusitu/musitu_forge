"""Private delivery metadata candidate. No artifact upload, review, or publication.
A separate GET-only job re-verifies private package bytes before any OIDC issuance.
Store independently requires an operator-approved, enrollment-bound exact tuple.
"""
import argparse,hashlib,json,os,re,resource,subprocess,sys,tempfile,urllib.parse
from pathlib import Path
from forge_store_admission import (REPO,REPO_ID,PRODUCT,MAX_BYTES,SHA,DIGEST,UUID,require,positive,
 validate_run,choose_artifact,validate_origin,gh_json,number,exchange_token,oidc_assertion,http_json)
import private_admission_preflight as preflight
from qualification.package import private_delivery as delivery

FIELDS={"sourceCommit","deliveryRunId","deliveryWorkflowId","receiptArtifactId","receiptArchiveSha256",
 "readbackRunId","readbackWorkflowId","readbackAttempt","readbackCommit","releaseId","assetId","artifactSha256","artifactBytes"}
ID_FIELDS=FIELDS-{"sourceCommit","readbackCommit","receiptArchiveSha256","artifactSha256","artifactBytes"}
PREFIX="repos/"+REPO+"/"
READBACK_PATH=".github/workflows/forge-private-package-readback.yml"
MAX_LOG=2*1024*1024

def valid_provenance(p):
    return (isinstance(p,dict) and set(p)==FIELDS and
     all(isinstance(p[k],str) and SHA.fullmatch(p[k]) for k in ("sourceCommit","readbackCommit")) and
     all(isinstance(p[k],str) and DIGEST.fullmatch(p[k]) for k in ("receiptArchiveSha256","artifactSha256")) and
     all(positive(p[k]) and p[k]<=9007199254740991 for k in ID_FIELDS) and
     positive(p["artifactBytes"]) and p["artifactBytes"]<=MAX_BYTES)

def candidate_digest(p,verifier):
    require(valid_provenance(p) and isinstance(verifier,str) and SHA.fullmatch(verifier))
    return hashlib.sha256(json.dumps({"productId":PRODUCT,"verifierCommit":verifier,"provenance":p},
        sort_keys=True,separators=(",",":")).encode()).hexdigest()

def ancestor(base,head,provider):
    if base==head:return
    comparison=provider(PREFIX+"compare/"+base+"..."+head)
    require(comparison.get("status")=="ahead" and comparison.get("behind_by")==0 and
     positive(comparison.get("ahead_by")) and comparison.get("base_commit",{}).get("sha")==base and
     comparison.get("merge_base_commit",{}).get("sha")==base)

def verify_independent_readback(p,verifier,*,provider,read_log):
    candidate_digest(p,verifier)
    ancestor(p["sourceCommit"],p["readbackCommit"],provider)
    ancestor(p["readbackCommit"],verifier,provider)
    path=PREFIX+"actions/runs/"+str(p["readbackRunId"])+"/attempts/"+str(p["readbackAttempt"])
    run=provider(path)
    validate_run(run,p["readbackRunId"],p["readbackWorkflowId"],p["readbackCommit"])
    require(run.get("event")=="workflow_dispatch" and run.get("path")==READBACK_PATH and
     type(run.get("run_attempt")) is int and run["run_attempt"]==p["readbackAttempt"])
    jobs=provider(path+"/jobs?per_page=100")
    require(jobs.get("total_count")==1 and isinstance(jobs.get("jobs"),list) and len(jobs["jobs"])==1)
    job=jobs["jobs"][0]
    require(positive(job.get("id")) and job.get("run_id")==p["readbackRunId"] and
     job.get("run_attempt")==p["readbackAttempt"] and job.get("head_sha")==p["readbackCommit"] and
     job.get("name")=="readback" and job.get("status")=="completed" and job.get("conclusion")=="success")
    steps=[s for s in job.get("steps",[]) if s.get("name")=="Retrieve and verify private draft bytes; no admission"]
    require(len(steps)==1 and steps[0].get("status")=="completed" and steps[0].get("conclusion")=="success")
    raw=read_log(job["id"])
    require(isinstance(raw,str) and 0<len(raw.encode("utf-8"))<=MAX_LOG)
    lines=[]
    for line in raw.lstrip("\ufeff").splitlines():
        match=re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z[ \t]+(.+)",line)
        if match:lines.append(match.group(1))
    for prefix,want in (("EXPECTED_COMMIT: ",p["readbackCommit"]),("SOURCE_COMMIT: ",p["sourceCommit"]),("DELIVERY_RUN: ",str(p["deliveryRunId"]))):
        require([line[len(prefix):] for line in lines if line.startswith(prefix)]==[want])
    output=[line[len("FORGE_PRIVATE_RETRIEVAL_VERIFIED="):] for line in lines if line.startswith("FORGE_PRIVATE_RETRIEVAL_VERIFIED=")]
    require(len(output)==1 and not any(line.startswith("FORGE_PRIVATE_RETRIEVAL_DENIED") for line in lines))
    value=json.loads(output[0],object_pairs_hook=preflight.strict_object)
    require(isinstance(value,dict) and set(value)=={"artifactBytes","artifactSha256"} and
     type(value["artifactBytes"]) is int and value=={"artifactBytes":p["artifactBytes"],"artifactSha256":p["artifactSha256"]})
    return True

def read_job_log(job):
    require(positive(job))
    # The job log endpoint uses the same signed-redirect transport as receipt ZIPs.
    # Fetch only an exact numeric job ID; never forward GH_TOKEN to storage.
    with tempfile.TemporaryDirectory(prefix="forge-readback-log-") as temp:
        path=Path(temp)/"job.log"
        preflight.download_receipt(PREFIX+"actions/jobs/"+str(job)+"/logs",path,2*preflight.MAX_RECEIPT)
        require(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<=2*preflight.MAX_RECEIPT)
        return path.read_bytes().decode("utf-8-sig")

def verify_delivery(p,verifier,*,provider,download,anonymous_denied):
    candidate_digest(p,verifier)
    artifact_path=PREFIX+"actions/runs/"+str(p["deliveryRunId"])+"/artifacts?"
    release_path=PREFIX+"releases/"+str(p["releaseId"])
    def pinned_provider(path):
        if path.startswith(PREFIX+"releases/"):require(path==release_path)
        result=provider(path)
        if path.startswith(artifact_path):
            a=choose_artifact(result,"forge-private-main-package-receipt",p["deliveryRunId"],p["sourceCommit"])
            require(a["id"]==p["receiptArtifactId"] and a["digest"]=="sha256:"+p["receiptArchiveSha256"])
        if path==release_path:
            require(result.get("id")==p["releaseId"] and isinstance(result.get("assets"),list) and
                len(result["assets"])==1 and result["assets"][0].get("id")==p["assetId"])
        return result
    def pinned_download(endpoint,destination,limit):
        require(endpoint in (PREFIX+"actions/artifacts/"+str(p["receiptArtifactId"])+"/zip",
                            PREFIX+"releases/assets/"+str(p["assetId"])))
        return download(endpoint,destination,limit)
    result=preflight.retrieve_candidate(p["deliveryRunId"],p["deliveryWorkflowId"],p["sourceCommit"],
      provider=pinned_provider,download=pinned_download,anonymous_denied=anonymous_denied,verifier_commit=verifier)
    require(result=={"artifactBytes":p["artifactBytes"],"artifactSha256":p["artifactSha256"]})
    return result

def verify_private_pending(receipt,p,verifier):
    candidate_digest(p,verifier)
    require(isinstance(receipt,dict) and set(receipt)==FIELDS|{"id","productId","verifierCommit","status"} and
      isinstance(receipt["id"],str) and UUID.fullmatch(receipt["id"]) and receipt["productId"]==PRODUCT and
      receipt["verifierCommit"]==verifier and receipt["status"]=="pending_artifact_verification")
    proof={k:receipt[k] for k in FIELDS}
    require(valid_provenance(proof) and proof==p)
    return receipt

def admit_private(origin,verifier,p,fresh_assertion,transport):
    origin=validate_origin(origin)
    candidate_digest(p,verifier)
    token=exchange_token(origin,fresh_assertion(),transport)
    receipt=verify_private_pending(transport("POST",origin+"/v1/forge/admissions",p,token),p,verifier)
    # Independent session, not a cached submit response. Assertion replay is denied by Store.
    read_token=exchange_token(origin,fresh_assertion(),transport)
    require(read_token!=token)
    readback=verify_private_pending(transport("GET",origin+"/v1/forge/admissions/"+receipt["id"],None,read_token),p,verifier)
    require(readback==receipt)
    return receipt

def current_main(verifier):
    b=gh_json(PREFIX+"branches/main")
    require(b.get("protected") is True and b.get("commit",{}).get("sha")==verifier)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("operation",choices=("verify","admit"))
    a=parser.parse_args()
    verifier=os.environ.get("GITHUB_SHA","")
    require(os.environ.get("GITHUB_REPOSITORY")==REPO and os.environ.get("GITHUB_REPOSITORY_ID")==str(REPO_ID)
      and os.environ.get("GITHUB_REF")=="refs/heads/main" and os.environ.get("GITHUB_REF_PROTECTED")=="true"
      and os.environ.get("GITHUB_ACTOR")=="evansmusitu" and os.environ.get("GITHUB_ACTOR_ID")=="285482095"
      and os.environ.get("GITHUB_TRIGGERING_ACTOR")=="evansmusitu"
      and os.environ.get("GITHUB_EVENT_NAME")=="workflow_dispatch" and os.environ.get("FORGE_STORE_ADMISSION_ENABLED")=="true"
      and os.environ.get("FORGE_STORE_BINARY_UPLOAD_ENABLED")=="false" and os.environ.get("FORGE_STORE_REVIEW_REQUEST_ENABLED")=="false"
      and os.environ.get("FORGE_STORE_EXPECTED_COMMIT")==verifier)
    p=json.loads(Path(__file__).with_name("FORGE_PRIVATE_DELIVERY_CANDIDATE.json").read_text(),object_pairs_hook=preflight.strict_object)
    digest=candidate_digest(p,verifier)
    require(number(os.environ.get("FORGE_STORE_BUILD_RUN_ID"))==p["deliveryRunId"] and
      number(os.environ.get("FORGE_STORE_BUILD_WORKFLOW_ID"))==p["deliveryWorkflowId"] and
      os.environ.get("FORGE_STORE_ARTIFACT_NAME")=="forge-private-main-package-receipt" and
      os.environ.get("FORGE_STORE_PACKAGE_FILE")==delivery.NAME)
    current_main(verifier)
    if a.operation=="verify":
        delivery.verify_owner_access()
        verify_independent_readback(p,verifier,provider=gh_json,read_log=read_job_log)
        verify_delivery(p,verifier,provider=gh_json,download=preflight.download_authenticated,anonymous_denied=delivery.anonymous_denied)
        current_main(verifier)
        with open(os.environ["GITHUB_OUTPUT"],"a",encoding="utf-8") as out:out.write("evidence_digest="+digest+"\n")
        print("FORGE_STORE_PRIVATE_CANDIDATE_VERIFIED="+digest)
        return
    require(os.environ.get("FORGE_STORE_VERIFIED_EVIDENCE_DIGEST")==digest)
    origin=validate_origin(os.environ.get("FORGE_STORE_API_ORIGIN",""))
    receipt=admit_private(origin,verifier,p,lambda:oidc_assertion(os.environ.get("FORGE_STORE_OIDC_AUDIENCE","")),http_json)
    proof=hashlib.sha256(json.dumps(receipt,sort_keys=True,separators=(",",":")).encode()).hexdigest()
    print("FORGE_STORE_PRIVATE_PENDING_RECEIPT_VERIFIED receipt_sha256="+proof)
    print("PENDING_ARTIFACT_VERIFICATION_ONLY; no upload, review, signing or release.")

if __name__=="__main__":
    try:main()
    except Exception:
        print("FORGE_STORE_PRIVATE_ADMISSION_DENIED",file=sys.stderr)
        sys.exit(1)
