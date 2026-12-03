"""Verify owner-only draft bytes before a separately authorized metadata admission.

This module has no token exchange, enrollment, publication or admission writes.
Its result is package identity, not distribution authorization.
"""
import json,re,stat,sys,tempfile,zipfile
from pathlib import Path
from forge_store_admission import validate_run,hash_stream,require,positive,DIGEST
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

def verify_candidate(run,run_id,workflow_id,commit,archive,expected_digest,release,package,*,anonymous_denied):
    validate_run(run,run_id,workflow_id,commit)
    require(run.get("event")=="workflow_dispatch" and run.get("path")==WORKFLOW_PATH)
    build,proof=read_receipts(archive,expected_digest)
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
    require(type(a.get("id")) is int and a["id"]==proof["asset_id"] and a.get("name")==delivery.NAME and a.get("state")=="uploaded" and type(a.get("size")) is int and a["size"]==build["package_bytes"] and a.get("digest")=="sha256:"+build["package_sha256"])
    require(anonymous_denied(f"repos/{delivery.REPO}/releases/{release['id']}") is True and anonymous_denied(f"repos/{delivery.REPO}/releases/assets/{a['id']}") is True)
    with tempfile.TemporaryDirectory(prefix="forge-preflight-receipt-") as temp:
        receipt=Path(temp)/"PACKAGE_BUILD_RECEIPT.json"
        receipt.write_text(json.dumps(build))
        delivery.verify_package(package,receipt,commit)
    return {"artifactSha256":build["package_sha256"],"artifactBytes":build["package_bytes"]}
