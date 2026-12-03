"""Explicit V10 private runtime qualification gate; not a customer release.

Historical V9 CLI and promotion controls remain unchanged. The gate verifies
the independently generated successor bundle and re-executes the historical
platform, crypto, scope, operation, real-data and continual integrity checks.
"""
from __future__ import annotations
import argparse,importlib,importlib.metadata,json,os,shutil,sys,tempfile
from pathlib import Path
from core.foundry_certification import runtime as legacy
from core.foundry_registry import UnifiedArtifactRegistry
from core.foundry_trust import FoundryTrustLedger,CapabilityGenomeRegistry
from core.foundry_program.governance import PromotionController
from core.forge_unified.mastery import audit_forge_mastery,SEALED_ARTIFACT_NAMES
from core.forge_unified.source_audit import audit_forge_sources
from core.foundry_control_room.catalog import audit_operation_surface
from core.foundry_control_room.controller import HANDLER_OPERATION_IDS
from core.forge_realdata import ForgeRealDataController
from core.forge_continual import ForgeContinualController
# The repository-controlled qualification modules are mounted read-only.
sys.path.insert(0,"/opt/forge/app/qualification/backend")
from v10_registry_candidate import HASHES,PARENT_HASH,PARENT_ID,RELEASE,dep,sha
from v10_metadata_overlay import rows,index

ROOT=Path("/opt/forge/v9core")
BUNDLE=Path("/opt/forge/out")
MODULES={"cryptography":"cryptography","cffi":"cffi","pycparser":"pycparser","pillow":"PIL","numpy":"numpy","scipy":"scipy","scikit-learn":"sklearn","joblib":"joblib","threadpoolctl":"threadpoolctl","pypdf":"pypdf","pypdfium2":"pypdfium2"}
NATIVE=("_cffi_backend","PIL._imaging","numpy._core._multiarray_umath","scipy.linalg._fblas","sklearn.utils._cython_blas")

def need(ok,code):
    if not ok:raise ValueError(code)
def load(p):
    need(p.is_file() and not p.is_symlink(),"MISSING_OR_UNSAFE_BUNDLE_FILE:"+p.name)
    value=json.loads(p.read_text())
    need(isinstance(value,dict),"INVALID_BUNDLE_DOCUMENT:"+p.name)
    return value

def check(root,bundle):
    meta=bundle/"overlay"
    for name,want in HASHES.items():
        p=meta/name
        need(p.is_file() and not p.is_symlink() and sha(p)==want,"METADATA_HASH_DENIED:"+name)
    source=load(meta/"V10_SOURCE_MANIFEST.json")
    vendor=load(meta/"V10_VENDOR_MANIFEST.json")
    lock=load(meta/"V10_DEPENDENCY_LOCK.json")
    sbom=load(meta/"V10_SBOM.json")
    # Every file in the historical parent source and vendor scope is checked;
    # actual added, removed, altered files or link targets all fail closed.
    need(index(source["files"])=={n:r for n,r in rows(root).items() if not n.startswith(("vendor/","state/"))},"SOURCE_INVENTORY_DENIED")
    vendor_root=root/"vendor/python"
    need(index(vendor["files"])==rows(vendor_root),"VENDOR_INVENTORY_DENIED")
    need(source["vendor_manifest_sha256"]==HASHES["V10_VENDOR_MANIFEST.json"] and source["dependency_lock_sha256"]==HASHES["V10_DEPENDENCY_LOCK.json"] and source["sbom_sha256"]==HASHES["V10_SBOM.json"] and sbom["dependency_lock_sha256"]==HASHES["V10_DEPENDENCY_LOCK.json"],"METADATA_CHAIN_DENIED")
    specs={x["name"].lower():x for x in lock["dependencies"]}
    need(set(specs)==set(MODULES),"DEPENDENCY_SET_DENIED")
    # Check actual installed distribution identity and import provenance;
    # native extension origins are checked separately.
    versions={}
    for name,module_name in MODULES.items():
        item=specs[name]
        path=vendor_root/item["metadata_path"]
        need(path.is_file() and path.resolve().is_relative_to(vendor_root.resolve()) and sha(path)==item["metadata_sha256"],"DIST_METADATA_DENIED:"+name)
        distribution=importlib.metadata.distribution(name)
        need(distribution.version==item["version"],"DIST_VERSION_DENIED:"+name)
        need(Path(distribution.locate_file("")).resolve().is_relative_to(vendor_root.resolve()),"DIST_ORIGIN_DENIED:"+name)
        module=importlib.import_module(module_name)
        need(Path(module.__file__).resolve().is_relative_to(vendor_root.resolve()),"IMPORT_ORIGIN_DENIED:"+name)
        actual_version=getattr(module,"__version__",None)
        if isinstance(actual_version,str):
            expected_module_version="3.00" if name=="pycparser" and item["version"]=="3.0" else item["version"]
            need(actual_version==expected_module_version,"MODULE_VERSION_DENIED:"+name)
        versions[name]=item["version"]
    for name in NATIVE:
        module=importlib.import_module(name)
        need(Path(module.__file__).resolve().is_relative_to(vendor_root.resolve()),"NATIVE_ORIGIN_DENIED:"+name)
    parent=root/"state/pristine/foundry_trust_ledger.sqlite3"
    receipt=load(bundle/"V10_REGISTRY_RECEIPT.json")
    db=bundle/"v10-registry/foundry_trust_ledger.sqlite3"
    need(sha(parent)==PARENT_HASH,"PARENT_LEDGER_HASH_DENIED")
    need(db.is_file() and not db.is_symlink() and sha(db)==receipt["descendant_ledger_sha256"],"DESCENDANT_LEDGER_HASH_DENIED")
    need(receipt["parent_ledger_sha256"]==PARENT_HASH and receipt["release_registry_id"]==RELEASE and receipt["source_manifest_sha256"]==HASHES["V10_SOURCE_MANIFEST.json"] and receipt["production_authorized"] is False,"REGISTRY_RECEIPT_DENIED")
    with tempfile.TemporaryDirectory() as t:
        old=Path(t)/"parent.sqlite3";new=Path(t)/"descendant.sqlite3"
        shutil.copyfile(parent,old);shutil.copyfile(db,new)
        old.chmod(0o600);new.chmod(0o600)
        with FoundryTrustLedger(old) as a,FoundryTrustLedger(new) as b:
            ga=CapabilityGenomeRegistry(a);gb=CapabilityGenomeRegistry(b)
            ra=UnifiedArtifactRegistry(a,capability_registry=ga);rb=UnifiedArtifactRegistry(b,capability_registry=gb)
            pa=PromotionController(a);pb=PromotionController(b)
            need(all((a.verify_integrity()["integrity_valid"],b.verify_integrity()["integrity_valid"],ga.audit()["ready"],gb.audit()["ready"],ra.audit()["ready"],rb.audit()["ready"],pa.audit()["ready"],pb.audit()["ready"])),"LEDGER_INTEGRITY_DENIED")
            entries=a.entries(limit=None);desc=b.entries(limit=None)
            need(len(entries)==223 and len(desc)==229 and desc[:223]==entries,"LEDGER_PREFIX_DENIED")
            need(pa.latest()==pb.latest() and ra.latest(PARENT_ID).definition==rb.latest(PARENT_ID).definition,"HISTORICAL_STATE_DENIED")
            rec=rb.latest(RELEASE).definition
            need(rec.artifact_sha256==HASHES["V10_SOURCE_MANIFEST.json"] and rec.sbom_sha256==HASHES["V10_SBOM.json"] and rec.dependency_lock_sha256==HASHES["V10_DEPENDENCY_LOCK.json"] and set(rec.dependency_registry_ids)=={dep(n,v) for n,v in versions.items()} and rec.parent_registry_ids==(PARENT_ID,),"ACTIVE_REGISTRY_BINDING_DENIED")
            need(dict(b.head)["entry_hash"]==receipt["head_entry_hash"],"DESCENDANT_HEAD_DENIED")
            for name,item in specs.items():
                d=rb.latest(dep(name,item["version"])).definition
                if item.get("wheel_record_verified"):
                    artifact=bundle/"v10-registry"/(name+"-"+item["version"]+".json")
                    need(artifact.is_file() and not artifact.is_symlink() and sha(artifact)==d.artifact_sha256 and load(artifact)==item,"DEPENDENCY_REGISTRY_ARTIFACT_DENIED:"+name)
    need(sha(db)==receipt["descendant_ledger_sha256"],"DESCENDANT_CHANGED_DURING_AUDIT")
    m=load(bundle/"V10_MASTERY_RECEIPT.json")
    evidence_path=bundle/"fresh-mastery"/SEALED_ARTIFACT_NAMES["evidence"]
    evidence=load(evidence_path)
    need(sha(evidence_path)==m["evidence_file_sha256"] and evidence["evidence_sha256"]==m["evidence_sha256"] and evidence["candidate_freeze_sha256"]==m["candidate_freeze_sha256"] and evidence["source_inventory_sha256"]==m["source_inventory_sha256"],"MASTERY_RECEIPT_DENIED")
    fresh=audit_forge_mastery(root,evidence_path)
    need(fresh["passed"] and evidence["deterministic_replay"]["passed"] and m["declared_capabilities"]==m["passed_capabilities"]==18 and m["production_authorized"] is False,"FRESH_MASTERY_DENIED")
    checks={"source_inventory":True,"vendor_inventory":True,"dependency_imports":True,"ledger_registry":True,"fresh_mastery":True,
        "platform":legacy._platform_check()["valid"],"crypto":legacy._cryptography_round_trip()["valid"],"product_scope":legacy._scope_check(root)["valid"],
        "operation_surface":audit_operation_surface(root,handler_operation_ids=HANDLER_OPERATION_IDS)["passed"],"forge_source_disposition":audit_forge_sources(root)["passed"],
        "real_data_mastery":ForgeRealDataController(root).audit()["passed"],"continual_calibration":ForgeContinualController(root).audit()["passed"]}
    need(all(checks.values()),"V10_RUNTIME_CHECK_DENIED:"+",".join(k for k,v in checks.items() if not v))
    return {"schema":"musitu.forge.v10.qualification_gate.v1","passed":True,"checks":checks,"active_dependencies":versions,"registry_id":RELEASE,"ledger_sha256":receipt["descendant_ledger_sha256"],"mastery_evidence_sha256":m["evidence_sha256"],"historical_cli_replaced":False,"customer_release":False,"production_authorized":False}

def tamper_tests(root,bundle):
    # A complete bundle is first accepted. Each later alteration is confined
    # to a disposable copy; the original qualified candidate is read-only.
    baseline=check(root,bundle)
    with tempfile.TemporaryDirectory() as temp:
        target=Path(temp)/"bundle"
        target.mkdir()
        for name in ("overlay","v10-registry","fresh-mastery"):
            shutil.copytree(bundle/name,target/name)
        for name in ("V10_REGISTRY_RECEIPT.json","V10_MASTERY_RECEIPT.json"):
            shutil.copyfile(bundle/name,target/name)
        cases=[
            (target/"overlay/V10_SOURCE_MANIFEST.json","METADATA_HASH_DENIED:V10_SOURCE_MANIFEST.json"),
            (target/"v10-registry/foundry_trust_ledger.sqlite3","DESCENDANT_LEDGER_HASH_DENIED"),
            (target/"fresh-mastery"/SEALED_ARTIFACT_NAMES["evidence"],"MASTERY_RECEIPT_DENIED"),
            (target/"fresh-mastery"/SEALED_ARTIFACT_NAMES["contract"],"FRESH_MASTERY_DENIED"),
        ]
        passed=[]
        for path,expected in cases:
            data=path.read_bytes()
            path.write_bytes(data+b" ")
            try:
                check(root,target)
            except ValueError as e:
                need(str(e).startswith(expected),"UNEXPECTED_TAMPER_RESULT:"+expected)
                passed.append(expected.split(":")[0])
            else:raise ValueError("TAMPER_ACCEPTED:"+expected)
            finally:path.write_bytes(data)
    baseline["tamper_cases_rejected"]=passed
    return baseline

def customer_read(command):
    # Verify the complete pinned bundle before any customer-facing result.
    # Read-only operations use the actual descendant registry, not legacy
    # default paths. No unqualified arbitrary dispatch or promotion.
    proof=check(ROOT,BUNDLE)
    identity={"registry_id":RELEASE,"release_id":"MUSITU_FOUNDRY_FORGE_V10_METADATA_CANDIDATE_20261201",
              "ledger_sha256":proof["ledger_sha256"],"mastery_evidence_sha256":proof["mastery_evidence_sha256"],
              "production_authorized":False,"customer_release":False}
    ledger=BUNDLE/"v10-registry/foundry_trust_ledger.sqlite3"
    if command=="version":
        result={"schema":"musitu.forge.v10.customer_version.v1","platform_contract":"linux-x86_64 / CPython 3.12 / glibc 2.39"}
    elif command=="status":
        result=legacy.status_snapshot(ledger)
        need(result["ledger"]["sha256"]==proof["ledger_sha256"] and result["ledger"]["unchanged_by_status"] and
             result["ledger"]["integrity_valid"] and result["capability_genome"]["ready"] and
             result["unified_registry"]["ready"] and result["promotion"]["ready"],"CUSTOMER_STATUS_DENIED")
        result["historical_release_id"]=result.pop("release_id")
        result["schema"]="musitu.forge.v10.customer_status.v1"
    elif command=="forge-mastery-status":
        result=audit_forge_mastery(ROOT,BUNDLE/"fresh-mastery"/SEALED_ARTIFACT_NAMES["evidence"])
        need(result["passed"],"CUSTOMER_MASTERY_DENIED")
    else:
        raise ValueError("CUSTOMER_COMMAND_DENIED")
    return {**result,**identity}

def main():
    p=argparse.ArgumentParser()
    p.add_argument("command",choices=("self-check","qualification-test","version","status","forge-mastery-status"))
    a=p.parse_args()
    try:
        if a.command=="qualification-test":
            proof=tamper_tests(ROOT,BUNDLE)
            (BUNDLE/"V10_RUNTIME_GATE_RECEIPT.json").write_text(json.dumps(proof,sort_keys=True)+"\n")
            print("V10_RUNTIME_GATE_RESULT="+json.dumps(proof,sort_keys=True))
        elif a.command=="self-check":
            print(json.dumps(check(ROOT,BUNDLE),sort_keys=True))
        else:
            print(json.dumps(customer_read(a.command),sort_keys=True))
    except (ValueError,KeyError,OSError) as exc:
        # Error codes only. Never return partial success or leak path contents.
        code=str(exc).split(":",1)[0]
        if not code.replace("_","").isalnum() or len(code)>96:code="V10_CUSTOMER_RUNTIME_DENIED"
        print(json.dumps({"passed":False,"error":code,"production_authorized":False},sort_keys=True))
        return 1
    return 0
if __name__=="__main__":raise SystemExit(main())
