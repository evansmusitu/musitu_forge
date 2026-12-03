"""Append a research-only V10 registry binding to a verified copy of D10.
Run inside the pinned offline runtime. No production state or authority.
"""
from __future__ import annotations
from dataclasses import replace
from pathlib import Path
import hashlib,json,shutil,sys,os
from core.foundry_registry import UnifiedArtifactRegistry
from core.foundry_trust import FoundryTrustLedger,CapabilityGenomeRegistry
from core.foundry_program.governance import PromotionController

ROOT=Path("/opt/forge/v9core")
OUT=Path("/opt/forge/out")
META=OUT/"overlay"
PARENT_HASH="d287afa5c3640c5d8dfd6d35514a34123e6b89c8b20dab80df12b21449a09921"
PARENT_ID="artifact.release.mft-unified-foundry-forge-d10-continual-calibration"
RELEASE="artifact.release.musitu-forge-v10-metadata-candidate"
ACTOR="mft-v10-offline-metadata-builder"
SCOPE="research.v10-metadata-descendant-build"
CREATED="2026-12-03T00:00:00.000000Z"
OLD={"cryptography":"46.0.0","cffi":"1.17.1","pycparser":"2.23"}
NEW={"pycparser":"3.0","cffi":"2.1.1","cryptography":"50.0.1","pypdf":"6.18.0","pypdfium2":"5.13.0"}
HASHES={"V10_DEPENDENCY_LOCK.json":"d088aa8feb5a2fdc726c0a0f9866d3ea813a83d91cbbc282bc09d49e9c2adb4b","V10_SOURCE_MANIFEST.json":"e26a1274efacec8e5d3f16407073038060973649bf4f4e639750fd60345103d5","V10_VENDOR_MANIFEST.json":"d5b76d00ee82b2f2a600d2d9e8a28b2ab6a521190e75f85fb5b25e276f4fb6f7","V10_SBOM.json":"93ac894b0aedbcd73fa1256ec3b4bed592dd13e6ea9b67a4a492d51e013aca3a","V10_PARENT_BINDING.json":"1549db0ae1700262bf4a37e03f517169b95658ad98d6abc294b50bbd0eb4c6b2"}
def require(ok,code):
    if not ok:raise ValueError(code)
def sha(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def emit(p,value):
    with p.open("x") as f:json.dump(value,f,sort_keys=True,separators=(",",":"));f.write("\n")
def dep(name,version):return "dependency.python."+name.lower().replace("_","-")+"."+version
def audit(ledger):
    genome=CapabilityGenomeRegistry(ledger)
    reg=UnifiedArtifactRegistry(ledger,capability_registry=genome)
    checks=(ledger.verify_integrity()["integrity_valid"],genome.audit()["ready"],reg.audit()["ready"],PromotionController(ledger).audit()["ready"])
    require(all(checks),"LEDGER_REGISTRY_AUDIT_DENIED")
    return reg
def main():
    for name,h in HASHES.items():require(sha(META/name)==h,"METADATA_HASH_DENIED:"+name)
    parent=ROOT/"state/pristine/foundry_trust_ledger.sqlite3"
    require(sha(parent)==PARENT_HASH,"PARENT_LEDGER_HASH_DENIED")
    work=OUT/"v10-registry";work.mkdir(exist_ok=False)
    db=work/"foundry_trust_ledger.sqlite3";shutil.copyfile(parent,db);db.chmod(0o600)
    specs={x["name"].lower():x for x in json.loads((META/"V10_DEPENDENCY_LOCK.json").read_text())["dependencies"]}
    require(len(specs)==11 and all(specs[n]["version"]==v for n,v in NEW.items()),"DEPENDENCY_SET_DENIED")
    with FoundryTrustLedger(db,clock=lambda:CREATED) as ledger:
        reg=audit(ledger);prior=ledger.entries(limit=None)
        require(len(prior)==223,"PARENT_ENTRY_COUNT_DENIED")
        oldrelease=reg.latest(PARENT_ID).definition
        old_ids=set(oldrelease.dependency_registry_ids)
        require(len(old_ids)==9 and {dep(n,v) for n,v in OLD.items()}<=old_ids,"PARENT_DEPENDENCIES_DENIED")
        old_promotions=PromotionController(ledger).latest()
        appended=[]
        for name,version in NEW.items():
            spec=specs[name]
            require(spec.get("wheel_record_verified") is True,"WHEEL_RECORD_DENIED")
            template=reg.latest(dep(name,OLD[name]) if name in OLD else dep("pycparser",OLD["pycparser"])).definition
            artifact=work/(name+"-"+version+".json")
            emit(artifact,spec)
            dependencies={"pycparser":(),"cffi":(dep("pycparser",NEW["pycparser"]),),"cryptography":(dep("cffi",NEW["cffi"]),),"pypdf":(),"pypdfium2":()}[name]
            d=replace(template,registry_id=dep(name,version),revision=1,name=name,version=version,description="V10 independently verified installed wheel manifest",artifact_sha256=sha(artifact),artifact_uri="v10-registry/"+artifact.name,artifact_format="installed-wheel-manifest+json",source_uri="hash-pinned wheel and installed RECORD verified",created_at_utc=CREATED,creator=ACTOR,creation_process="pinned V9 metadata successor verification",parent_registry_ids=(template.registry_id,) if name in OLD else (),parent_artifact_sha256s=(template.artifact_sha256,) if name in OLD else (),dependency_registry_ids=dependencies,license_id=spec["license"] or "UNKNOWN",commercial_use=None,redistribution=None,derivatives=None,usage_rights=(),known_limitations=("external vulnerability scan and distribution rights not certified",),sbom_sha256=HASHES["V10_SBOM.json"],dependency_lock_sha256=HASHES["V10_DEPENDENCY_LOCK.json"],kind_metadata={"package_name":name,"platform":"linux-x86_64-cpython312-glibc239","tree_sha256":spec["installed_tree_sha256"]})
            reg.register(d,actor_id=ACTOR,authority_scope=SCOPE,idempotency_key="v10-metadata-dependency-"+name+"-v1",artifact_path=artifact)
            appended.append(d.registry_id)
        active=sorted((old_ids-{dep(n,v) for n,v in OLD.items()})|set(appended))
        require(len(active)==11,"ACTIVE_DEPENDENCY_COUNT_DENIED")
        require(set(active)=={dep(n,s["version"]) for n,s in specs.items()},"ACTIVE_DEPENDENCY_IDENTITY_DENIED")
        d=replace(oldrelease,registry_id=RELEASE,revision=1,name="MUSITU FORGE V10 metadata candidate",description="V10 metadata closure bound to an immutable V9 tree; not an installable release",version="2026-12-03-v10-metadata",artifact_sha256=HASHES["V10_SOURCE_MANIFEST.json"],artifact_uri="overlay/V10_SOURCE_MANIFEST.json",created_at_utc=CREATED,creator=ACTOR,creation_process="append-only verified source and dependency binding",source_uri="pinned V9 parent and V10 metadata overlay",parent_registry_ids=(PARENT_ID,),parent_artifact_sha256s=(oldrelease.artifact_sha256,),dependency_registry_ids=tuple(active),commercial_use=None,redistribution=None,derivatives=None,usage_rights=(),evidence_entry_ids=(),known_limitations=tuple(oldrelease.known_limitations)+("metadata candidate only; runtime dispatch and fresh mastery unqualified",),sbom_sha256=HASHES["V10_SBOM.json"],dependency_lock_sha256=HASHES["V10_DEPENDENCY_LOCK.json"],kind_metadata={"release_id":"MUSITU_FOUNDRY_FORGE_V10_METADATA_CANDIDATE_20261201","parent_release_id":oldrelease.kind_metadata["release_id"],"operation_count":37,"browser_operation_count":35})
        reg.register(d,actor_id=ACTOR,authority_scope=SCOPE,idempotency_key="v10-metadata-release-v1",artifact_path=META/"V10_SOURCE_MANIFEST.json")
        reg=audit(ledger)
        new=ledger.entries(limit=None)
        require(len(new)==229 and new[:223]==prior,"LEDGER_PREFIX_DENIED")
        require(PromotionController(ledger).latest()==old_promotions,"PROMOTION_CHANGED")
        require(reg.latest(PARENT_ID).definition==oldrelease,"HISTORICAL_RELEASE_CHANGED")
        release=reg.latest(RELEASE).definition
        require(release.artifact_sha256==HASHES["V10_SOURCE_MANIFEST.json"] and set(release.dependency_registry_ids)==set(active),"RELEASE_BINDING_DENIED")
        head=dict(ledger.head)
    require(sha(parent)==PARENT_HASH,"PARENT_LEDGER_CHANGED")
    # Close and reopen to check the actual durable ledger, not only in-process state.
    with FoundryTrustLedger(db,clock=lambda:CREATED) as ledger:
        reg=audit(ledger)
        require(ledger.entries(limit=None)==new and dict(ledger.head)==head,"LEDGER_REOPEN_DENIED")
        require(reg.latest(RELEASE).definition==release,"REOPEN_BINDING_DENIED")
    proof={"historical_entries_preserved":223,"appended_entries":6,"total_entries":229,"active_dependencies":11,"registry_binding_verified":True,"reopen_verified":True,"promotion_unchanged":True,"parent_ledger_sha256":PARENT_HASH,"descendant_ledger_sha256":sha(db),"head_entry_hash":head["entry_hash"],"release_registry_id":RELEASE,"source_manifest_sha256":release.artifact_sha256,"active_runtime_dispatch_bound":False,"production_authorized":False}
    emit(OUT/"V10_REGISTRY_RECEIPT.json",proof)
    print("V10_REGISTRY_RESULT="+json.dumps(proof,sort_keys=True))
if __name__=="__main__":main()
