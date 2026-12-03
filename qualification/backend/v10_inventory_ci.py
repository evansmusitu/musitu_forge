#!/usr/bin/env python3
"""Inspect only pinned manifest metadata, then run a focused real-core test.

Private handoff source and package bytes stay on the runner. No private source
or full manifests are uploaded into the public repository.
"""
import argparse, ast, hashlib, json, os, shutil, subprocess
from pathlib import Path
import exact_runtime_ci as exact

def report(root):
    wanted = {
        "5aa8ef334377a466b50d81ae593ed86af22c67bf82d77766d30785145e91db2d": "stale_source_manifest",
        "e7b652d6a531085d4c5c735a6383c2cb90d009db8a05bd68318db3eb3d0370df": "stale_vendor_manifest",
    }
    rows = []
    for p in sorted((root / "manifests").rglob("*.json")):
        if p.is_symlink() or p.stat().st_size > 64*1024*1024: continue
        digest=exact.sha(p)
        name=p.name.lower()
        if digest in wanted or any(x in name for x in ("source", "vendor", "dependency", "mastery", "freeze", "release", "runtime")):
            data=json.loads(p.read_text())
            if not isinstance(data,dict): continue
            fields={k:len(v) for k,v in data.items() if isinstance(v,(list,dict))}
            entry_keys={}
            for k,v in data.items():
                if isinstance(v,list) and v and isinstance(v[0],dict):
                    entry_keys[k]=sorted(v[0].keys())
            rows.append(dict(path=p.relative_to(root).as_posix(),sha256=digest,role=wanted.get(digest,"candidate_metadata"),schema=data.get("schema") if isinstance(data.get("schema"),str) else None,keys=sorted(data),collection_sizes=fields,entry_keys=entry_keys))
    print("V9_MANIFEST_METADATA="+json.dumps(rows,sort_keys=True))
    probes=("source_inventory_freeze_mismatch","source_hash_mismatch","vendor_hash_mismatch","dependency_version_mismatch")
    refs=[]
    for base in (root/"core",root/"scripts"):
        if not base.is_dir():continue
        for p in sorted(base.rglob("*.py")):
            if p.is_symlink() or p.stat().st_size>2*1024*1024:continue
            source=p.read_text(errors="replace")
            present=[k for k in probes if k in source]
            if present:
                refs.append(dict(path=p.relative_to(root).as_posix(),sha256=exact.sha(p),markers=present))
    print("V9_AUDITOR_REFERENCES="+json.dumps(refs,sort_keys=True))
    print("V9_METADATA_INVENTORY_COMPLETE")

def main():
    p=argparse.ArgumentParser()
    for name in ("restored","app","work","out"):p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args()
    a.work.mkdir(parents=True);(a.out/"logs").mkdir(parents=True)
    receipt={}
    v9,tool=exact.verify_lineage(a.restored,a.work,receipt)
    canonical=exact.load_canonical_tree(tool)
    assert canonical(v9)==(exact.V9_TREE_SHA,exact.V9_TREE_ENTRIES)
    report(v9)
    rootfs=exact.prepare_rootfs(a.restored/"assets",a.work,receipt)
    (a.app/"core").mkdir(exist_ok=True)
    env={**exact.BASE_ENV,"PYTHONPATH":"/opt/forge/app:/opt/forge/v9core:/opt/forge/v9core/vendor/python"}
    binds=[("--ro-bind",a.app,"/opt/forge/app"),("--ro-bind",v9/"core","/opt/forge/app/core"),("--ro-bind",v9,"/opt/forge/v9core")]
    result=exact.run_logged(a.out,"dataset_concurrency",exact.sandbox(rootfs,binds,env,"/opt/forge/app",[exact.PY,"-m","unittest","-v","apps.musitu_forge_custody_server.test_field_dataset_admission.FieldDatasetAdmissionTests.test_concurrent_distinct_admissions_keep_both_assets"]),timeout=60)
    # Unittest status and bounded assertion output only; no raw private logs.
    stats=exact.parse_unittest(result["stderr"])
    print("DATASET_CONCURRENCY_RESULT="+json.dumps(stats,sort_keys=True))
    print("\n".join(line for line in result["stderr"].splitlines() if line.startswith(("FAIL:","ERROR:","AssertionError:","Ran ","FAILED","OK"))))
    assert canonical(v9)==(exact.V9_TREE_SHA,exact.V9_TREE_ENTRIES)
    return result["rc"]
if __name__=="__main__":raise SystemExit(main())
