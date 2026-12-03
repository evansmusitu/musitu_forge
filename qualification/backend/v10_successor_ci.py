"""Execute independent qualification steps in the pinned sandbox."""
import argparse,json
from pathlib import Path
import exact_runtime_ci as exact
import v10_metadata_overlay as metadata
def main():
    p=argparse.ArgumentParser()
    for n in ("restored","app","work","out"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();a.work.mkdir(parents=True);a.out.mkdir(parents=True);(a.out/"logs").mkdir()
    receipt={}
    root,tool=exact.verify_lineage(a.restored,a.work,receipt)
    canonical=exact.load_canonical_tree(tool)
    exact.require(canonical(root)==(exact.V9_TREE_SHA,exact.V9_TREE_ENTRIES),"PARENT_TREE_DENIED")
    metadata.emit(root,a.restored/"assets",a.out/"overlay")
    fs=exact.prepare_rootfs(a.restored/"assets",a.work,receipt)
    env={**exact.BASE_ENV,"PYTHONPATH":"/opt/forge/v9core/vendor/python:/opt/forge/v9core"}
    binds=[("--ro-bind",root,"/opt/forge/v9core"),("--ro-bind",a.app,"/opt/forge/app"),("--bind",a.out,"/opt/forge/out")]
    results={}
    for name,script,marker in (("registry","v10_registry_candidate.py","V10_REGISTRY_RESULT="),("mastery","v10_fresh_mastery.py","V10_FRESH_MASTERY_RESULT="),("runtime_gate","v10_candidate_gate.py","V10_RUNTIME_GATE_RESULT="),("customer_cli","test_v10_customer_cli.py","V10_CUSTOMER_CLI_RESULT=")):
        if name in ("runtime_gate","customer_cli") and any(x["rc"]!=0 or "proof" not in x for x in results.values()):
            results[name]={"rc":1,"blocked":True};continue
        argv=[exact.PY,"-S","/opt/forge/app/qualification/backend/"+script]
        if name=="runtime_gate":argv.append("qualification-test")
        r=exact.run_logged(a.out,name,exact.sandbox(fs,binds,env,"/opt/forge/v9core",argv),timeout=900)
        results[name]={"rc":r["rc"],"log_sha256":r["log_sha256"]}
        if name=="customer_cli":
            proof=exact.parse_unittest(r["stderr"])
            results[name]["proof"]=proof
            print(marker+json.dumps(proof,sort_keys=True),flush=True)
            print("\n".join(x for x in r["stderr"].splitlines() if x.startswith(("FAIL:","ERROR:","AssertionError:","Ran ","FAILED","OK"))),flush=True)
            continue
        lines=[x for x in r["stdout"].splitlines() if x.startswith(marker)]
        if r["rc"]==0 and len(lines)==1:
            proof=json.loads(lines[0][len(marker):])
            results[name]["proof"]=proof;print(marker+json.dumps(proof,sort_keys=True),flush=True)
        else:
            # Only exception class/fixed failure code; do not publish private source or full logs.
            errors=[x for x in r["stderr"].splitlines() if x.startswith(("ValueError:","KeyError:","TypeError:","RegistryValidationError:","AssertionError:","FileNotFoundError:","PermissionError:"))]
            print(name.upper()+"_FAILED="+(errors[-1][:250] if errors else "NO_PROOF"),flush=True)
    exact.require(canonical(root)==(exact.V9_TREE_SHA,exact.V9_TREE_ENTRIES),"PARENT_TREE_MUTATED")
    summary={"results":results,"historical_tree_unchanged":True,"production_authorized":False}
    (a.out/"V10_SUCCESSOR_SUMMARY.json").write_text(json.dumps(summary,sort_keys=True)+"\n")
    return 0 if all(x["rc"]==0 and "proof" in x for x in results.values()) else 1
if __name__=="__main__":raise SystemExit(main())
