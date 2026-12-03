"""Run the existing mastery campaign anew; audit and tamper-test its evidence.
Not an independent external certification or a new real-world holdout.
"""
import json,hashlib,shutil
from pathlib import Path
from core.forge_unified.mastery import run_forge_mastery,audit_forge_mastery,SEALED_ARTIFACT_NAMES
root=Path("/opt/forge/v9core")
out=Path("/opt/forge/out")
# Fixed preregistered replay seed; not selected based on results.
seed=20261203
target=out/"fresh-mastery"
result=run_forge_mastery(root,target,custodian_seed=seed)
p=target/SEALED_ARTIFACT_NAMES["evidence"]
a=audit_forge_mastery(root,p)
if not a["passed"]:raise ValueError("FRESH_MASTERY_AUDIT_DENIED:"+",".join(a["problems"]))
e=json.loads(p.read_text())
bad=out/"tamper-test"
shutil.copytree(target,bad)
f=bad/SEALED_ARTIFACT_NAMES["contract"]
f.write_bytes(f.read_bytes()+b" ")
rejected=not audit_forge_mastery(root,bad/SEALED_ARTIFACT_NAMES["evidence"])["passed"]
if not rejected:raise ValueError("MASTERY_TAMPER_NOT_REJECTED")
shutil.rmtree(bad)
coverage=e["coverage_summary"]
proof={"seed":seed,"source_inventory_sha256":e["source_inventory_sha256"],"candidate_freeze_sha256":e["candidate_freeze_sha256"],"evidence_sha256":e["evidence_sha256"],"evidence_file_sha256":hashlib.sha256(p.read_bytes()).hexdigest(),"declared_capabilities":coverage["declared_capability_count"],"passed_capabilities":coverage["internally_passed_count"],"deterministic_replay":e["deterministic_replay"]["passed"],"fresh_audit_passed":True,"tamper_rejected":True,"external_readiness_state":a["external_readiness_state"],"supremacy_state":a["supremacy_state"],"production_authorized":False}
(out/"V10_MASTERY_RECEIPT.json").write_text(json.dumps(proof,sort_keys=True)+"\n")
print("V10_FRESH_MASTERY_RESULT="+json.dumps(proof,sort_keys=True))
