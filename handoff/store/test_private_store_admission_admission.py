import json,unittest,copy
from pathlib import Path
import private_store_admission as client
from unittest.mock import patch
P=json.loads(Path(__file__).with_name("FORGE_PRIVATE_DELIVERY_CANDIDATE.json").read_text())
V="b"*40
PREFIX="repos/evansmusitu/musitu_forge/"
RID=P["readbackRunId"]
ATTEMPT=P["readbackAttempt"]
JOB=123
def run():
 return dict(id=RID,workflow_id=P["readbackWorkflowId"],head_sha=P["readbackCommit"],head_branch="main",head_repository={"id":1475546994},event="workflow_dispatch",status="completed",conclusion="success",run_attempt=ATTEMPT,path=".github/workflows/forge-private-package-readback.yml")
def jobs():
 return dict(total_count=1,jobs=[dict(id=JOB,run_id=RID,run_attempt=ATTEMPT,head_sha=P["readbackCommit"],name="readback",status="completed",conclusion="success",steps=[dict(name="Retrieve and verify private draft bytes; no admission",status="completed",conclusion="success")])])
def logs():
 lines=["EXPECTED_COMMIT: "+P["readbackCommit"],"SOURCE_COMMIT: "+P["sourceCommit"],"DELIVERY_RUN: "+str(P["deliveryRunId"]),"FORGE_PRIVATE_RETRIEVAL_VERIFIED="+json.dumps({"artifactBytes":P["artifactBytes"],"artifactSha256":P["artifactSha256"]})]
 return "\n".join("2026-12-04T11:31:18.6922810Z   "+l for l in lines)
def provider(path):
 if path==PREFIX+"actions/runs/"+str(RID)+"/attempts/"+str(ATTEMPT):return run()
 if path==PREFIX+"actions/runs/"+str(RID)+"/attempts/"+str(ATTEMPT)+"/jobs?per_page=100":return jobs()
 if path.startswith(PREFIX+"compare/"):
  a,b=path.split("compare/")[1].split("...")
  return dict(status="ahead",ahead_by=1,behind_by=0,base_commit={"sha":a},merge_base_commit={"sha":a})
 raise AssertionError(path)
class PrivateStoreAdmission(unittest.TestCase):
 def test_exact_readback_attempt_and_log_binding(self):
  self.assertEqual(client.verify_independent_readback(P,V,provider=provider,read_log=lambda job:logs()),True)
  for mutated in [logs().replace(str(P["deliveryRunId"]), "99"),logs().replace(P["artifactSha256"],"a"*64),logs()+"\n"+logs(),logs().replace(P["sourceCommit"],"a"*40)]:
   with self.assertRaises(ValueError):client.verify_independent_readback(P,V,provider=provider,read_log=lambda _:mutated)
 def test_failed_readback_or_wrong_attempt_denied(self):
  for change in [dict(conclusion="failure"),dict(run_attempt=1),dict(head_sha="a"*40),dict(path=".github/workflows/other.yml")]:
   def bad(path):
    value=provider(path)
    return dict(value,**change) if "/attempts/" in path and "/jobs" not in path else value
   with self.assertRaises(ValueError):client.verify_independent_readback(P,V,provider=bad,read_log=lambda _:logs())
 def test_proof_bound_to_verifier_and_every_provenance_field(self):
  proof=client.candidate_digest(P,V)
  self.assertRegex(proof,r"^[a-f0-9]{64}$")
  self.assertNotEqual(proof,client.candidate_digest(P,"c"*40))
  for key in P:
   q=dict(P);q[key]=("9"*len(q[key]) if isinstance(q[key],str) else q[key]+1)
   self.assertNotEqual(proof,client.candidate_digest(q,V))
  for change in [dict(assetId=True),dict(artifactBytes=1073741825),dict(productId="other")]:
   with self.assertRaises(ValueError):client.candidate_digest(dict(P,**change),V)
 def test_admission_requires_independent_authenticated_readback_and_no_legacy_source_alias(self):
  calls=[]; assertions=iter(["assertion-1","assertion-2"]); rid="12345678-1234-4234-9234-123456789abc"
  receipt=dict(P,id=rid,productId="musitu-foundry-forge",verifierCommit=V,status="pending_artifact_verification")
  def transport(method,url,body=None,bearer=None):
   calls.append((method,url,body,bearer))
   if url.endswith("/token"):return {"access_token":"a.b.c" if body["assertion"]=="assertion-1" else "d.e.f","token_type":"Bearer"}
   if method=="POST":return receipt
   return receipt
  self.assertEqual(client.admit_private("https://forge-admission.mftintelligence.com",V,P,lambda:next(assertions),transport),receipt)
  self.assertEqual([x[0] for x in calls],["POST","POST","POST","GET"])
  self.assertEqual(calls[1][2],P);self.assertEqual(calls[3][3],"d.e.f")
  for wrong in [dict(receipt,sourceCommit=V),dict(receipt,verifierCommit=P["sourceCommit"]),dict(receipt,assetId=99),dict(receipt,status="approved")]:
   with self.assertRaises(ValueError):client.verify_private_pending(wrong,P,V)
if __name__=="__main__":unittest.main()
