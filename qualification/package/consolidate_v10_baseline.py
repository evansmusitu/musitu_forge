"""Historical V9 baseline comparison for the separately qualified V10 owner CLI.

This does not change the historical result to PASS. Only the exact already
documented V9 integrity/freeze failures may be superseded by the new installed
V10 gate; all unrelated regression requirements remain mandatory.
"""
import hashlib,json,sys
from pathlib import Path
def need(ok,code):
    if not ok:raise ValueError(code)
def digest(items):return hashlib.sha256(json.dumps(sorted(items),separators=(",",":")).encode()).hexdigest()
def main():
    root=Path(sys.argv[1]);d=json.loads((root/"SUMMARY.json").read_text())
    gates=d["gates"]
    denied={"v9_discover_ok","v9_all_modules_ok","v9_cli_all_rc0"}
    need(d["verdict"]=="FAIL" and {k for k,v in gates.items() if not v}==denied and len(gates)==10,"HISTORICAL_GATE_DRIFT")
    t=d["v9_discover"];m=d["v9_modules_total"]
    need(t["ran"]==338 and t["passed"]==335 and t["failures"]==1 and t["errors"]==0 and t["skipped"]==2 and t["failed_test_ids"]==["FAIL test_foundry_customer_runtime.FoundryCustomerRuntimeTests.test_self_check_verifies_bundled_runtime.test_self_check_verifies_bundled_runtime"],"HISTORICAL_DISCOVERY_DRIFT")
    need(m=={"errors":0,"failures":1,"modules":26,"modules_ok":25,"passed":335,"ran":338,"skipped":2},"HISTORICAL_MODULE_DRIFT")
    bad=[x for x in d["v9_modules"] if not x["ok"]]
    need(len(bad)==1 and bad[0]["module"]=="test_foundry_customer_runtime" and bad[0]["failures"]==1 and bad[0]["errors"]==0 and bad[0]["failed_test_ids"]==["FAIL core.tests.test_foundry_customer_runtime.FoundryCustomerRuntimeTests.test_self_check_verifies_bundled_runtime.test_self_check_verifies_bundled_runtime"],"HISTORICAL_TEST_ID_DRIFT")
    cli={x["command"]:x["rc"] for x in d["v9_cli"]}
    need(len(cli)==9 and {k:v for k,v in cli.items() if v!=0}=={"self-check":1,"forge-mastery-status":1},"HISTORICAL_CLI_DRIFT")
    def output(name):
        raw=(root/"logs"/("v9_cli_"+name+".log")).read_text()
        return json.loads(raw.split("--- stdout\n",1)[1].split("\n--- stderr",1)[0])
    selfcheck=output("self-check")
    c=selfcheck["checks"]
    need(selfcheck["passed"] is False and {k for k,v in c.items() if not v["valid"]}=={"source_manifest","vendor_manifest","dependency_origins"},"HISTORICAL_SELFCHECK_DRIFT")
    for k,n,h in (
        ("source_manifest",71,"3d00daf47394e6a700f378a5a207147f1fe59770bc3842d71a5b62a999ded6f9"),
        ("vendor_manifest",277,"33f10c2f6557ba9dd10065aca2db0009ec2b86e25fa53b9d66d3a0d7d2c46173"),
        ("dependency_origins",3,"9d06f1523459821872dbe1fd1fcaeab1d2e5f3d8c7103b7fd044d1348dbcb9aa")):
        need(len(c[k]["problems"])==n and digest(c[k]["problems"])==h,"HISTORICAL_FAILURE_SET_DRIFT")
    mastery=output("forge-mastery-status")
    need(mastery["passed"] is False and mastery["problems"]==["source_inventory_freeze_mismatch"],"HISTORICAL_MASTERY_DRIFT")
    custody=d["custody_total"];historic=d["historical_111_subset"]
    need(custody["ran"]==custody["passed"]==131 and custody["modules"]==custody["modules_ok"]==32 and historic["ran"]==historic["passed"]==111,"CUSTODY_REGRESSION_DENIED")
    print(json.dumps({"historical_v9_verdict":"FAIL","expected_archived_failure_set_unchanged":True,"non_superseded_regressions_passed":True,"custody_tests":131,"historical_custody_subset":111,"historical_selfcheck_passed":False,"historical_mastery_passed":False,"requires_actual_v10_installation_gate":True,"production_authorized":False},sort_keys=True))
if __name__=="__main__":main()
