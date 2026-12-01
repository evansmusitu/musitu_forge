import hashlib
import pathlib
import tempfile
import unittest
import zipfile
from forge_store_admission import validate_run, choose_artifact, measure_package, validate_origin, admit, quarantine, request_review

COMMIT = "a" * 40
RUN = {"id": 42, "workflow_id": 77, "head_sha": COMMIT, "head_branch": "main",
       "head_repository": {"id": 1475546994}, "status": "completed", "conclusion": "success", "event": "push"}
ARTIFACT = {"id": 55, "name": "forge-installable", "expired": False, "size_in_bytes": 1234,
            "digest": "sha256:" + "b" * 64, "workflow_run": {"id": 42, "head_sha": COMMIT, "repository_id": 1475546994, "head_repository_id": 1475546994, "head_branch": "main"}}
ORIGIN = "https://store-test.mftintelligence.com"
class ClientTests(unittest.TestCase):
    def test_exact_qualified_build_only(self):
        validate_run(RUN, 42, 77, COMMIT)
        for change in [{"head_sha": "b" * 40}, {"workflow_id": 78}, {"head_branch": "other"},
                       {"head_repository": {"id": 2}}, {"conclusion": "failure"}, {"id": 43}, {"event": "pull_request"}]:
            with self.assertRaises(ValueError):
                validate_run({**RUN, **change}, 42, 77, COMMIT)
    def test_artifact_is_exact_nonexpired_digest_bound(self):
        self.assertEqual(choose_artifact({"artifacts": [ARTIFACT]}, "forge-installable", 42, COMMIT), ARTIFACT)
        for value in [{"artifacts": [ARTIFACT, ARTIFACT]}, {"artifacts": [{**ARTIFACT, "expired": True}]},
                      {"artifacts": [{**ARTIFACT, "digest": None}]}, {"artifacts": [{**ARTIFACT, "size_in_bytes": 1073741825}]},
                      {"artifacts": [{**ARTIFACT, "workflow_run": {"id": 1, "head_sha": COMMIT}}]}]:
            with self.assertRaises(ValueError):
                choose_artifact(value, "forge-installable", 42, COMMIT)
    def test_measure_installable_from_digest_verified_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "artifact.zip"
            data = b"disposable package fixture"
            with zipfile.ZipFile(path, "w") as z:
                z.writestr("dist/forge.msix", data)
            digest = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(measure_package(path, digest, "dist/forge.msix"),
                             {"artifactSha256": hashlib.sha256(data).hexdigest(), "artifactBytes": len(data)})
            for wrong in ["dist/other.apk", "../forge.msix", "dist/handoff.zip"]:
                with self.assertRaises(ValueError):
                    measure_package(path, digest, wrong)
            with self.assertRaises(ValueError):
                measure_package(path, "sha256:" + "0"*64, "dist/forge.msix")
    def test_archive_duplicate_and_traversal_are_denied(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "artifact.zip"
            with zipfile.ZipFile(path, "w") as z:
                z.writestr("dist/forge.msix", b"data")
                z.writestr("../unsafe", b"other")
            with self.assertRaises(ValueError):
                measure_package(path, "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest(), "dist/forge.msix")
    def test_origin_is_owned_https_only(self):
        self.assertEqual(validate_origin(ORIGIN), ORIGIN)
        for origin in ["http://store-test.mftintelligence.com", "https://mftintelligence.com.evil.example",
                       "https://user@store-test.mftintelligence.com", ORIGIN + "/unexpected",
                       ORIGIN + "?secret=1", ORIGIN + ":8443", "https://other.vercel.app"]:
            with self.assertRaises(ValueError):
                validate_origin(origin)
    def test_admission_receipt_readback_no_publication(self):
        package = {"artifactSha256": "c"*64, "artifactBytes": 17}
        receipt = {"id": "12345678-1234-4234-9234-123456789abc", "productId": "musitu-foundry-forge",
                   "sourceCommit": COMMIT, **package, "status": "pending_artifact_verification"}
        calls = []
        def transport(method, url, body=None, bearer=None):
            calls.append((method, url, body, bearer))
            if url.endswith("/token"):
                return {"access_token": "fixture.signed.token", "token_type": "Bearer"}
            return receipt
        self.assertEqual(admit(ORIGIN, COMMIT, package, "fixture-assertion", transport), receipt)
        self.assertEqual(calls, [("POST", ORIGIN + "/v1/forge/token", {"assertion": "fixture-assertion"}, None),
                                 ("POST", ORIGIN + "/v1/forge/admissions", package, "fixture.signed.token"),
                                 ("GET", ORIGIN + "/v1/forge/admissions/" + receipt["id"], None, "fixture.signed.token")])
        def wrong(method, url, body=None, bearer=None):
            if url.endswith("/token"): return {"access_token": "fixture.signed.token", "token_type": "Bearer"}
            return {**receipt, "status": "approved"}
        with self.assertRaises(ValueError):
            admit(ORIGIN, COMMIT, package, "fixture-assertion", wrong)

    def test_extract_exact_installable_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "archive.zip"
            out = pathlib.Path(tmp) / "private.bin"
            data = b"disposable installable fixture"
            with zipfile.ZipFile(path, "w") as z:
                z.writestr("dist/forge.msix", data)
                z.writestr("other.txt", b"not part of the package")
            digest = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(measure_package(path, digest, "dist/forge.msix", destination=out),
                             {"artifactSha256": hashlib.sha256(data).hexdigest(), "artifactBytes": len(data)})
            self.assertEqual(out.read_bytes(), data)
            with self.assertRaises(ValueError):
                measure_package(path, digest, "dist/forge.msix", destination=out)
            self.assertEqual(out.read_bytes(), data)
            with self.assertRaises(ValueError):
                measure_package(path, "sha256:"+"0"*64, "dist/forge.msix", destination=pathlib.Path(tmp)/"bad.bin")
            self.assertFalse((pathlib.Path(tmp)/"bad.bin").exists())

    def test_quarantine_exact_bytes_fresh_token_and_readback(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp)/"private.bin"; data = b"disposable fixture"; path.write_bytes(data)
            package = {"artifactSha256": hashlib.sha256(data).hexdigest(), "artifactBytes": len(data)}
            pending = {"id": "12345678-1234-4234-9234-123456789abc", "productId": "musitu-foundry-forge",
                       "sourceCommit": COMMIT, **package, "status": "pending_artifact_verification"}
            receipt = {**pending, "id": "87654321-4321-4321-8321-cba987654321", "admissionId": pending["id"],
                       "status": "quarantined_unscanned"}
            calls = []; assertions = []
            def fresh():
                assertions.append(True)
                return "fixture-assertion-"+str(len(assertions))
            def transport(method, url, body=None, bearer=None):
                calls.append((method, url, body, bearer))
                if url.endswith("/token"):
                    return {"access_token": "fixture.signed.token", "token_type": "Bearer"}
                return receipt
            def upload(url, file, length, token):
                calls.append(("PUT", url, length, token))
                self.assertEqual(file.read_bytes(), data)
                return receipt
            self.assertEqual(quarantine(ORIGIN, COMMIT, package, pending, path, fresh, transport, upload), receipt)
            self.assertEqual(len(assertions), 1)
            self.assertEqual(calls, [("POST", ORIGIN+"/v1/forge/token", {"assertion":"fixture-assertion-1"}, None),
                                     ("PUT", ORIGIN+"/v1/forge/admissions/"+pending["id"]+"/artifact", len(data), "fixture.signed.token"),
                                     ("GET", ORIGIN+"/v1/forge/admissions/"+pending["id"]+"/artifact-receipt", None, "fixture.signed.token")])
            calls.clear();path.write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                quarantine(ORIGIN, COMMIT, package, pending, path, fresh, transport, upload)
            self.assertEqual(calls, [])
            path.write_bytes(data)
            def uncertain(url, file, length, token):
                calls.append(("PUT", url, length, token));raise ValueError("lost acknowledgement")
            self.assertEqual(quarantine(ORIGIN, COMMIT, package, pending, path, fresh, transport, uncertain), receipt)
            self.assertEqual(sum(c[0]=="PUT" for c in calls), 1)
            self.assertEqual(sum(c[0]=="POST" for c in calls), 2)
            def wrong(method, url, body=None, bearer=None):
                if url.endswith("/token"):return {"access_token":"fixture.signed.token","token_type":"Bearer"}
                return {**receipt,"status":"approved"}
            with self.assertRaises(ValueError):
                quarantine(ORIGIN, COMMIT, package, pending, path, fresh, wrong, upload)

    def test_review_request_requires_exact_quarantined_receipt_and_readback(self):
        package = {"artifactSha256": "c"*64, "artifactBytes": 17}
        pending = {"id": "12345678-1234-4234-9234-123456789abc", "productId": "musitu-foundry-forge",
                   "sourceCommit": COMMIT, **package, "status": "pending_artifact_verification"}
        artifact = {**pending, "id": "87654321-4321-4321-8321-cba987654321", "admissionId": pending["id"],
                    "status": "quarantined_unscanned"}
        review = {**artifact, "id": "11111111-2222-4333-8444-555555555555", "artifactReceiptId": artifact["id"],
                  "status": "requested_unreviewed"}
        calls = []
        def transport(method, url, body=None, bearer=None):
            calls.append((method, url, body, bearer))
            if url.endswith("/token"):return {"access_token":"fixture.signed.token","token_type":"Bearer"}
            return review
        self.assertEqual(request_review(ORIGIN, COMMIT, package, pending, artifact, lambda:"fixture-assertion", transport), review)
        url = ORIGIN+"/v1/forge/admissions/"+pending["id"]+"/review-request"
        self.assertEqual(calls,[("POST",ORIGIN+"/v1/forge/token",{"assertion":"fixture-assertion"},None),
                                ("POST",url,{"artifactReceiptId":artifact["id"]},"fixture.signed.token"),
                                ("GET",url,None,"fixture.signed.token")])
        calls.clear()
        for wrong in [{**artifact,"status":"approved"},{**artifact,"admissionId":artifact["id"]},{**artifact,"sourceCommit":"b"*40}]:
            with self.assertRaises(ValueError):
                request_review(ORIGIN, COMMIT, package, pending, wrong, lambda:"fixture-assertion", transport)
        self.assertEqual(calls,[])
        def bad_response(method,url,body=None,bearer=None):
            if url.endswith("/token"):return {"access_token":"fixture.signed.token","token_type":"Bearer"}
            return {**review,"status":"approved"}
        with self.assertRaises(ValueError):
            request_review(ORIGIN,COMMIT,package,pending,artifact,lambda:"fixture-assertion",bad_response)

    def test_non_distributable_build_archive_is_never_a_store_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = pathlib.Path(tmp)/"artifact.zip"
            output = pathlib.Path(tmp)/"private.bin"
            for marker in ["artifact/NON_DISTRIBUTABLE_QUALIFICATION_BUILD.txt", "NON_DISTRIBUTABLE_QUALIFICATION_BUILD.txt",
                           "nested/non_distributable_qualification_build.TXT"]:
                with zipfile.ZipFile(archive,"w") as z:
                    z.writestr("artifact/flutter-apk/app-debug.apk", b"fixture")
                    z.writestr(marker, "NON_DISTRIBUTABLE_QUALIFICATION_BUILD production_authorized=false signed=false")
                digest = "sha256:"+hashlib.sha256(archive.read_bytes()).hexdigest()
                with self.assertRaises(ValueError):
                    measure_package(archive,digest,"artifact/flutter-apk/app-debug.apk",destination=output)
                self.assertFalse(output.exists())

    def test_artifact_repository_and_branch_provenance_is_mandatory(self):
        good = {**ARTIFACT,"workflow_run":{**ARTIFACT["workflow_run"],"repository_id":1475546994,
                        "head_repository_id":1475546994,"head_branch":"main"}}
        self.assertEqual(choose_artifact({"artifacts":[good]},good["name"],42,COMMIT),good)
        for change in [{"repository_id":9},{"head_repository_id":9},{"head_branch":"integration/forge-continuation-20261130"}]:
            with self.assertRaises(ValueError):
                choose_artifact({"artifacts":[{**good,"workflow_run":{**good["workflow_run"],**change}}]},good["name"],42,COMMIT)

if __name__ == "__main__":
    unittest.main()
