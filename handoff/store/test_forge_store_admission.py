import hashlib
import pathlib
import tempfile
import unittest
import zipfile
from forge_store_admission import validate_run, choose_artifact, measure_package, validate_origin, admit

COMMIT = "a" * 40
RUN = {"id": 42, "workflow_id": 77, "head_sha": COMMIT, "head_branch": "main",
       "head_repository": {"id": 1475546994}, "status": "completed", "conclusion": "success", "event": "push"}
ARTIFACT = {"id": 55, "name": "forge-installable", "expired": False, "size_in_bytes": 1234,
            "digest": "sha256:" + "b" * 64, "workflow_run": {"id": 42, "head_sha": COMMIT}}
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

if __name__ == "__main__":
    unittest.main()
