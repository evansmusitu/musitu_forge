"""Private FORGE admission client candidate. Binary upload separately disabled; no signing or publication.
Only a successful approved build of the exact protected main commit is eligible.
Never emit workload assertions, access tokens, or receipt IDs in public CI logs.
"""
import hashlib
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
import zipfile

REPO = "evansmusitu/musitu_forge"
REPO_ID = 1475546994
PRODUCT = "musitu-foundry-forge"
MAX_BYTES = 1073741824
SHA = re.compile(r"[a-f0-9]{40}")
DIGEST = re.compile(r"[a-f0-9]{64}")
UUID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}")
TOKEN = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
PACKAGE_SUFFIXES = (".apk", ".aab", ".msix", ".msixbundle", ".appx", ".appxbundle", ".exe",
                    ".msi", ".dmg", ".pkg", ".appimage", ".deb", ".rpm")
def require(ok):
    if not ok:
        raise ValueError("forge_store_admission_denied")
def positive(n):
    return type(n) is int and n > 0
def validate_run(run, run_id, workflow_id, commit):
    require(isinstance(run, dict) and positive(run_id) and positive(workflow_id) and
            isinstance(commit, str) and SHA.fullmatch(commit))
    require(run.get("id") == run_id and run.get("workflow_id") == workflow_id and
            run.get("head_sha") == commit and run.get("head_branch") == "main" and
            isinstance(run.get("head_repository"), dict) and run["head_repository"].get("id") == REPO_ID and
            run.get("status") == "completed" and run.get("conclusion") == "success" and
            run.get("event") in ("push", "workflow_dispatch"))
def choose_artifact(doc, name, run_id, commit):
    require(isinstance(doc, dict) and isinstance(doc.get("artifacts"), list) and
            isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name))
    candidates = [a for a in doc["artifacts"] if isinstance(a, dict) and a.get("name") == name]
    require(len(candidates) == 1 and ("total_count" not in doc or doc["total_count"] == 1))
    a = candidates[0]
    require(positive(a.get("id")) and a.get("expired") is False and
            positive(a.get("size_in_bytes")) and a["size_in_bytes"] <= MAX_BYTES and
            isinstance(a.get("digest"), str) and re.fullmatch(r"sha256:[a-f0-9]{64}", a["digest"]))
    require(isinstance(a.get("workflow_run"), dict) and a["workflow_run"].get("id") == run_id and
            a["workflow_run"].get("head_sha") == commit and
            a["workflow_run"].get("repository_id") == REPO_ID and
            a["workflow_run"].get("head_repository_id") == REPO_ID and
            a["workflow_run"].get("head_branch") == "main")
    return a
def safe_member(name):
    if not isinstance(name, str) or not name or len(name) > 512 or "\\" in name or "\0" in name or ":" in name:
        return False
    parts = name.rstrip("/").split("/")
    return all(p and p not in (".", "..") for p in parts) and not name.startswith("/")
def hash_stream(stream, sink=None):
    h = hashlib.sha256()
    count = 0
    while True:
        chunk = stream.read(1024 * 1024)
        if not chunk:
            break
        count += len(chunk)
        require(count <= MAX_BYTES)
        h.update(chunk)
        if sink is not None:
            require(sink.write(chunk) == len(chunk))
    require(count > 0)
    return h.hexdigest(), count
def measure_package(path, expected_digest, member, destination=None):
    require(isinstance(expected_digest, str) and re.fullmatch(r"sha256:[a-f0-9]{64}", expected_digest))
    require(safe_member(member) and member.lower().endswith(PACKAGE_SUFFIXES))
    require(not any(word in pathlib.PurePosixPath(member).name.lower() for word in ("handoff", "source-export", "qualification", "authority")))
    created = False
    try:
        with open(path, "rb") as src:
            archive_digest, _ = hash_stream(src)
        require("sha256:" + archive_digest == expected_digest)
        with zipfile.ZipFile(path) as z:
            infos = z.infolist()
            require(0 < len(infos) <= 1000)
            names = set()
            chosen = None
            for info in infos:
                require(safe_member(info.filename) and info.filename not in names)
                require(pathlib.PurePosixPath(info.filename).name.casefold() !=
                        "non_distributable_qualification_build.txt")
                names.add(info.filename)
                mode = stat.S_IFMT(info.external_attr >> 16)
                require(mode in (0, stat.S_IFREG, stat.S_IFDIR) and not (info.flag_bits & 1))
                if info.filename == member:
                    chosen = info
            require(chosen is not None and not chosen.is_dir() and 0 < chosen.file_size <= MAX_BYTES)
            with z.open(chosen, "r") as src:
                if destination is None:
                    digest, count = hash_stream(src)
                else:
                    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                    created = True
                    with os.fdopen(fd, "wb") as out:
                        digest, count = hash_stream(src, out)
                        out.flush()
                        os.fsync(out.fileno())
            require(count == chosen.file_size)
            return {"artifactSha256": digest, "artifactBytes": count}
    except (OSError, ValueError, zipfile.BadZipFile, RuntimeError, NotImplementedError):
        if created:
            try:
                os.unlink(destination)
            except OSError:
                pass
        raise ValueError("forge_store_admission_denied") from None
def validate_origin(origin):
    require(isinstance(origin, str) and len(origin) <= 256)
    try:
        parsed = urllib.parse.urlsplit(origin)
        host = parsed.hostname
        require(parsed.scheme == "https" and host and re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.mftintelligence\.com", host) and
                not parsed.username and not parsed.password and parsed.port is None and
                parsed.path in ("", "/") and not parsed.query and not parsed.fragment and
                origin in ("https://" + host, "https://" + host + "/"))
        return "https://" + host
    except (ValueError, TypeError):
        raise ValueError("forge_store_admission_denied") from None
def valid_package(package):
    return (isinstance(package, dict) and set(package) == {"artifactSha256", "artifactBytes"} and
            isinstance(package["artifactSha256"], str) and DIGEST.fullmatch(package["artifactSha256"]) and
            positive(package["artifactBytes"]) and package["artifactBytes"] <= MAX_BYTES)
def admit(origin, commit, package, assertion, transport):
    origin = validate_origin(origin)
    require(isinstance(commit, str) and SHA.fullmatch(commit) and valid_package(package) and
            isinstance(assertion, str) and 0 < len(assertion) <= 32768)
    response = transport("POST", origin + "/v1/forge/token", {"assertion": assertion})
    require(isinstance(response, dict) and set(response) == {"access_token", "token_type"} and
            response["token_type"] == "Bearer" and isinstance(response["access_token"], str) and
            len(response["access_token"]) <= 8192 and TOKEN.fullmatch(response["access_token"]))
    token = response["access_token"]
    receipt = transport("POST", origin + "/v1/forge/admissions", package, token)
    require(isinstance(receipt, dict) and set(receipt) == {"id", "productId", "sourceCommit", "artifactSha256", "artifactBytes", "status"} and
            isinstance(receipt["id"], str) and UUID.fullmatch(receipt["id"]) and
            receipt["productId"] == PRODUCT and receipt["sourceCommit"] == commit and
            receipt["artifactSha256"] == package["artifactSha256"] and
            type(receipt["artifactBytes"]) is int and receipt["artifactBytes"] == package["artifactBytes"] and
            receipt["status"] == "pending_artifact_verification")
    readback = transport("GET", origin + "/v1/forge/admissions/" + receipt["id"], None, token)
    require(readback == receipt)
    return receipt

def exchange_token(origin, assertion, transport):
    require(isinstance(assertion, str) and 0 < len(assertion) <= 32768)
    response = transport("POST", origin + "/v1/forge/token", {"assertion": assertion})
    require(isinstance(response, dict) and set(response) == {"access_token", "token_type"} and
            response["token_type"] == "Bearer" and isinstance(response["access_token"], str) and
            len(response["access_token"]) <= 8192 and TOKEN.fullmatch(response["access_token"]))
    return response["access_token"]

def verify_pending(pending, commit, package):
    require(isinstance(pending, dict) and set(pending) == {"id","productId","sourceCommit","artifactSha256","artifactBytes","status"} and
            isinstance(pending["id"], str) and UUID.fullmatch(pending["id"]) and pending["productId"] == PRODUCT and
            pending["sourceCommit"] == commit and pending["artifactSha256"] == package["artifactSha256"] and
            type(pending["artifactBytes"]) is int and pending["artifactBytes"] == package["artifactBytes"] and
            pending["status"] == "pending_artifact_verification")

def verify_quarantine(receipt, pending):
    require(isinstance(receipt, dict) and set(receipt) == {"id","admissionId","productId","sourceCommit","artifactSha256","artifactBytes","status"} and
            isinstance(receipt["id"], str) and UUID.fullmatch(receipt["id"]) and receipt["admissionId"] == pending["id"] and
            receipt["productId"] == pending["productId"] and receipt["sourceCommit"] == pending["sourceCommit"] and
            receipt["artifactSha256"] == pending["artifactSha256"] and type(receipt["artifactBytes"]) is int and
            receipt["artifactBytes"] == pending["artifactBytes"] and receipt["status"] == "quarantined_unscanned")
    return receipt

def quarantine(origin, commit, package, pending, path, fresh_assertion, transport, upload_transport):
    origin = validate_origin(origin)
    require(isinstance(commit, str) and SHA.fullmatch(commit) and valid_package(package))
    verify_pending(pending, commit, package)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as file:
            require(stat.S_ISREG(os.fstat(file.fileno()).st_mode))
            digest, count = hash_stream(file)
        require(digest == package["artifactSha256"] and count == package["artifactBytes"])
    except OSError:
        raise ValueError("forge_store_admission_denied") from None
    # Fresh short-lived access token, after hashing and before sending bytes.
    token = exchange_token(origin, fresh_assertion(), transport)
    root = origin + "/v1/forge/admissions/" + pending["id"]
    uploaded = None
    try:
        uploaded = upload_transport(root + "/artifact", pathlib.Path(path), count, token)
    except Exception:
        # A response may have been lost after durable commit. Never resend bytes.
        token = exchange_token(origin, fresh_assertion(), transport)
    else:
        verify_quarantine(uploaded, pending)
    try:
        readback = transport("GET", root + "/artifact-receipt", None, token)
    except Exception:
        if uploaded is None:
            raise ValueError("forge_store_admission_denied") from None
        token = exchange_token(origin, fresh_assertion(), transport)
        readback = transport("GET", root + "/artifact-receipt", None, token)
    verify_quarantine(readback, pending)
    require(uploaded is None or uploaded == readback)
    return readback

def request_review(origin, commit, package, pending, artifact, fresh_assertion, transport):
    origin = validate_origin(origin)
    require(isinstance(commit, str) and SHA.fullmatch(commit) and valid_package(package))
    verify_pending(pending, commit, package)
    verify_quarantine(artifact, pending)
    token = exchange_token(origin, fresh_assertion(), transport)
    url = origin + "/v1/forge/admissions/" + pending["id"] + "/review-request"
    result = transport("POST", url, {"artifactReceiptId":artifact["id"]}, token)
    require(isinstance(result, dict) and set(result) == {"id","admissionId","artifactReceiptId","productId","sourceCommit","artifactSha256","artifactBytes","status"} and
            isinstance(result["id"], str) and UUID.fullmatch(result["id"]) and result["admissionId"] == pending["id"] and
            result["artifactReceiptId"] == artifact["id"] and result["productId"] == PRODUCT and result["sourceCommit"] == commit and
            result["artifactSha256"] == package["artifactSha256"] and type(result["artifactBytes"]) is int and
            result["artifactBytes"] == package["artifactBytes"] and result["status"] == "requested_unreviewed")
    readback = transport("GET", url, None, token)
    require(readback == result)
    return result

def http_binary(url, path, length, bearer):
    parsed = urllib.parse.urlsplit(url)
    require(validate_origin(parsed.scheme + "://" + parsed.netloc) == parsed.scheme + "://" + parsed.netloc and
            re.fullmatch(r"/v1/forge/admissions/[a-f0-9-]{36}/artifact", parsed.path) and
            not parsed.query and not parsed.fragment and positive(length) and length <= MAX_BYTES and
            isinstance(bearer, str) and len(bearer) <= 8192 and TOKEN.fullmatch(bearer))
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(source.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_size == length and (info.st_mode & 0o077) == 0)
            req = urllib.request.Request(url, data=source, method="PUT", headers={
                "Accept":"application/json", "Authorization":"Bearer " + bearer,
                "Content-Type":"application/octet-stream", "Content-Length":str(length)})
            with urllib.request.build_opener(NoRedirect()).open(req, timeout=90) as response:
                require(response.status == 200 and response.geturl() == url and response.headers.get_content_type() == "application/json")
                raw = response.read(65537)
            require(len(raw) <= 65536)
            return json.loads(raw)
    except Exception:
        raise ValueError("forge_store_admission_denied") from None


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None
def http_json(method, url, body=None, bearer=None):
    parsed = urllib.parse.urlsplit(url)
    require(parsed.scheme == "https" and parsed.hostname and not parsed.username and not parsed.password)
    headers = {"Accept": "application/json"}
    if bearer is not None:
        require(isinstance(bearer, str) and 0 < len(bearer) <= 32768 and "\r" not in bearer and "\n" not in bearer)
        headers["Authorization"] = "Bearer " + bearer
    data = None
    if body is not None:
        data = json.dumps(body, separators=(",", ":")).encode()
        headers["Content-Type"] = "application/json"
    try:
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        with urllib.request.build_opener(NoRedirect()).open(req, timeout=20) as response:
            require(response.status == 200 and response.geturl() == url and
                    response.headers.get_content_type() == "application/json")
            raw = response.read(65537)
        require(len(raw) <= 65536)
        return json.loads(raw)
    except Exception:
        raise ValueError("forge_store_admission_denied") from None
def oidc_assertion(audience):
    require(isinstance(audience, str) and 10 <= len(audience) <= 256)
    base = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL", "")
    token = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
    parsed = urllib.parse.urlsplit(base)
    require(parsed.scheme == "https" and parsed.hostname and
            (parsed.hostname == "actions.githubusercontent.com" or parsed.hostname.endswith(".actions.githubusercontent.com")) and
            not parsed.username and not parsed.password and parsed.port is None and not parsed.fragment and
            "audience" not in dict(urllib.parse.parse_qsl(parsed.query)))
    url = base + ("&" if parsed.query else "?") + urllib.parse.urlencode({"audience": audience})
    response = http_json("GET", url, bearer=token)
    require(isinstance(response, dict) and isinstance(response.get("value"), str) and
            len(response["value"]) <= 32768 and TOKEN.fullmatch(response["value"]))
    return response["value"]
def gh_json(path):
    p = subprocess.run(["gh", "api", path], check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30)
    require(len(p.stdout) <= 2097152)
    return json.loads(p.stdout)
def number(value):
    require(isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,19}", value))
    return int(value)
def main():
    require(os.environ.get("GITHUB_REPOSITORY") == REPO and os.environ.get("GITHUB_REF") == "refs/heads/main" and
            os.environ.get("GITHUB_REF_PROTECTED") == "true" and os.environ.get("FORGE_STORE_ADMISSION_ENABLED") == "true")
    commit = os.environ.get("GITHUB_SHA", "")
    origin = validate_origin(os.environ.get("FORGE_STORE_API_ORIGIN", ""))
    run_id = number(os.environ.get("FORGE_STORE_BUILD_RUN_ID"))
    workflow_id = number(os.environ.get("FORGE_STORE_BUILD_WORKFLOW_ID"))
    artifact_name = os.environ.get("FORGE_STORE_ARTIFACT_NAME", "")
    require(re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", artifact_name))
    run = gh_json(f"repos/{REPO}/actions/runs/{run_id}")
    validate_run(run, run_id, workflow_id, commit)
    artifacts = gh_json(f"repos/{REPO}/actions/runs/{run_id}/artifacts?" + urllib.parse.urlencode({"name": artifact_name, "per_page": 100}))
    artifact = choose_artifact(artifacts, artifact_name, run_id, commit)
    with tempfile.TemporaryDirectory(prefix="forge-store-") as temp:
        path = pathlib.Path(temp) / "artifact.zip"
        with path.open("xb") as out:
            subprocess.run(["gh", "api", f"repos/{REPO}/actions/artifacts/{artifact['id']}/zip"], check=True,
                           stdout=out, stderr=subprocess.DEVNULL, timeout=300)
        require(path.stat().st_size <= MAX_BYTES)
        upload_enabled = os.environ.get("FORGE_STORE_BINARY_UPLOAD_ENABLED", "") == "true"
        package_path = pathlib.Path(temp) / "private-package.bin"
        package = measure_package(path, artifact["digest"], os.environ.get("FORGE_STORE_PACKAGE_FILE", ""),
                                  destination=package_path if upload_enabled else None)
        fresh = lambda: oidc_assertion(os.environ.get("FORGE_STORE_OIDC_AUDIENCE", ""))
        pending = admit(origin, commit, package, fresh(), http_json)
        receipt = pending
        review_enabled = os.environ.get("FORGE_STORE_REVIEW_REQUEST_ENABLED", "") == "true"
        require(not review_enabled or upload_enabled)
        if upload_enabled:
            receipt = quarantine(origin, commit, package, pending, package_path, fresh, http_json, http_binary)
            if review_enabled:
                receipt = request_review(origin, commit, package, pending, receipt, fresh, http_json)
    proof = hashlib.sha256(json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    if review_enabled:
        print("FORGE_STORE_REVIEW_REQUEST_VERIFIED receipt_sha256=" + proof)
        print("REQUESTED_UNREVIEWED_ONLY; no approval, signing or release.")
    elif upload_enabled:
        print("FORGE_STORE_QUARANTINE_RECEIPT_VERIFIED receipt_sha256=" + proof)
        print("QUARANTINED_UNSCANNED_ONLY; no review, signing or release.")
    else:
        print("FORGE_STORE_PENDING_RECEIPT_VERIFIED receipt_sha256=" + proof)
        print("PENDING_ARTIFACT_VERIFICATION_ONLY; no upload, review, signing or release.")
if __name__ == "__main__":
    try:
        main()
    except Exception:
        print("FORGE_STORE_ADMISSION_DENIED", file=sys.stderr)
        sys.exit(1)
