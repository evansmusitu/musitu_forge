#!/usr/bin/env python3
"""Clean-room exact-runtime backend qualification for MUSITU FORGE (CI edition).

Runs as root on a GitHub-hosted ubuntu-24.04 runner after handoff/bootstrap.py
has restored and verified the draft-release handoff. It:

1. re-verifies the 1828 -> 0456 -> 2051 authority chain with each level's own
   verifier and rebuilds the V9 product with the supplied overlay tool;
2. extracts the attached CPython 3.12.13 / glibc 2.39 runtime, verifies every
   rootfs manifest entry and installs the verified glibc 2.39 closure;
3. runs the V9 core suite, the V9 CLI audits, real OCR and every custody-server
   test module inside a network-isolated bubblewrap sandbox on that rootfs;
4. proves the rebuilt V9 tree and the checked-out application were not mutated.

It never contacts providers, never writes into the restored inputs and grants no
production authority. Receipts and raw logs are written to --out.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

LINEAGE = (
    ("1828", "MUSITU_FOUNDRY_FORGE_WHOLE_PRODUCT_CONTINUATION_HANDOFF_20260913_1828_AUTHORITATIVE.zip",
     530488854, "a6a6ba07c4f482775ce4c022e266376f4aa4db4809d53fec8d2de1e8ee22ce18"),
    ("0456", "MUSITU_FOUNDRY_FORGE_WHOLE_PRODUCT_CONTINUATION_HANDOFF_20260913_0456_AUTHORITATIVE.zip",
     530444942, "6f11ae4bbbc38e9bda2338294377a015c8f41d3a246a34b8a4f29364f65be852"),
    ("2051", "MUSITU_FOUNDRY_FORGE_WHOLE_PRODUCT_CONTINUATION_HANDOFF_20260912_2051_AUTHORITATIVE.zip",
     530434162, "bbcd720b6194a7d512750bcba3b9d25b042328268a9cc1bf7337c14e9ba687e7"),
)
D10_ZIP = "PRODUCT_BYTES/MUSITU_FOUNDRY_FORGE_D10_IMMUTABLE_BASELINE.zip"
V9_ZIP = "PRODUCT_BYTES/MUSITU_FOUNDRY_FORGE_V9_DETERMINISTIC_OVERLAY_20260912.zip"
V9_OVERLAY_SHA = "a1ea53c7d4cf3bdc03352b19a1c5bc23f32c9b9276b30014c13a14d84038a195"
V9_TREE_SHA = "2f636e5c7feab29216fabbdc18978e8a6d30bc1e3def3ec89a7938b60bfa68f1"
V9_TREE_ENTRIES = 5277
RUNTIME_ZIP = "foundry-forge-exact-target-runtime-ubuntu2404-cpython31213-v4.zip"
RUNTIME_TGZ = "foundry-forge-exact-target-runtime-ubuntu2404-cpython31213-v4.tgz"
RUNTIME_TGZ_SHA = "5d3695da0862fb67f10bf03829f621f158c9f7c25b7f1a6015a83cc057bcdb50"
ROOTFS_MANIFEST_SHA = "1a2af84d4242bce23ec44606d0adf928a1d3990c9d236a453988c7ea5f99a4fa"
CLOSURE_ZIP = "foundry-forge-glibc239-manylinux-compatibility-closure.zip"
PY = "/opt/hostedtoolcache/Python/3.12.13/x64/bin/python3"
TESS = "/opt/musitu/tesseract-5.5.3"
TESSERACT_SHA = "6ad0afbf020337487c0d103421e430f5e22ed8eefc0eb7420af002a850d1a1e8"
CLI_COMMANDS = (
    "version", "self-check", "operation-audit", "real-data-audit", "real-data-status",
    "continual-audit", "continual-status", "forge-mastery-status", "status",
)
HISTORICAL_111 = (
    "test_fault_http_json_duplicate_keys", "test_fault_http_json_nesting_policy",
    "test_fault_http_json_transport_policy", "test_fault_http_parser_error_policy",
    "test_http_authority_form", "test_http_error_connection_policy", "test_http_expectation_policy",
    "test_http_get_query_policy", "test_http_json_float_overflow", "test_http_json_nesting_policy",
    "test_http_json_policy", "test_http_json_unicode_policy", "test_http_method_policy",
    "test_http_parser_error_policy", "test_http_query_cardinality", "test_http_query_encoding_policy",
    "test_http_query_resource_bounds", "test_http_request_framing",
    "test_http_security_header_cardinality", "test_http_server_resource_bounds",
    "test_http_state_change_query_policy", "test_http_target_canonicalization",
    "test_session_revocation", "test_v3_health_contract",
)
REGRESSION_SCRIPT = "test_qualified_core_upload_http_regression"
BASE_ENV = {
    "PATH": "/opt/hostedtoolcache/Python/3.12.13/x64/bin:/usr/bin:/bin",
    "HOME": "/tmp",
    "LANG": "C.UTF-8",
    "PYTHONNOUSERSITE": "1",
    "PYTHONDONTWRITEBYTECODE": "1",
    "PYTHONSAFEPATH": "1",
    "OPENBLAS_NUM_THREADS": "1",
    "OMP_NUM_THREADS": "1",
    "MKL_NUM_THREADS": "1",
    "NUMEXPR_NUM_THREADS": "1",
}


class QualificationError(RuntimeError):
    pass


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def require(condition: bool, code: str) -> None:
    if not condition:
        raise QualificationError(code)


def sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def safe_extract_zip(path: Path, dest: Path) -> None:
    with zipfile.ZipFile(path) as z:
        for info in z.infolist():
            p = PurePosixPath(info.filename)
            require(not p.is_absolute() and ".." not in p.parts and "\\" not in info.filename,
                    "unsafe_zip_member:" + info.filename)
            require(not stat.S_ISLNK(info.external_attr >> 16), "zip_symlink_rejected:" + info.filename)
        require(z.testzip() is None, "zip_crc_failed:" + path.name)
        dest.mkdir(parents=True)
        z.extractall(dest)


def verify_lineage(restored: Path, work: Path, receipt: dict) -> tuple[Path, Path]:
    current = restored / "authority"
    levels = []
    previous_extract = None
    for label, name, size, digest in LINEAGE:
        archive = current / "BASELINE" / name
        require(archive.is_file() and archive.stat().st_size == size and sha(archive) == digest,
                f"lineage_{label}_archive_mismatch")
        target = work / f"a{label}"
        safe_extract_zip(archive, target)
        verifier = subprocess.run([sys.executable, "VERIFY_HANDOFF.py"], cwd=target,
                                  capture_output=True, text=True)
        out = verifier.stdout.strip()
        passed = verifier.returncode == 0 and (out.startswith("PASS") or '"status": "PASS"' in out)
        levels.append({"level": label, "archive_sha256": digest, "size_bytes": size,
                       "verifier_rc": verifier.returncode, "verifier_first_line": out.splitlines()[0] if out else "",
                       "verdict": "PASS" if passed else "FAIL"})
        require(passed, f"lineage_{label}_verifier_failed")
        if previous_extract is not None:
            shutil.rmtree(previous_extract)
        previous_extract = target
        current = target
    receipt["lineage"] = levels
    apply_tool = current / "TOOLS" / "APPLY_V9_OVERLAY.py"
    output = work / "v9"
    proc = subprocess.run([sys.executable, str(apply_tool), "--baseline", str(current / D10_ZIP),
                           "--overlay", str(current / V9_ZIP), "--output-dir", str(output),
                           "--expected-overlay-sha256", V9_OVERLAY_SHA], capture_output=True, text=True)
    require(proc.returncode == 0, "v9_overlay_apply_failed:" + proc.stderr[-400:])
    applied = json.loads(proc.stdout)
    receipt["v9_apply"] = applied
    require(applied.get("status") == "PASS" and applied.get("target_tree_sha256") == V9_TREE_SHA
            and applied.get("target_tree_entry_count") == V9_TREE_ENTRIES, "v9_tree_identity_mismatch")
    return Path(applied["root"]), apply_tool


def load_canonical_tree(apply_tool: Path):
    spec = importlib.util.spec_from_file_location("forge_apply_v9_overlay", apply_tool)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module.canonical_tree


def prepare_rootfs(assets: Path, work: Path, receipt: dict) -> Path:
    staging = work / "runtime-zip"
    safe_extract_zip(assets / RUNTIME_ZIP, staging)
    tgz = staging / RUNTIME_TGZ
    require(sha(tgz) == RUNTIME_TGZ_SHA, "runtime_tgz_sha256_mismatch")
    manifest_path = staging / "runtime-evidence" / "RUNTIME_ROOTFS_MANIFEST.json"
    require(sha(manifest_path) == ROOTFS_MANIFEST_SHA, "rootfs_manifest_sha256_mismatch")
    with tarfile.open(tgz, "r:gz") as archive:
        for member in archive.getmembers():
            p = PurePosixPath(member.name)
            require(not p.is_absolute() and ".." not in p.parts, "unsafe_runtime_member:" + member.name)
            require(member.isfile() or member.isdir() or member.issym() or member.islnk(),
                    "unsupported_runtime_member:" + member.name)
            if member.issym():
                require(not member.linkname.startswith("/"), "absolute_runtime_symlink:" + member.name)
    rootfs = work / "rootfs"
    rootfs.mkdir()
    subprocess.run(["tar", "-xzf", str(tgz), "-C", str(rootfs), "--numeric-owner"], check=True)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    mismatched, unverified_links = [], []
    for entry in manifest["files"]:
        path = rootfs / entry["path"]
        if entry.get("type") == "symlink":
            target = next((entry[k] for k in ("target", "link_target", "linkname", "symlink_target") if k in entry), None)
            if target is None:
                unverified_links.append(entry["path"])
            elif not path.is_symlink() or os.readlink(path) != target:
                mismatched.append(entry["path"])
            continue
        if (path.is_symlink() or not path.is_file() or path.stat().st_size != entry["bytes"]
                or sha(path) != entry["sha256"] or oct(stat.S_IMODE(path.stat().st_mode)) != entry["mode"]):
            mismatched.append(entry["path"])
    receipt["rootfs"] = {"manifest_entries": len(manifest["files"]), "mismatched": mismatched[:50],
                         "mismatched_count": len(mismatched), "symlinks_without_recorded_target": unverified_links,
                         "tgz_sha256": RUNTIME_TGZ_SHA, "manifest_sha256": ROOTFS_MANIFEST_SHA}
    require(not mismatched, "rootfs_manifest_mismatch")
    closure = work / "closure"
    safe_extract_zip(assets / CLOSURE_ZIP, closure)
    evidence = json.loads((closure / "evidence" / "GLIBC239_COMPATIBILITY_CLOSURE.json").read_text())
    libdir = rootfs / "lib" / "x86_64-linux-gnu"
    require(not (rootfs / "lib").is_symlink(), "rootfs_lib_is_symlink_unexpected")
    installed = []
    for component in evidence["components"]:
        source = closure / "closure" / "lib" / "x86_64-linux-gnu" / component["soname"]
        require(source.stat().st_size == component["bytes"] and sha(source) == component["sha256"],
                "closure_component_mismatch:" + component["soname"])
        destination = libdir / component["soname"]
        if destination.exists() or destination.is_symlink():
            require(destination.is_file() and sha(destination) == component["sha256"],
                    "closure_component_conflict:" + component["soname"])
            installed.append({"soname": component["soname"], "action": "already_present_identical"})
        else:
            shutil.copyfile(source, destination)
            os.chmod(destination, 0o644)
            installed.append({"soname": component["soname"], "action": "installed", "sha256": component["sha256"]})
    receipt["glibc239_closure"] = installed
    tesseract = rootfs / TESS.lstrip("/") / "bin" / "tesseract"
    require(tesseract.is_file() and sha(tesseract) == TESSERACT_SHA, "tesseract_binary_sha256_mismatch")
    for mount_point in ("dev", "proc", "tmp", "opt/forge/v9core", "opt/forge/app", "opt/forge/out"):
        (rootfs / mount_point).mkdir(parents=True, exist_ok=True)
    return rootfs


def sandbox(rootfs: Path, binds: list[tuple[str, Path, str]], env: dict[str, str], cwd: str, argv: list[str]) -> list[str]:
    cmd = ["bwrap", "--ro-bind", str(rootfs), "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp"]
    for kind, source, target in binds:
        cmd += [kind, str(source), target]
    cmd += ["--unshare-net", "--unshare-pid", "--die-with-parent", "--clearenv"]
    for key, value in env.items():
        cmd += ["--setenv", key, value]
    return cmd + ["--chdir", cwd, *argv]


def run_logged(out: Path, name: str, cmd: list[str], timeout: int = 1800) -> dict:
    started, t0 = now(), time.time()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        rc, stdout, stderr = proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        decode = lambda v: v.decode("utf-8", "replace") if isinstance(v, bytes) else (v or "")
        rc, stdout, stderr = 124, decode(exc.stdout), decode(exc.stderr) + "\nTIMEOUT"
    log = out / "logs" / f"{name}.log"
    log.write_text(f"$ {json.dumps(cmd)}\n--- stdout\n{stdout}\n--- stderr\n{stderr}\n", encoding="utf-8")
    return {"name": name, "rc": rc, "start_utc": started, "seconds": round(time.time() - t0, 3),
            "log": log.relative_to(out).as_posix(), "log_sha256": sha(log), "stdout": stdout, "stderr": stderr}


def parse_unittest(text: str) -> dict:
    ran = re.findall(r"^Ran (\d+) tests? in", text, re.M)
    outcome = list(re.finditer(r"^(OK|FAILED)(?: \(([^)]*)\))?\s*$", text, re.M))
    counts = {"failures": 0, "errors": 0, "skipped": 0, "expected_failures": 0, "unexpected_successes": 0}
    if outcome:
        for part in (outcome[-1].group(2) or "").split(","):
            key, _, value = part.strip().partition("=")
            key = key.replace(" ", "_")
            if key in counts and value.isdigit():
                counts[key] = int(value)
    failed_ids = sorted(set(f"{m.group(1)} {m.group(3)}.{m.group(2)}"
                            for m in re.finditer(r"^(FAIL|ERROR): (\S+) \((\S+)\)", text, re.M)))
    result = {"ran": int(ran[-1]) if ran else None, **counts,
              "ok": bool(outcome) and outcome[-1].group(1) == "OK", "failed_test_ids": failed_ids}
    if result["ran"] is not None:
        result["passed"] = result["ran"] - result["failures"] - result["errors"] - result["skipped"]
    return result


def summarize(rows: list[dict]) -> dict:
    total = {"ran": 0, "passed": 0, "failures": 0, "errors": 0, "skipped": 0}
    for row in rows:
        for key in total:
            total[key] += int(row.get(key) or 0)
    total["modules"] = len(rows)
    total["modules_ok"] = sum(1 for row in rows if row.get("ok"))
    return total


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--restored", type=Path, required=True)
    parser.add_argument("--app", type=Path, required=True, help="checked-out repository root containing apps/")
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("run as root so bubblewrap needs no unprivileged user namespaces")
    work, out, app = args.work.resolve(), args.out.resolve(), args.app.resolve()
    work.mkdir(parents=True)
    (out / "logs").mkdir(parents=True)
    receipt: dict = {"schema": "musitu.forge.evidence.ci_exact_runtime_backend_qualification.v1",
                     "started_utc": now(), "runner": {"uname": " ".join(os.uname()),
                                                       "github_run_id": os.environ.get("GITHUB_RUN_ID", ""),
                                                       "github_sha": os.environ.get("GITHUB_SHA", "")},
                     "truth_boundary": {"production_authorized": False, "commercial_candidate_sealed": False,
                                        "superiority_certified": False, "live_evidence": False}}
    verdict = "FAIL"
    try:
        v9_root, apply_tool = verify_lineage(args.restored.resolve(), work, receipt)
        canonical_tree = load_canonical_tree(apply_tool)
        rootfs = prepare_rootfs(args.restored.resolve() / "assets", work, receipt)
        runtime_out = out / "runtime-out"
        runtime_out.mkdir()

        v9_copy = work / "v9-writable" / v9_root.name
        shutil.copytree(v9_root, v9_copy, symlinks=True)
        before = canonical_tree(v9_copy)
        require(before == (V9_TREE_SHA, V9_TREE_ENTRIES), "v9_writable_copy_tree_mismatch")
        v9_env = {**BASE_ENV, "PYTHONPATH": "/opt/forge/v9core/vendor/python:/opt/forge/v9core"}
        v9_rw = [("--bind", v9_copy, "/opt/forge/v9core"), ("--bind", runtime_out, "/opt/forge/out")]
        v9_ro = [("--ro-bind", v9_root, "/opt/forge/v9core"), ("--bind", runtime_out, "/opt/forge/out")]

        probe = run_logged(out, "runtime_probe", sandbox(rootfs, v9_ro, v9_env, "/opt/forge/v9core", [
            PY, "-S", "-c",
            "import json,platform,socket,sys\n"
            "s=socket.socket(); s.settimeout(3)\n"
            "try:\n s.connect(('1.1.1.1',443)); net='REACHABLE'\n"
            "except OSError as e:\n net='UNREACHABLE:'+type(e).__name__\n"
            "print(json.dumps({'python':platform.python_version(),'libc':platform.libc_ver(),"
            "'machine':platform.machine(),'network':net}))"]))
        probe_json = json.loads(probe["stdout"].strip().splitlines()[-1])
        receipt["runtime_probe"] = probe_json
        require(probe_json["python"] == "3.12.13" and list(probe_json["libc"]) == ["glibc", "2.39"]
                and probe_json["machine"] == "x86_64" and probe_json["network"].startswith("UNREACHABLE"),
                "runtime_probe_identity_or_isolation_failed")

        discover = run_logged(out, "v9_discover", sandbox(rootfs, v9_rw, v9_env, "/opt/forge/v9core", [
            PY, "-S", "-m", "unittest", "discover", "-s", "core/tests", "-p", "test_*.py", "-v"]))
        receipt["v9_discover"] = {**parse_unittest(discover["stderr"]), "log": discover["log"],
                                  "log_sha256": discover["log_sha256"], "rc": discover["rc"]}
        modules = []
        for test_file in sorted((v9_copy / "core" / "tests").glob("test_*.py")):
            row = run_logged(out, f"v9_module_{test_file.stem}", sandbox(rootfs, v9_rw, v9_env, "/opt/forge/v9core", [
                PY, "-S", "-m", "unittest", "-v", f"core.tests.{test_file.stem}"]))
            modules.append({"module": test_file.stem, "rc": row["rc"], "log": row["log"],
                            "log_sha256": row["log_sha256"], **parse_unittest(row["stderr"])})
        receipt["v9_modules"] = modules
        receipt["v9_modules_total"] = summarize(modules)
        after = canonical_tree(v9_copy)
        receipt["v9_writable_copy_tree_after"] = {"sha256": after[0], "entries": after[1],
                                                  "unchanged": after == (V9_TREE_SHA, V9_TREE_ENTRIES)}

        cli = []
        for command in CLI_COMMANDS:
            row = run_logged(out, f"v9_cli_{command}", sandbox(rootfs, v9_ro, v9_env, "/opt/forge/v9core", [
                PY, "-S", "-m", "core.foundry_certification", command]))
            cli.append({"command": command, "rc": row["rc"], "log": row["log"], "log_sha256": row["log_sha256"]})
        receipt["v9_cli"] = cli

        ocr_env = {**v9_env, "PATH": f"{TESS}/bin:{BASE_ENV['PATH']}", "LD_LIBRARY_PATH": f"{TESS}/lib",
                   "TESSDATA_PREFIX": f"{TESS}/share/tessdata"}
        ocr = run_logged(out, "v9_real_ocr", sandbox(rootfs, v9_ro, ocr_env, "/opt/forge/v9core", [
            PY, "-S", "scripts/run_v9_target_qualification.py", "--output",
            "/opt/forge/out/V9_TARGET_RUNTIME_QUALIFICATION.json"]))
        ocr_result = runtime_out / "V9_TARGET_RUNTIME_QUALIFICATION.json"
        ocr_json = json.loads(ocr_result.read_text()) if ocr_result.is_file() else {}
        receipt["v9_real_ocr"] = {"rc": ocr["rc"], "status": ocr_json.get("status"), "errors": ocr_json.get("errors"),
                                  "observed_text": ((ocr_json.get("ocr") or {}).get("observed_indexable_text")),
                                  "log": ocr["log"], "log_sha256": ocr["log_sha256"]}

        (app / "core").mkdir(exist_ok=True)
        custody_env = {**BASE_ENV, "PYTHONPATH": "/opt/forge/app:/opt/forge/v9core:/opt/forge/v9core/vendor/python"}
        custody_binds = [("--ro-bind", app, "/opt/forge/app"), ("--ro-bind", v9_root / "core", "/opt/forge/app/core"),
                         ("--ro-bind", v9_root, "/opt/forge/v9core"), ("--bind", runtime_out, "/opt/forge/out")]
        custody = []
        server_dir = app / "apps" / "musitu_forge_custody_server"
        for test_file in sorted(server_dir.glob("test_*.py")):
            if test_file.stem == REGRESSION_SCRIPT:
                continue
            row = run_logged(out, f"custody_{test_file.stem}", sandbox(rootfs, custody_binds, custody_env, "/opt/forge/app", [
                PY, "-m", "unittest", "-v", f"apps.musitu_forge_custody_server.{test_file.stem}"]))
            custody.append({"module": test_file.stem, "rc": row["rc"], "log": row["log"],
                            "log_sha256": row["log_sha256"], **parse_unittest(row["stderr"])})
        receipt["custody_modules"] = custody
        receipt["custody_total"] = summarize(custody)
        receipt["historical_111_subset"] = summarize([row for row in custody if row["module"] in HISTORICAL_111])
        regression = run_logged(out, "custody_regression_script", sandbox(rootfs, custody_binds, custody_env, "/opt/forge/app", [
            PY, "-m", f"apps.musitu_forge_custody_server.{REGRESSION_SCRIPT}"]))
        receipt["custody_regression_script"] = {
            "rc": regression["rc"], "log": regression["log"], "log_sha256": regression["log_sha256"],
            "pass_marker": "QUALIFIED_CORE_UPLOAD_HTTP_REGRESSION_PASS" in regression["stdout"]}

        pristine = canonical_tree(v9_root)
        receipt["v9_pristine_tree_after"] = {"sha256": pristine[0], "entries": pristine[1],
                                             "unchanged": pristine == (V9_TREE_SHA, V9_TREE_ENTRIES)}
        gates = {
            "lineage": all(level["verdict"] == "PASS" for level in receipt["lineage"]),
            "rootfs_manifest": receipt["rootfs"]["mismatched_count"] == 0,
            "v9_discover_ok": receipt["v9_discover"]["ok"],
            "v9_all_modules_ok": receipt["v9_modules_total"]["modules_ok"] == len(modules),
            "v9_cli_all_rc0": all(row["rc"] == 0 for row in cli),
            "v9_real_ocr_pass": receipt["v9_real_ocr"]["status"] == "PASS",
            "custody_all_modules_ok": receipt["custody_total"]["modules_ok"] == len(custody),
            "historical_111_subset_ok": receipt["historical_111_subset"]["ran"] == 111
            and receipt["historical_111_subset"]["modules_ok"] == len(HISTORICAL_111),
            "custody_regression_script_ok": regression["rc"] == 0 and receipt["custody_regression_script"]["pass_marker"],
            "v9_trees_unchanged": receipt["v9_pristine_tree_after"]["unchanged"]
            and receipt["v9_writable_copy_tree_after"]["unchanged"],
        }
        receipt["gates"] = gates
        verdict = "PASS" if all(gates.values()) else "FAIL"
    except QualificationError as exc:
        receipt["error"] = str(exc)
    receipt["verdict"] = verdict
    receipt["finished_utc"] = now()
    (out / "SUMMARY.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"verdict": verdict, "error": receipt.get("error"), "gates": receipt.get("gates"),
                      "v9_discover": {k: receipt.get("v9_discover", {}).get(k) for k in ("ran", "passed", "failures", "errors", "skipped")},
                      "custody_total": receipt.get("custody_total"), "historical_111_subset": receipt.get("historical_111_subset"),
                      "v9_cli": [(row["command"], row["rc"]) for row in receipt.get("v9_cli", [])],
                      "ocr": receipt.get("v9_real_ocr", {}).get("observed_text")}, indent=2))
    return 0 if verdict == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
