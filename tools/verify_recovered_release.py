#!/usr/bin/env python3
"""Fail-closed verifier for recovered MUSITU Foundry/FORGE release archives.

This tool never treats a filename as authority. It verifies the exact SHA-256,
optionally verifies expected size, checks ZIP structural safety/CRC, and only
extracts after all gates pass.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any


CHUNK = 8 * 1024 * 1024


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(CHUNK)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def is_unsafe_member(name: str) -> bool:
    normalized = name.replace("\\", "/")
    if normalized.startswith("/"):
        return True
    parts = [p for p in normalized.split("/") if p not in ("", ".")]
    return any(p == ".." for p in parts)


def zip_mode(info: zipfile.ZipInfo) -> int:
    return (info.external_attr >> 16) & 0xFFFF


def inspect_zip(path: Path) -> dict[str, Any]:
    with zipfile.ZipFile(path, "r") as zf:
        infos = zf.infolist()
        names = [i.filename for i in infos]
        duplicates = sorted({n for n in names if names.count(n) > 1})
        unsafe_paths = sorted(i.filename for i in infos if is_unsafe_member(i.filename))
        symlinks = []
        for info in infos:
            mode = zip_mode(info)
            if mode and stat.S_ISLNK(mode):
                symlinks.append(info.filename)
        bad_crc_member = zf.testzip()
        return {
            "members": len(infos),
            "duplicates": duplicates,
            "unsafe_paths": unsafe_paths,
            "symlinks": sorted(symlinks),
            "crc_valid": bad_crc_member is None,
            "bad_crc_member": bad_crc_member,
        }


def safe_extract(path: Path, destination: Path) -> None:
    destination = destination.resolve()
    destination.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "r") as zf:
        for info in zf.infolist():
            target = (destination / info.filename).resolve()
            if destination not in target.parents and target != destination:
                raise RuntimeError(f"unsafe extraction target: {info.filename}")
        zf.extractall(destination)


def load_target(config: Path, target: str) -> tuple[str, int | None, str | None]:
    data = json.loads(config.read_text(encoding="utf-8"))
    item = data["targets"][target]
    return item["sha256"], item.get("size_bytes"), item.get("filename")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("artifact", type=Path)
    parser.add_argument("--expected-sha256")
    parser.add_argument("--expected-size", type=int)
    parser.add_argument("--target", help="Target key in config/recovery_targets.json")
    parser.add_argument(
        "--config",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "config" / "recovery_targets.json",
    )
    parser.add_argument("--extract-to", type=Path)
    args = parser.parse_args()

    expected_sha = args.expected_sha256
    expected_size = args.expected_size
    expected_name = None

    if args.target:
        cfg_sha, cfg_size, cfg_name = load_target(args.config, args.target)
        if expected_sha and expected_sha.lower() != cfg_sha.lower():
            raise SystemExit("conflicting expected SHA-256 values")
        expected_sha = cfg_sha
        if expected_size is not None and cfg_size is not None and expected_size != cfg_size:
            raise SystemExit("conflicting expected size values")
        if expected_size is None:
            expected_size = cfg_size
        expected_name = cfg_name

    if not expected_sha:
        raise SystemExit("expected SHA-256 is required via --expected-sha256 or --target")

    artifact = args.artifact.resolve()
    if not artifact.is_file():
        raise SystemExit(f"artifact not found: {artifact}")

    observed_size = artifact.stat().st_size
    observed_sha = sha256_file(artifact)
    sha_ok = observed_sha.lower() == expected_sha.lower()
    size_ok = expected_size is None or observed_size == expected_size

    report: dict[str, Any] = {
        "artifact": str(artifact),
        "expected_filename": expected_name,
        "observed_size_bytes": observed_size,
        "expected_size_bytes": expected_size,
        "size_match": size_ok,
        "observed_sha256": observed_sha,
        "expected_sha256": expected_sha.lower(),
        "sha256_match": sha_ok,
        "zip": None,
        "extract_performed": False,
        "passed": False,
    }

    if not sha_ok or not size_ok:
        print(json.dumps(report, indent=2, sort_keys=True))
        return 2

    try:
        zip_report = inspect_zip(artifact)
    except zipfile.BadZipFile as exc:
        report["zip"] = {"valid": False, "error": str(exc)}
        print(json.dumps(report, indent=2, sort_keys=True))
        return 3

    report["zip"] = zip_report
    structural_ok = (
        not zip_report["duplicates"]
        and not zip_report["unsafe_paths"]
        and not zip_report["symlinks"]
        and zip_report["crc_valid"]
    )
    if not structural_ok:
        print(json.dumps(report, indent=2, sort_keys=True))
        return 4

    if args.extract_to:
        safe_extract(artifact, args.extract_to)
        report["extract_performed"] = True
        report["extract_to"] = str(args.extract_to.resolve())

    report["passed"] = True
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
