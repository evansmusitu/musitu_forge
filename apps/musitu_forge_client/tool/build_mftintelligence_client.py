#!/usr/bin/env python3
"""Build a FORGE client explicitly bound to the canonical FORGE service origin.

The MUSITU product domain family is mftintelligence.com. FORGE uses the dedicated
service origin https://forge.mftintelligence.com so its API route does not
silently collide with other MUSITU services on the same domain family.

This helper accepts only public verification authority inputs. It never creates,
loads or accepts production signing private keys, publisher identities or API
session credentials.
"""

from __future__ import annotations

import argparse
import base64
import os
import shutil
import subprocess
import sys
from pathlib import Path

CANONICAL_DOMAIN_FAMILY = "mftintelligence.com"
CANONICAL_BASE_URL = "https://forge.mftintelligence.com"
REQUIRED_PUBLIC_ENV = (
    "FORGE_ASSIGNMENT_KEY_ID",
    "FORGE_ASSIGNMENT_PUBLIC_KEY_B64",
    "FORGE_RECEIPT_KEY_ID",
    "FORGE_RECEIPT_PUBLIC_KEY_B64",
)

TARGET_COMMANDS = {
    "web": ("build", "web", "--release"),
    "android-debug": ("build", "apk", "--debug"),
    "linux-debug": ("build", "linux", "--debug"),
    "windows-debug": ("build", "windows", "--debug"),
    "macos-debug": ("build", "macos", "--debug"),
    "ios-simulator": ("build", "ios", "--simulator", "--debug"),
}


def require_public_authority_environment() -> dict[str, str]:
    values: dict[str, str] = {}
    for name in REQUIRED_PUBLIC_ENV:
        value = os.environ.get(name, "").strip()
        if not value:
            raise SystemExit(f"missing required public authority variable: {name}")
        values[name] = value

    for name in ("FORGE_ASSIGNMENT_PUBLIC_KEY_B64", "FORGE_RECEIPT_PUBLIC_KEY_B64"):
        try:
            decoded = base64.b64decode(values[name], validate=True)
        except Exception as exc:
            raise SystemExit(f"invalid base64 public key: {name}") from exc
        if len(decoded) != 32:
            raise SystemExit(f"Ed25519 public key must decode to 32 bytes: {name}")

    return values


def dart_defines(authority: dict[str, str]) -> list[str]:
    defines = [f"--dart-define=FORGE_API_BASE_URL={CANONICAL_BASE_URL}"]
    defines.extend(f"--dart-define={name}={authority[name]}" for name in REQUIRED_PUBLIC_ENV)
    return defines


def run(command: list[str], *, cwd: Path) -> None:
    print("+", " ".join(command), flush=True)
    subprocess.run(command, cwd=cwd, check=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True, choices=sorted(TARGET_COMMANDS))
    args = parser.parse_args()

    flutter = shutil.which("flutter") or shutil.which("flutter.bat")
    if flutter is None:
        raise SystemExit("Flutter executable not found")

    authority = require_public_authority_environment()
    root = Path(__file__).resolve().parents[1]

    run([flutter, "pub", "get"], cwd=root)
    command = [flutter, *TARGET_COMMANDS[args.target], *dart_defines(authority)]
    run(command, cwd=root)

    print(
        "MFTINTELLIGENCE_FORGE_DOMAIN_BOUND_BUILD_COMPLETE "
        f"target={args.target} domain_family={CANONICAL_DOMAIN_FAMILY} "
        f"base_url={CANONICAL_BASE_URL}",
        flush=True,
    )
    print(
        "CLAIM_BOUNDARY build_completed_only; "
        "deployment/signing/production_authorization_not_inferred",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
