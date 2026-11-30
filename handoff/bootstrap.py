#!/usr/bin/env python3
"""Repository-only recovery of the pinned Forge handoff. Requires Python 3.12+, git and authenticated gh. No Drive credentials."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = json.loads((ROOT / "handoff" / "ASSETS.json").read_text())

def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def verify_file(path, size, sha):
    if not path.is_file() or path.stat().st_size != size or digest(path) != sha:
        raise RuntimeError("File integrity mismatch: " + path.name)

def gh_json(endpoint):
    return json.loads(subprocess.check_output(["gh", "api", endpoint]))

def safe_name(name):
    p = PurePosixPath(name)
    if p.is_absolute() or ".." in p.parts or "\\" in name:
        raise RuntimeError("Unsafe archive path")
    return p

def safe_zip(path, target):
    with zipfile.ZipFile(path) as z:
        for i in z.infolist():
            safe_name(i.filename)
            if stat.S_ISLNK(i.external_attr >> 16):
                raise RuntimeError("Unexpected symbolic link in outer ZIP")
        if z.testzip() is not None:
            raise RuntimeError("ZIP CRC check failed")
        z.extractall(target)

def safe_tar(path, target):
    with tarfile.open(path, "r:gz") as t:
        for member in t.getmembers():
            safe_name(member.name)
            if not (member.isfile() or member.isdir() or member.issym() or member.islnk()):
                raise RuntimeError("Unsupported archive member type")
        t.extractall(target, filter="data")

def verify_tree(path, tree):
    env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    with tempfile.TemporaryDirectory(prefix="forge-tree-") as tmp:
        subprocess.run(["git", "init", "--quiet", tmp], env=env, check=True)
        base = ["git", "--git-dir", str(Path(tmp)/".git"), "--work-tree", str(path),
                "-c", "core.autocrlf=false", "-c", "core.filemode=true", "-c", "core.symlinks=true"]
        subprocess.run(base+["add", "-f", "-A"], env=env, check=True, cwd=path,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        actual = subprocess.check_output(base+["write-tree"], env=env, cwd=path, text=True).strip()
    if actual != tree:
        raise RuntimeError("Reconstructed Git tree mismatch; inspect export attributes/modes; do not promote")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True, help="Private output directory outside this repository")
    args = parser.parse_args()
    out = args.out.expanduser().resolve()
    if out == ROOT or ROOT in out.parents:
        raise RuntimeError("Recover private source OUTSIDE the repository; never place plaintext in a public checkout")
    out.mkdir(parents=True, exist_ok=True)
    assets_dir = out / "assets"
    assets_dir.mkdir(exist_ok=True)
    repo = MANIFEST["repository"]
    release = gh_json(f"repos/{repo}/releases/{MANIFEST['release_id']}")
    if not release["draft"] or release["tag_name"] != MANIFEST["tag"]:
        raise RuntimeError("Unexpected release state; preserve private handoff")
    published = {a["id"]: a for a in release["assets"]}
    for a in MANIFEST["assets"]:
        remote = published.get(a["id"], {})
        if (remote.get("name") != a["name"] or remote.get("size") != a["size_bytes"]
                or remote.get("digest") != "sha256:" + a["sha256"] or remote.get("state") != "uploaded"):
            raise RuntimeError("Release asset metadata mismatch")
        name = a["name"]
        if Path(name).name != name:
            raise RuntimeError("Unsafe asset name")
        p = assets_dir / name
        if not p.exists():
            tmp = p.with_suffix(p.suffix + ".partial")
            try:
                with tmp.open("wb") as f:
                    subprocess.run(["gh", "api", "-H", "Accept: application/octet-stream",
                                    f"repos/{repo}/releases/assets/{a['id']}"], stdout=f, check=True)
                verify_file(tmp, a["size_bytes"], a["sha256"])
                tmp.replace(p)
            finally:
                tmp.unlink(missing_ok=True)
        verify_file(p, a["size_bytes"], a["sha256"])
        print("VERIFIED asset", a["id"], a["size_bytes"], a["sha256"], flush=True)

    authority = out / "authority"
    if authority.exists():
        raise RuntimeError("Authority extraction already exists; use a new private output directory")
    authority.mkdir()
    zip_asset = MANIFEST["assets"][0]
    safe_zip(assets_dir / zip_asset["name"], authority)
    rows = json.loads((authority / "HANDOFF_MANIFEST.json").read_text())["files"]
    for row in rows:
        safe_name(row["path"])
        verify_file(authority / row["path"], row["size_bytes"], row["sha256"])
    result = subprocess.run([sys.executable, str(authority / "VERIFY_HANDOFF.py")],
                            cwd=authority, capture_output=True, text=True, check=True)
    if not result.stdout.startswith("PASS 18 payload files verified"):
        raise RuntimeError("Handoff verifier did not confirm expected payload count")
    print("PASS authoritative outer handoff: 18 payload files")

    export = out / "source-export"
    if export.exists():
        raise RuntimeError("Source export already exists; use a new private output directory")
    export.mkdir()
    safe_tar(assets_dir / "forge-exact-source-20261130.tar.gz", export)
    m = json.loads((export / "SOURCE_EXPORT_MANIFEST.json").read_text())
    expected = MANIFEST["source_snapshots"]
    if {x["label"]: x["commit"] for x in m["snapshots"]} != expected or len(m["snapshots"]) != len(expected):
        raise RuntimeError("Exact source snapshot reference mismatch")
    snapshots = out / "snapshots"
    snapshots.mkdir()
    for s in m["snapshots"]:
        if s["file"] != s["label"] + ".tar.gz":
            raise RuntimeError("Source archive filename mismatch")
        p = export / s["file"]
        verify_file(p, s["size_bytes"], s["sha256"])
        target = snapshots / s["label"]
        target.mkdir()
        safe_tar(p, target)
        verify_tree(target, s["tree"])
        print("PASS source tree", s["label"], s["commit"], s["tree"], flush=True)
    print("PASS repository-only recovery; no commercial or production authority inferred.")
    print("Read authority/00_START_HERE/READ_ORDER.txt next.")

if __name__ == "__main__":
    if sys.version_info < (3, 12):
        raise SystemExit("Python 3.12 or newer required")
    main()
