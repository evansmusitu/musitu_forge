#!/usr/bin/env python3
"""Build a private Linux V10 runtime candidate. No publication or admission.

The input is the verified output of v10_successor_ci.py on the same clean
runner. Never use an unverified source export or include CI logs/credentials.
"""
import argparse,hashlib,json,os,re,shutil,stat,subprocess,sys
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"backend"))
import exact_runtime_ci as exact

NAME="musitu-forge-v10-private"
VERSION="10.0.0~private1"
MAX_BYTES=1073741824
MODULES=("exact_runtime_ci.py","v10_metadata_overlay.py","v10_registry_candidate.py","v10_candidate_gate.py")
LAUNCHER=r'''#!/bin/sh
set -eu
# This candidate is for a dedicated owner-controlled Linux host.
# A later least-privilege launch qualification is required for general users.
[ "$(/usr/bin/id -u)" = 0 ] || { echo 'V10_OWNER_ROOT_REQUIRED' >&2; exit 77; }
[ "$#" = 1 ] || { echo 'V10_COMMAND_DENIED' >&2; exit 64; }
case "$1" in version|self-check|status|forge-mastery-status) ;; *) echo 'V10_COMMAND_DENIED' >&2; exit 64;; esac
base=/opt/musitu/forge-v10
exec /usr/bin/bwrap --ro-bind "$base/rootfs" / \
 --dev /dev --proc /proc --tmpfs /tmp \
 --ro-bind "$base/core" /opt/forge/v9core \
 --ro-bind "$base/app" /opt/forge/app \
 --ro-bind "$base/bundle" /opt/forge/out \
 --unshare-net --unshare-pid --unshare-ipc --unshare-uts \
 --cap-drop ALL --die-with-parent --new-session --clearenv \
 --setenv PATH /opt/hostedtoolcache/Python/3.12.13/x64/bin:/usr/bin:/bin \
 --setenv HOME /tmp --setenv LANG C.UTF-8 --setenv PYTHONNOUSERSITE 1 \
 --setenv PYTHONDONTWRITEBYTECODE 1 --setenv PYTHONSAFEPATH 1 \
 --setenv OPENBLAS_NUM_THREADS 1 --setenv OMP_NUM_THREADS 1 \
 --setenv MKL_NUM_THREADS 1 --setenv NUMEXPR_NUM_THREADS 1 \
 --setenv PYTHONPATH /opt/forge/v9core/vendor/python:/opt/forge/v9core \
 --chdir /opt/forge/v9core \
 /opt/hostedtoolcache/Python/3.12.13/x64/bin/python3 -S /opt/forge/app/qualification/backend/v10_candidate_gate.py "$1"
'''
def require(ok,code):
    if not ok:raise ValueError(code)
def load(path):
    require(path.is_file() and not path.is_symlink(),"PACKAGE_INPUT_MISSING")
    return json.loads(path.read_text())
def copy(source,target):
    require(source.exists() and not source.is_symlink(),"PACKAGE_COPY_SOURCE_DENIED")
    subprocess.run(["cp","-a","--reflink=auto","--",str(source),str(target)],check=True)
# Public GnuTLS 3.8.3 self-test vectors from signed upstream tag
# edf6282b8d4ca54350504686907792880ee12b60 -> commit
# 2f04c14daa086889b4e85f7056c39d23766ddaa1, lib/crypto-selftests-pk.c
# Source SHA256 0199a5b05732d825e235001455afa1d54178d8508da1fd2e0eb8a5ef271405b8.
# Hashes are of complete PEM blocks with ASCII whitespace removed. No
# unknown block, arbitrary path or binary file receives an exception.
PUBLIC_GNUTLS_VECTORS={
    "003cc63927b31514f9365c3d8d8b279d2fa287617eccdf5eb7f499521c95cc67",
    "05d6b9b8355fb9d7e8d6f4f49fa5aab89b23b63e9442f15da8be7894fac07f4b",
    "66aefba13ce815a6ff26663773b4fdce1faff87be51daa28930b31a63645de8c",
    "7d1af1e9fa2e1dc983e22c66894ef86c21e3e2ce4f8f7660401da96ef3596fcf",
    "c3459defde59823bfe13d6edb7f2d776775dc0489de98ca9c4322f948e278730",
    "ea71262809fc57fca49da9608b04e834c1fefb1741262d382aa996b43da86853",
}
GNUTLS_FILES={"lib/x86_64-linux-gnu/libgnutls.so.30","usr/lib/x86_64-linux-gnu/libgnutls.so.30.37.1"}
CERTDATA=Path("opt/hostedtoolcache/Python/3.12.13/x64/lib/python3.12/test/certdata")
def remove_python_test_certdata(staged_root,verified_root):
    source=verified_root/CERTDATA
    target=staged_root/CERTDATA
    require(source.is_dir() and target.is_dir() and not source.is_symlink() and not target.is_symlink(),"PYTHON_CERTDATA_SCOPE_DENIED")
    def inventory(root):
        rows=[]
        for p in sorted(root.rglob("*")):
            require(not p.is_symlink() and (p.is_file() or p.is_dir()),"PYTHON_CERTDATA_SPECIAL_FILE_DENIED")
            if p.is_file():rows.append((p.relative_to(root).as_posix(),p.stat().st_size,exact.sha(p)))
        return rows
    before=inventory(source)
    require(before and inventory(target)==before,"PYTHON_CERTDATA_COPY_DENIED")
    shutil.rmtree(target)
    require(not target.exists() and inventory(source)==before,"PYTHON_CERTDATA_PRUNE_DENIED")
    return {"removed_test_files":len(before),"removed_inventory_sha256":hashlib.sha256(json.dumps(before,separators=(",",":")).encode()).hexdigest(),"historical_rootfs_unchanged":True}

def audit_tree(root):
    """Reject special files, host-escaping links and privileged executables.
    Complete PEM blocks are not permitted; a pass is not a general secret audit.
    """
    count=links=0
    public_matches={name:set() for name in GNUTLS_FILES}
    # A rootfs uses relative links. Preserve them only if resolution stays within
    # the particular installed subtree, not just within the package staging tree.
    key=re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----\s+[A-Za-z0-9+/=\r\n]{64,}\s*-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
    for base in (root/"rootfs",root/"core",root/"app",root/"bundle"):
        for p in base.rglob("*"):
            info=p.lstat()
            if stat.S_ISLNK(info.st_mode):
                target=os.readlink(p)
                require(not Path(target).is_absolute() and p.resolve().is_relative_to(base.resolve()),"PACKAGE_SYMLINK_ESCAPE_DENIED")
                links+=1;continue
            require(stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode),"PACKAGE_SPECIAL_FILE_DENIED")
            require(not info.st_mode&(stat.S_ISUID|stat.S_ISGID),"PACKAGE_PRIVILEGED_MODE_DENIED")
            if p.is_file():
                count+=1
                # Stream bytes; avoid unbounded memory and never print file content.
                with p.open("rb") as f:
                    tail=b""
                    while chunk:=f.read(1024*1024):
                        buf=tail+chunk
                        for match in key.finditer(buf):
                            rel=p.relative_to(base).as_posix()
                            # These exact vectors are published in upstream source.
                            if base.name=="rootfs" and rel in GNUTLS_FILES:
                                fingerprint=hashlib.sha256(re.sub(rb"\s+",b"",match.group())).hexdigest()
                                if fingerprint in PUBLIC_GNUTLS_VECTORS:
                                    public_matches[rel].add(fingerprint)
                                    continue
                            # Only bounded location categories; do not print contents or
                            # hashes of private keys, or arbitrary private file names.
                            parts=Path(rel).parts
                            category="unclassified"
                            if base.name=="rootfs":
                                if rel.startswith("etc/ssh/"):category="rootfs_ssh_host"
                                elif rel.startswith("etc/ssl/private/"):category="rootfs_tls_private"
                                elif "/test/" in "/"+rel or "/tests/" in "/"+rel:category="rootfs_test_fixture"
                                elif "/site-packages/" in "/"+rel:category="rootfs_dependency"
                                else:category="rootfs_other"
                            elif base.name=="core":
                                if rel.startswith("vendor/"):category="core_vendor"
                                elif rel.startswith("state/"):category="core_state"
                                elif "/test/" in "/"+rel or "/tests/" in "/"+rel:category="core_test_fixture"
                                else:category="core_other"
                            print("V10_PACKAGE_PEM_LOCATION="+json.dumps({"subtree":base.name,"category":category,"path_identity_sha256":hashlib.sha256(rel.encode()).hexdigest(),"suffix":p.suffix if p.suffix in (".pem",".key",".py",".txt",".json",".crt") else "other"},sort_keys=True),flush=True)
                            raise ValueError("PACKAGE_PRIVATE_PEM_DENIED")
                        tail=buf[-65536:]
    require(all(public_matches.values()) and len({frozenset(x) for x in public_matches.values()})==1,"GNUTLS_PUBLIC_VECTOR_CLOSURE_DENIED")
    return {"files":count,"contained_symlinks":links,"complete_private_pem_scan_passed":True,"public_gnutls_vector_count":len(next(iter(public_matches.values()))),"public_gnutls_copies_verified":len(public_matches),"general_secret_audit_certified":False}

def main():
    p=argparse.ArgumentParser()
    for n in ("app","work","evidence","out"):p.add_argument("--"+n,type=Path,required=True)
    p.add_argument("--commit",required=True)
    a=p.parse_args();a.out.mkdir(mode=0o700,parents=True,exist_ok=False)
    require(bool(re.fullmatch(r"[a-f0-9]{40}",a.commit)),"PACKAGE_COMMIT_DENIED")
    actual=subprocess.check_output(["git","-c","safe.directory="+str(a.app),"rev-parse","HEAD"],cwd=a.app,text=True).strip()
    require(actual==a.commit,"PACKAGE_SOURCE_COMMIT_DENIED")
    evidence=load(a.evidence/"V10_SUCCESSOR_SUMMARY.json")
    results=evidence["results"]
    require(set(results)=={"registry","mastery","runtime_gate","customer_cli"} and all(x["rc"]==0 for x in results.values()),"PACKAGE_QUALIFICATION_DENIED")
    require(evidence["historical_tree_unchanged"] and evidence["production_authorized"] is False,"PACKAGE_EVIDENCE_DENIED")
    require(results["runtime_gate"]["proof"]["passed"] and results["customer_cli"]["proof"]["passed"]==4 and results["customer_cli"]["proof"]["ok"],"PACKAGE_RUNTIME_TEST_DENIED")
    roots=list((a.work/"v9").iterdir())
    require(len(roots)==1 and roots[0].is_dir() and not roots[0].is_symlink(),"PACKAGE_V9_ROOT_DENIED")
    core=roots[0]
    canonical=exact.load_canonical_tree(a.work/"a2051/TOOLS/APPLY_V9_OVERLAY.py")
    require(canonical(core)==(exact.V9_TREE_SHA,exact.V9_TREE_ENTRIES),"PACKAGE_PARENT_TREE_DENIED")
    stage=a.out/"stage";base=stage/"opt/musitu/forge-v10";base.mkdir(parents=True,mode=0o700)
    copy(a.work/"rootfs",base/"rootfs")
    copy(core,base/"core")
    modules=base/"app/qualification/backend";modules.mkdir(parents=True)
    for name in MODULES:
        shutil.copyfile(a.app/"qualification/backend"/name,modules/name)
    bundle=base/"bundle";bundle.mkdir()
    for name in ("overlay","v10-registry","fresh-mastery","V10_REGISTRY_RECEIPT.json","V10_MASTERY_RECEIPT.json"):
        copy(a.evidence/name,bundle/name)
    require(canonical(base/"core")==canonical(core),"PACKAGE_COPY_TREE_DENIED")
    prune=remove_python_test_certdata(base/"rootfs",a.work/"rootfs")
    audit={**audit_tree(base),**prune}
    launcher=stage/"usr/bin/musitu-forge-v10";launcher.parent.mkdir(parents=True)
    launcher.write_text(LAUNCHER);launcher.chmod(0o755)
    control=stage/"DEBIAN";control.mkdir()
    (control/"control").write_text(f"Package: {NAME}\nVersion: {VERSION}\nSection: utils\nPriority: optional\nArchitecture: amd64\nMaintainer: MUSITU Intelligence <support@mftintelligence.com>\nDepends: bubblewrap\nDescription: MUSITU FORGE V10 private owner runtime candidate\n Verified offline read-only runtime. No commercial release or admission authority.\n")
    package=a.out/"musitu-forge-v10-private_10.0.0~private1_amd64.deb"
    subprocess.run(["dpkg-deb","--root-owner-group","-Zxz","-z1","--build",str(stage),str(package)],check=True)
    package.chmod(0o600)
    require(0<package.stat().st_size<=MAX_BYTES,"PACKAGE_SIZE_DENIED")
    require(subprocess.check_output(["dpkg-deb","-f",str(package),"Package"],text=True).strip()==NAME,"PACKAGE_METADATA_DENIED")
    require(subprocess.check_output(["dpkg-deb","-f",str(package),"Architecture"],text=True).strip()=="amd64","PACKAGE_ARCH_DENIED")
    # No maintainer scripts: installation must not execute package-provided setup.
    inspect=a.out/"control-inspection"
    subprocess.run(["dpkg-deb","-e",str(package),str(inspect)],check=True)
    require({x.name for x in inspect.iterdir()}=={"control"},"PACKAGE_MAINTAINER_SCRIPT_DENIED")
    receipt={"schema":"musitu.forge.v10.private_package_build.v1","source_commit":a.commit,"package":package.name,"package_sha256":exact.sha(package),"package_bytes":package.stat().st_size,"architecture":"amd64","parent_v9_tree_sha256":exact.V9_TREE_SHA,"runtime_gate":results["runtime_gate"]["proof"]["passed"],"customer_cli_tests":4,"tree_audit":audit,"distribution_authorized":False,"production_authorized":False,"installation_verified":False,"scope":"owner-only read-only offline Linux runtime"}
    (a.out/"PACKAGE_BUILD_RECEIPT.json").write_text(json.dumps(receipt,sort_keys=True)+"\n")
    print("V10_PACKAGE_BUILD_RESULT="+json.dumps(receipt,sort_keys=True),flush=True)
if __name__=="__main__":main()
