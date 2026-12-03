"""Read-only rootfs credential location audit. Never print key bytes or hashes."""
import argparse,hashlib,json,re,stat
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"backend"))
import exact_runtime_ci as exact
PATTERN=re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----\s+[A-Za-z0-9+/=\r\n]{64,}\s*-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
def main():
    p=argparse.ArgumentParser()
    for n in ("restored","work"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();a.work.mkdir(parents=True)
    evidence={}
    root=exact.prepare_rootfs(a.restored/"assets",a.work,evidence)
    hits=[]
    for f in sorted(root.rglob("*")):
        if f.is_symlink() or not f.is_file():continue
        with f.open("rb") as handle:
            tail=b""
            while block:=handle.read(1024*1024):
                buf=tail+block
                if PATTERN.search(buf):
                    rel=f.relative_to(root).as_posix()
                    # Only conventional system paths, never arbitrary owner directories.
                    safe=bool(re.fullmatch(r"[A-Za-z0-9_./+@-]{1,300}",rel)) and rel.startswith(("usr/","etc/","opt/hostedtoolcache/Python/","opt/musitu/tesseract-5.5.3/","lib/","var/lib/","bin/","sbin/"))
                    row={"path":rel if safe else None,"path_identity_sha256":hashlib.sha256(rel.encode()).hexdigest(),"bytes":f.stat().st_size,"mode":oct(stat.S_IMODE(f.stat().st_mode)),"rootfs_manifest_verified":evidence["rootfs"]["mismatched_count"]==0}
                    hits.append(row);break
                tail=buf[-65536:]
    print("ROOTFS_PEM_LOCATIONS="+json.dumps(hits,sort_keys=True))
    print("ROOTFS_PEM_LOCATION_COUNT="+str(len(hits)))
    # Diagnostics do not qualify or modify the runtime.
if __name__=="__main__":main()
