#!/usr/bin/env python3
"""V10 metadata successor: reconcile only the exact verified V9 authority.

No historical D10 file is modified. This is an independently verified metadata
overlay, NOT an active runtime ledger, mastery seal, package or production gate.
Private input/output bytes stay in the authenticated qualification workspace.
"""
from __future__ import annotations
import argparse, base64, csv, hashlib, io, json, os, re, stat, tarfile, zipfile
from pathlib import Path, PurePosixPath
import exact_runtime_ci as exact

PARENT_TREE="2f636e5c7feab29216fabbdc18978e8a6d30bc1e3def3ec89a7938b60bfa68f1"
PARENT_ENTRIES=5277
PARENT_SOURCE="5aa8ef334377a466b50d81ae593ed86af22c67bf82d77766d30785145e91db2d"
PARENT_VENDOR="e7b652d6a531085d4c5c735a6383c2cb90d009db8a05bd68318db3eb3d0370df"
PARENT_LOCK="6fc4520fe6b8f77108981887e6f831f3d82df0cb5d050944d38ad296a1cd19f9"
V9_LOCK="c4c07a0b90efe3c71220f51fd8ea10ed3e89b2468f859f89e138795d6631f07b"
SOURCE_DELTA="3d00daf47394e6a700f378a5a207147f1fe59770bc3842d71a5b62a999ded6f9"
VENDOR_DELTA="33f10c2f6557ba9dd10065aca2db0009ec2b86e25fa53b9d66d3a0d7d2c46173"
WHEEL_ARCHIVE="7c7ef782d0a40b166bd966145bedb04a9e34aa4ad338a19d341ead3b3e07259f"
ID="MUSITU_FOUNDRY_FORGE_V10_METADATA_CANDIDATE_20261201"
LEGACY_GENERATED={
    "manifests/D10_SOURCE_MANIFEST.json","manifests/D10_LEDGER_BINDING.json",
    "manifests/D10_LEDGER_BUILD_REPORT.json","manifests/D10_PROJECTION_INVENTORY.json",
    "manifests/D10_RELEASE_MANIFEST.json","manifests/D10_SHA256SUMS.txt",
    "manifests/D10_SBOM.json","manifests/D10_DEPENDENCY_LOCK.json",
}
WHEELS={
    "cffi-2.1.1-cp312-cp312-manylinux2014_x86_64.manylinux_2_17_x86_64.whl":("cffi","2.1.1","c1453022f490d2459a11819d83ad1d586e9ff65a12ac3e705ffebd46d3685dcf"),
    "cryptography-50.0.1-cp311-abi3-manylinux_2_34_x86_64.whl":("cryptography","50.0.1","51afcfceb15597cf2635068e4ac9a56b2abde622edde17f37d85fd7b5306497a"),
    "pycparser-3.0-py3-none-any.whl":("pycparser","3.0","b727414169a36b7d524c1c3e31839a521725078d7b2ff038656844266160a992"),
    "pypdf-6.18.0-py3-none-any.whl":("pypdf","6.18.0","05b762b77bcb9dcb4a7c91fcf5dded585b25bee7269ab3d3001d7c55fa1b324b"),
    "pypdfium2-5.13.0-py3-none-manylinux_2_17_x86_64.manylinux2014_x86_64.whl":("pypdfium2","5.13.0","81df25c1ab4c13ff773102d3cbea1967511d079123b067fc077bd0c4d57d91d8"),
}
REPLACED={"cffi","cryptography","pycparser"}

def require(ok,code):
    if not ok: raise ValueError(code)

def digest(data):return hashlib.sha256(data).hexdigest()
def canonical(value):return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
def load(path,want=None):
    if want:require(exact.sha(path)==want,"PINNED_MANIFEST_MISMATCH:"+path.name)
    return json.loads(path.read_text())
def safe(name):
    p=PurePosixPath(name)
    require(bool(name) and not p.is_absolute() and ".." not in p.parts and "\\" not in name and p.as_posix()==name,"UNSAFE_RELATIVE_PATH")
    return p
def rows(root):
    out={}
    for path in sorted(root.rglob("*")):
        if "__pycache__" in path.parts or path.suffix in {".pyc",".pyo"}:continue
        name=path.relative_to(root).as_posix();safe(name)
        link=None
        if path.is_symlink():
            link=os.readlink(path)
            resolved=path.resolve(strict=True)
            require(not Path(link).is_absolute() and resolved.is_relative_to(root.resolve()),"EXTERNAL_SYMLINK_DENIED:"+name)
        if not path.is_file():continue
        out[name]={"path":name,"bytes":path.stat().st_size,"sha256":exact.sha(path),"executable":bool(path.stat().st_mode&0o111)}
        if link is not None:out[name]["link_target"]=link
    return out
def index(items):
    out={}
    for r in items:
        n=r["path"];safe(n);require(n not in out,"DUPLICATE_MANIFEST_ENTRY");out[n]=r
    return out
def delta(before,after,kind):
    errors=[]
    for n,r in sorted(before.items()):
        if n not in after:errors.append("missing_"+kind+"_file:"+n);continue
        a=after[n]
        if a["sha256"]!=r["sha256"]:errors.append(kind+"_hash_mismatch:"+n)
        if kind=="source":
            if a["bytes"]!=r["bytes"]:errors.append(kind+"_size_mismatch:"+n)
            if a["executable"]!=r["executable"]:errors.append(kind+"_mode_mismatch:"+n)
    errors.extend("unexpected_"+kind+"_file:"+n for n in sorted(set(after)-set(before)))
    return sorted(errors)

def wheel_payloads(archive):
    require(exact.sha(archive)==WHEEL_ARCHIVE,"DEPENDENCY_ARTIFACT_HASH_DENIED")
    result={}
    with zipfile.ZipFile(archive) as z:
        with z.open("foundry-forge-public-dependency-qualification.tgz") as stream,tarfile.open(fileobj=stream,mode="r|gz") as t:
            for m in t:
                if not m.isfile() or not m.name.startswith("wheels/"):continue
                name=PurePosixPath(m.name).name
                if name not in WHEELS:raise ValueError("UNEXPECTED_WHEEL")
                require(name not in result and m.size<=16*1024*1024,"WHEEL_SIZE_OR_DUPLICATE_DENIED")
                data=t.extractfile(m).read()
                require(len(data)==m.size and digest(data)==WHEELS[name][2],"WHEEL_HASH_DENIED")
                result[name]=data
    require(set(result)==set(WHEELS),"MISSING_WHEEL")
    return result

def verify_wheel(vendor,wheel_name,data,actual):
    package,version,expected=WHEELS[wheel_name]
    require(digest(data)==expected,"WHEEL_HASH_DENIED")
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        members=[x for x in z.infolist() if not x.is_dir()]
        names={x.filename for x in members}
        require(len(names)==len(members),"DUPLICATE_WHEEL_ENTRY")
        for info in members:
            safe(info.filename);require(not stat.S_ISLNK(info.external_attr>>16),"WHEEL_SYMLINK_DENIED")
        record_names=[n for n in names if n.endswith(".dist-info/RECORD")]
        require(len(record_names)==1,"WHEEL_RECORD_MISSING")
        rec=record_names[0];dist=rec.rsplit("/",1)[0]
        entries={}
        for row in csv.reader(io.StringIO(z.read(rec).decode())):
            require(len(row)==3 and row[0] in names and row[0] not in entries,"WHEEL_RECORD_ENTRY_DENIED")
            entries[row[0]]=row[1:]
        require(set(entries)==names,"WHEEL_RECORD_CLOSURE_DENIED")
        verified=set()
        for n,(encoded,size) in entries.items():
            if n==rec:
                require(not encoded and not size,"WHEEL_RECORD_SELF_DENIED");continue
            require(encoded.startswith("sha256=") and size.isdigit(),"WHEEL_RECORD_HASH_MISSING")
            raw=z.read(n)
            require(len(raw)==int(size) and base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")==encoded[7:],"WHEEL_RECORD_HASH_DENIED")
            require(n in actual and actual[n]["sha256"]==digest(raw) and actual[n]["bytes"]==len(raw),"INSTALLED_WHEEL_BYTES_DENIED:"+package+":"+n)
            verified.add(n)
    # pip rewrites RECORD and adds metadata; require a valid installed RECORD
    # covering the wheel bytes and its own declared installed metadata.
    installed=vendor/rec
    require(installed.is_file() and not installed.is_symlink(),"INSTALLED_RECORD_MISSING")
    installed_names=set()
    for row in csv.reader(io.StringIO(installed.read_text())):
        require(len(row)==3 and row[0] not in installed_names,"INSTALLED_RECORD_DUPLICATE")
        n,h,size=row;installed_names.add(n)
        # Cached bytecode is excluded by the historical manifest contract.
        if n.endswith((".pyc",".pyo")) and not h and not size:
            safe(n);continue
        safe(n)
        if n==rec:
            require(not h and not size,"INSTALLED_RECORD_SELF_DENIED");continue
        require(n in actual and h.startswith("sha256=") and size.isdigit(),"INSTALLED_RECORD_ENTRY_DENIED:"+package)
        require(actual[n]["bytes"]==int(size) and base64.urlsafe_b64encode(bytes.fromhex(actual[n]["sha256"])).decode().rstrip("=")==h[7:],"INSTALLED_RECORD_HASH_DENIED:"+package)
        if n not in names:
            require(n in {dist+"/INSTALLER",dist+"/REQUESTED",dist+"/direct_url.json"},"UNEXPECTED_INSTALLED_ADDITION:"+package)
        verified.add(n)
    require(names<=installed_names,"INSTALLED_RECORD_WHEEL_CLOSURE_DENIED")
    verified.add(rec)
    return {"name":package,"version":version,"wheel_filename":wheel_name,"wheel_sha256":expected,"metadata_path":dist+"/METADATA","metadata_sha256":actual[dist+"/METADATA"]["sha256"],"installed_file_count":len(verified),"installed_tree_sha256":digest(canonical([actual[n] for n in sorted(verified)])),"wheel_record_verified":True},verified

def emit(root,assets,output):
    source_old=load(root/"manifests/D10_SOURCE_MANIFEST.json",PARENT_SOURCE)
    vendor_old=load(root/"manifests/VENDOR_MANIFEST.json",PARENT_VENDOR)
    lock_old=load(root/"manifests/D10_DEPENDENCY_LOCK.json",PARENT_LOCK)
    lock_v9=load(root/"manifests/commercial_hardening/V9_DEPENDENCY_LOCK.json",V9_LOCK)
    tree=rows(root)
    legacy_src={n:r for n,r in tree.items() if n not in LEGACY_GENERATED and not n.startswith(("vendor/","state/"))}
    vendor=rows(root/"vendor/python")
    old_src=index(source_old["files"]);old_vendor=index(vendor_old["files"])
    ds=delta(old_src,legacy_src,"source");dv=delta(old_vendor,vendor,"vendor")
    require(len(ds)==71 and digest(canonical(ds))==SOURCE_DELTA,"SOURCE_DELTA_NOT_EXACT")
    require(len(dv)==277 and digest(canonical(dv))==VENDOR_DELTA,"VENDOR_DELTA_NOT_EXACT")
    require(len(legacy_src)==841 and len(vendor)==3886,"V9_INVENTORY_COUNT_DENIED")
    components={x["name"].lower():x for x in lock_v9["components"]}
    wheel_proofs=[];covered=set()
    for name,data in sorted(wheel_payloads(assets/"foundry-forge-public-dependency-qualification.zip").items()):
        proof,files=verify_wheel(root/"vendor/python",name,data,vendor)
        prior=components[proof["name"]]
        require(prior["version"]==proof["version"] and prior["wheel_sha256"]==proof["wheel_sha256"] and prior["wheel_filename"]==name,"V9_LOCK_WHEEL_MISMATCH")
        require(not (covered&files),"OVERLAPPING_WHEEL_OWNERSHIP")
        covered.update(files);proof["license"]=prior["license"];wheel_proofs.append(proof)
    require(len(wheel_proofs)==5,"WHEEL_PROOF_COUNT_DENIED")
    # Any changed/new vendor file must be independently verified wheel bytes.
    # Deleted files must belong to the three replaced historical distributions.
    removed_prefix=("cffi/","cffi-1.17.1.dist-info/","_cffi_backend","cryptography/","cryptography-46.0.0.dist-info/","pycparser/","pycparser-2.23.dist-info/")
    for n in set(old_vendor)|set(vendor):
        if n not in vendor:require(n.startswith(removed_prefix),"UNAPPROVED_VENDOR_REMOVAL")
        elif n not in old_vendor or vendor[n]["sha256"]!=old_vendor[n]["sha256"]:
            require(n in covered,"UNAPPROVED_CHANGED_VENDOR_FILE:"+n)
        else:
            require(vendor[n]["bytes"]==old_vendor[n]["bytes"] and vendor[n]["executable"]==old_vendor[n]["executable"],"UNCHANGED_VENDOR_METADATA_DRIFT")
    untouched=[x for x in lock_old["dependencies"] if x["name"].lower() not in REPLACED]
    require(len(untouched)==6,"HISTORICAL_DEPENDENCY_COUNT_DENIED")
    for item in untouched:
        require(vendor[item["metadata_path"]]["sha256"]==item["metadata_sha256"],"HISTORICAL_METADATA_DRIFT")
    dependencies=sorted(untouched+wheel_proofs,key=lambda x:x["name"].lower())
    require(len(dependencies)==11,"ACTIVE_DEPENDENCY_COUNT_DENIED")
    output.mkdir(parents=True,exist_ok=False)
    docs={
        "V10_PARENT_BINDING.json":{"schema":"musitu.forge.v10.parent_binding.v1","release_id":ID,"parent_v9_tree_sha256":PARENT_TREE,"parent_v9_entries":PARENT_ENTRIES,"historical_source_manifest_sha256":PARENT_SOURCE,"historical_vendor_manifest_sha256":PARENT_VENDOR,"historical_dependency_lock_sha256":PARENT_LOCK,"v9_dependency_lock_sha256":V9_LOCK,"source_discrepancy_count":len(ds),"source_discrepancy_sha256":SOURCE_DELTA,"vendor_discrepancy_count":len(dv),"vendor_discrepancy_sha256":VENDOR_DELTA,"dependency_artifact_sha256":WHEEL_ARCHIVE,"production_authorized":False,"commercial_candidate_sealed":False,"active_runtime_registry_bound":False,"fresh_mastery_sealed":False},
        "V10_VENDOR_MANIFEST.json":{"schema":"musitu.forge.v10.vendor_manifest.v1","release_id":ID,"files":[vendor[n] for n in sorted(vendor)]},
        "V10_DEPENDENCY_LOCK.json":{"schema":"musitu.forge.v10.dependency_lock.v1","release_id":ID,"platform":"linux-x86_64-cpython312-glibc239","network_required":False,"dependencies":dependencies},
    }
    def write(n,obj):
        p=output/n;p.write_bytes(canonical(obj)+b"\n");return exact.sha(p)
    hashes={n:write(n,v) for n,v in docs.items()}
    hashes["V10_SBOM.json"]=write("V10_SBOM.json",{"schema":"musitu.forge.v10.sbom.v1","release_id":ID,"dependency_lock_sha256":hashes["V10_DEPENDENCY_LOCK.json"],"components":dependencies,"production_authorized":False})
    hashes["V10_SOURCE_MANIFEST.json"]=write("V10_SOURCE_MANIFEST.json",{"schema":"musitu.forge.v10.source_manifest.v1","release_id":ID,"parent_v9_tree_sha256":PARENT_TREE,"scope":"verified V9 parent source including historical manifests; external V10 overlay metadata excluded","files":[tree[n] for n in sorted(tree) if not n.startswith(("vendor/","state/"))],"vendor_manifest_sha256":hashes["V10_VENDOR_MANIFEST.json"],"dependency_lock_sha256":hashes["V10_DEPENDENCY_LOCK.json"],"sbom_sha256":hashes["V10_SBOM.json"]})
    # Separate exact readback, never use a declared count as verification.
    read_vendor=index(load(output/"V10_VENDOR_MANIFEST.json")["files"])
    read_source=index(load(output/"V10_SOURCE_MANIFEST.json")["files"])
    require(read_vendor==rows(root/"vendor/python"),"V10_VENDOR_READBACK_DENIED")
    require(read_source=={n:r for n,r in rows(root).items() if not n.startswith(("vendor/","state/"))},"V10_SOURCE_READBACK_DENIED")
    return {"source_files":len(read_source),"vendor_files":len(read_vendor),"active_dependencies":len(dependencies),"wheel_verified":len(wheel_proofs),"historical_source_discrepancies":len(ds),"historical_vendor_discrepancies":len(dv),"metadata_sha256":hashes,"truth_boundary":{"metadata_only":True,"active_runtime_registry_bound":False,"fresh_mastery_sealed":False,"production_authorized":False}}

def main():
    p=argparse.ArgumentParser()
    for name in ("restored","work","out"):p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args();a.work.mkdir(parents=True);a.out.mkdir(parents=True)
    receipt={}
    root,tool=exact.verify_lineage(a.restored,a.work,receipt)
    canonical_tree=exact.load_canonical_tree(tool)
    require(canonical_tree(root)==(PARENT_TREE,PARENT_ENTRIES),"V9_PARENT_TREE_DENIED")
    print('V9_SYMLINK_COUNT='+str(sum(1 for p in root.rglob('*') if p.is_symlink())))
    result=emit(root,a.restored/"assets",a.out/"overlay")
    # Prove all original bytes and modes remain unchanged.
    require(canonical_tree(root)==(PARENT_TREE,PARENT_ENTRIES),"V9_PARENT_MUTATED")
    result["parent_tree_unchanged"]=True
    # Deterministic metadata-only ZIP. Keep it private, never public Actions artifact.
    target=a.out/"MUSITU_FORGE_V10_METADATA_OVERLAY_20261201.zip"
    with zipfile.ZipFile(target,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for f in sorted((a.out/"overlay").iterdir()):
            i=zipfile.ZipInfo("manifests/v10/"+f.name,date_time=(2026,12,1,0,0,0))
            i.create_system=3;i.external_attr=0o100644<<16;i.compress_type=zipfile.ZIP_DEFLATED
            z.writestr(i,f.read_bytes(),compress_type=zipfile.ZIP_DEFLATED,compresslevel=9)
    with zipfile.ZipFile(target) as z:
        require(z.testzip() is None,"OVERLAY_ZIP_READBACK_DENIED")
        require({n.rsplit("/",1)[-1]:digest(z.read(n)) for n in z.namelist()}==result["metadata_sha256"],"OVERLAY_BYTES_READBACK_DENIED")
    result["overlay_sha256"]=exact.sha(target);result["overlay_bytes"]=target.stat().st_size
    print("V10_METADATA_OVERLAY_RESULT="+json.dumps(result,sort_keys=True))
    (a.out/"V10_METADATA_OVERLAY_RECEIPT.json").write_bytes(canonical(result)+b"\n")
    print("V10_METADATA_OVERLAY_VERIFIED=PASS")
if __name__=="__main__":main()
