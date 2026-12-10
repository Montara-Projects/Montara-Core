"""Prepare pinned CPython donor as regular private files, never extract links.
Lab/staging only. No signing, package distribution, or product activation."""
import hashlib
import json
import os
from pathlib import Path,PurePosixPath
import posixpath
import shutil
import stat
import subprocess
import sys
import tarfile

PIN="2d6477ecd10191675b7e7979e4b9e811fef36833ef3a7f3aa445eec305ce59a2"
SIZE=15662494
def need(ok,msg):
    if not ok:raise RuntimeError(msg)
def sha(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def normalize(archive,root):
    need(archive.stat().st_size==SIZE and sha(archive)==PIN,"Python donor pin")
    need(root.is_absolute() and not os.path.lexists(root),"exclusive donor root")
    with tarfile.open(archive,"r:gz") as t:
        items={}
        folded=set()
        for item in t:
            name=item.name.rstrip("/")
            parts=PurePosixPath(name).parts
            need(parts and parts[0]=="python" and ".." not in parts and name=="/".join(parts)
                 and name.casefold() not in folded,"archive path or collision")
            folded.add(name.casefold());items[name]=item
            need(item.isdir() or item.isreg() or item.issym() or item.islnk(),"unsupported archive type")
        need(len(items)==1830,"archive entry identity")
        def target(name,seen=frozenset()):
            need(name in items and name not in seen,"missing or cyclic link")
            item=items[name]
            if item.isreg():return name
            need(item.issym() or item.islnk(),"only regular file alias supported")
            link=item.linkname
            need(link and not link.startswith("/") and "\\" not in link,"absolute link")
            destination=posixpath.normpath(posixpath.join(posixpath.dirname(name),link) if item.issym() else link)
            need(destination.startswith("python/"),"link escape")
            return target(destination,seen|{name})
        links={name:target(name) for name,v in items.items() if v.issym() or v.islnk()}
        need(len(links)==9,"expected alias inventory")
        # No alias may be an ancestor of another entry.
        for name in items:
            need(all(str(p) not in links for p in PurePosixPath(name).parents),"link ancestor")
        need(sum(v.size for v in items.values() if v.isreg())<512*1024**2,"archive expansion")
        os.umask(0o077);root.mkdir(mode=0o700)
        for name,item in sorted(items.items()):
            if name=="python":continue
            p=root/name.removeprefix("python/")
            if item.isdir():p.mkdir(mode=0o700,parents=True,exist_ok=True);continue
            p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            actual=items[links.get(name,name)]
            with t.extractfile(actual) as source,p.open("xb") as out:
                shutil.copyfileobj(source,out,1024*1024)
            p.chmod(0o700 if actual.mode&0o111 else 0o600)
            need(p.stat().st_size==actual.size and p.stat().st_nlink==1,"normalized file")
        for name,dst in links.items():
            need(sha(root/name.removeprefix("python/"))==sha(root/dst.removeprefix("python/")),"alias bytes")
        print("MAC_PYTHON_ALIASES="+json.dumps(links,sort_keys=True),flush=True)
    return root/"bin/python3.12"
def images(root):
    # Examine Mach-O load commands from real archive bytes, never resolve
    # dylibs via Homebrew, build-host absolute locations or arbitrary rpaths.
    macho={b"\xcf\xfa\xed\xfe",b"\xfe\xed\xfa\xcf",b"\xca\xfe\xba\xbe",b"\xbe\xba\xfe\xca"}
    rows=[]
    for p in root.rglob("*"):
        if not p.is_file():continue
        with p.open("rb") as f:header=f.read(4)
        if header not in macho:continue
        arch=subprocess.check_output(["/usr/bin/lipo","-archs",p],text=True).split()
        need("arm64" in arch,"non ARM64 Mach-O")
        deps=subprocess.check_output(["/usr/bin/otool","-L",p],text=True).splitlines()[1:]
        unexpected=[]
        for line in deps:
            dep=line.strip().split(" (compatibility",1)[0]
            if dep.startswith(("/usr/lib/","/System/Library/")):continue
            if dep.startswith("@loader_path/"):
                real=(p.parent/dep.removeprefix("@loader_path/")).resolve()
                if real.is_relative_to(root) and real.is_file():continue
            # Keep @rpath unresolved in report, don't assert closure blindly.
            unexpected.append(dep)
        rows.append((p.relative_to(root).as_posix(),unexpected))
    pending=[(p,d) for p,d in rows if d]
    print("MAC_PYTHON_MACHO="+json.dumps({"count":len(rows),"unresolved":pending},sort_keys=True),flush=True)
    return pending
if __name__=="__main__":
    root=Path(sys.argv[2]);binary=normalize(Path(sys.argv[1]),root)
    pending=images(root)
    print("MAC_PYTHON_NORMALIZED=PASS REGULAR_ALIASES9 NO_LINKS; MACHO_UNRESOLVED="+str(len(pending)),flush=True)
    # This gate does not run an unreviewed archive interpreter.
