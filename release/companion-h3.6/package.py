"""Experimental package tooling. No device credentials, state, installer elevation or AV.

Build in CI from explicit clean checkouts and a resolved wheelhouse. Install into
an independent per-user code root, with a trusted archive digest supplied by the
operator. Never activate, delete, move a venv, modify PATH or migrate user data.
"""
import argparse
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import stat
import subprocess
import sys
import types
import venv
import zipfile

RENDERER="1fb15f87eb8df9e1ac08123fb7a8e79ffad1c24d"
ENGINE="9af275b18535005e36bd289a68ceb4a1d2f6c506"
CORE="7176e73eab5e7b14fe590e24b3d5f973ca3a244a"
CORE_TREE="b05a2c5e89ea7057bec1e8ed84e6d5b7589e70ec"
MODULES=("companion_h3_2/local.py","companion_h3_2/native_fs.py",
         "companion_h3_3/client.py","companion_h3_3/pairing.py",
         "companion_h3_3/lifecycle.py")
MAX_BYTES=2*1024**3
MAX_FILES=30000
HEX=re.compile(r"[0-9a-f]{64}")
BOOT=Path(__file__).resolve()
REPARSE=0x400
SEAL="installed.json"
MANIFEST="manifest.json"

class PackageRefused(RuntimeError): pass

PHASE="initial"
def phase(value):
    global PHASE
    PHASE=value

def require(ok,reason):
    if not ok:
        raise PackageRefused(reason)

def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def encoded(obj):
    return (json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n").encode("ascii")

def target():
    require(sys.platform in ("win32","darwin"),"native OS required")
    if os.name!="nt": require(os.getuid()!=0,"root installation refused")
    require(sys.version_info[:3]==(3,12,10),"Python 3.12.10 required")
    return {"platform":sys.platform,"machine":platform.machine().lower(),
            "python":platform.python_version(),"python_sha256":sha(Path(sys._base_executable).resolve())}

def plain(path):
    require(path.is_absolute() and path.resolve()==path,"canonical absolute path required")
    for p in (*reversed(path.parents),path):
        s=p.lstat()
        require(not stat.S_ISLNK(s.st_mode) and not getattr(s,"st_file_attributes",0)&REPARSE,
                "reparse/symlink denied")
    return path

def filename(name):
    p=PurePosixPath(name)
    require(not p.is_absolute() and p.as_posix()==name and len(name)<=240
            and all(re.fullmatch(r"[A-Za-z0-9_.-]+",part) and part not in (".","..")
                    and not part.endswith((".", " ")) and
                    part.split(".")[0].upper() not in {"CON","PRN","AUX","NUL",*("COM"+str(i) for i in range(1,10)),*("LPT"+str(i) for i in range(1,10))}
                    for part in p.parts),"unsafe member")
    return p

def clean_env():
    env=os.environ.copy()
    for k in tuple(env):
        if k.startswith(("PYTHON","PIP_","GIT_CONFIG","GIT_DIR","GIT_WORK_TREE")):
            env.pop(k)
    env.update(PIP_CONFIG_FILE=os.devnull,PIP_DISABLE_PIP_VERSION_CHECK="1",
               GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL=os.devnull,GIT_OPTIONAL_LOCKS="0")
    return env

def command(args,cwd=None):
    return subprocess.check_output([str(a) for a in args],cwd=cwd,env=clean_env(),
                                   stderr=subprocess.STDOUT,timeout=240,text=True).strip()

def checkout(path,revision):
    plain(path)
    require(re.fullmatch(r"[0-9a-f]{40}",revision) is not None,"commit required")
    require(command(["git","-C",path,"rev-parse","HEAD"])==revision,"checkout pin mismatch")
    require(not command(["git","-C",path,"status","--porcelain","--untracked-files=all"]),
            "checkout not clean")

def tools():
    result={}
    for name in ("ffmpeg","ffprobe"):
        path=shutil.which(name)
        require(path is not None,"media tool missing")
        p=Path(path).resolve()
        result[name]={"sha256":sha(p),"version":command([p,"-version"]).splitlines()[0]}
    return result

def wheel_info(p):
    # Wheel metadata, including third-party license notices, retained unmodified.
    from email.parser import BytesParser
    with zipfile.ZipFile(p) as z:
        names=[n for n in z.namelist() if n.endswith(".dist-info/METADATA")]
        require(len(names)==1,"wheel metadata")
        m=BytesParser().parsebytes(z.read(names[0]))
        name=m["Name"]
        version=m["Version"]
        require(name and version and re.fullmatch(r"[A-Za-z0-9_.-]+",name)
                and re.fullmatch(r"[A-Za-z0-9_.+!-]+",version),"wheel identity")
        return {"name":name,"version":version,"license_expression":m.get("License-Expression"),
                "license_files":[n for n in z.namelist() if ".dist-info/" in n and
                                 ("license" in n.lower() or "copying" in n.lower())]}

def build(a):
    phase("build_source"); require(a.commit==CORE,"integrated Core pin required"); checkout(a.source,a.commit)
    require(command(["git","-C",a.source,"rev-parse","HEAD^{tree}"])==CORE_TREE,"integrated Core tree mismatch")
    phase("build_renderer"); checkout(a.renderer,RENDERER)
    phase("build_engine"); checkout(a.engine,ENGINE)
    phase("build_runtime"); runtime=target()
    phase("build_payload")
    members={}
    for n in MODULES:
        p=a.source/"experiments"/n
        plain(p)
        members["app/"+n]=p
    members["app/launch.py"]=BOOT.with_name("launch.py")
    phase("build_wheels")
    wheels={}
    for p in sorted(a.wheels.iterdir()):
        require(p.is_file() and p.suffix==".whl","wheelhouse must contain only wheels")
        plain(p)
        info=wheel_info(p)
        canonical=re.sub(r"[-_.]+","-",info["name"]).lower()
        require(canonical not in wheels,"duplicate wheel distribution")
        wheels[canonical]=dict(info,file="wheels/"+p.name)
        members["wheels/"+p.name]=p
    require("montara-core" in wheels,"Core wheel missing")
    # Compare every packaged Core file with the same clean runtime checkout.
    expected={f.relative_to(a.source/"src").as_posix():sha(f) for f in (a.source/"src/montara_core").rglob("*") if f.is_file()}
    with zipfile.ZipFile(members[wheels["montara-core"]["file"]]) as wheel:
        names=[n for n in wheel.namelist() if n.startswith("montara_core/") and not n.endswith("/")]
        require(len(names)==len(set(names)) and set(names)==set(expected),"Core wheel file set mismatch")
        require(all(digest(wheel.read(n))==expected[n] for n in names),"Core wheel source bytes mismatch")
    if sys.platform=="win32":
        require(wheels.get("pywin32",{}).get("version")=="311","pywin32 pin")
    require(0<len(members)<MAX_FILES,"member limit")
    records={n:{"bytes":p.stat().st_size,"sha256":sha(p)} for n,p in members.items()}
    for n in records: filename(n)
    require(sum(v["bytes"] for v in records.values())<=MAX_BYTES,"package size")
    phase("build_tools")
    manifest={"format":1,"scope":"synthetic-laboratory-only","core_commit":a.commit,
              "core_tree":CORE_TREE,"tooling":{n:sha(BOOT.with_name(n)) for n in ("package.py","launch.py","test_package.py","test_installed_lifecycle.py")},
              "renderer_commit":RENDERER,"engine_commit":ENGINE,"runtime":runtime,
              "tools":tools(),"wheels":wheels,"files":records,
              "build_run":a.build_run}
    phase("build_archive")
    # ZIP metadata deterministic for same input files/manifest; no claim wheel reproducibility.
    with zipfile.ZipFile(a.output,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for n in sorted(members):
            entry=zipfile.ZipInfo(n,date_time=(2020,1,1,0,0,0))
            entry.compress_type=zipfile.ZIP_DEFLATED
            with members[n].open("rb") as src,z.open(entry,"w") as out:
                shutil.copyfileobj(src,out)
        z.writestr(zipfile.ZipInfo(MANIFEST,date_time=(2020,1,1,0,0,0)),encoded(manifest))
    print("PACKAGE_SHA256="+sha(a.output))
    print("PACKAGE_BUILT_NO_STATE_NO_CREDENTIALS=PASS")

def verify(archive,expected):
    phase("verify_archive")
    require(HEX.fullmatch(expected) and sha(archive)==expected,"archive digest mismatch")
    with zipfile.ZipFile(archive) as z:
        entries=z.infolist()
        require(0<len(entries)<=MAX_FILES and sum(x.file_size for x in entries)<=MAX_BYTES,
                "package limits")
        names=[x.filename for x in entries]
        require(len({n.casefold() for n in names})==len(names),"duplicate member")
        for x in entries:
            filename(x.filename)
            require(not x.is_dir() and stat.S_IFMT(x.external_attr>>16) in (0,stat.S_IFREG),"nonregular archive member")
        require(MANIFEST in names and z.getinfo(MANIFEST).file_size<=1024**2,"manifest size")
        m=json.loads(z.read(MANIFEST))
        require(m["format"]==1 and m["scope"]=="synthetic-laboratory-only" and
                m["core_commit"]==CORE and m["core_tree"]==CORE_TREE and
                m["renderer_commit"]==RENDERER and m["engine_commit"]==ENGINE and
                m["runtime"]==target() and m["tools"]==tools(),"package target mismatch")
        require(set(names)==set(m["files"])|{MANIFEST},"manifest member set")
        fixed={"app/"+n for n in MODULES}|{"app/launch.py"}
        wheelpaths={w["file"] for w in m["wheels"].values()}
        require(set(m["files"])==fixed|wheelpaths and
                all(re.fullmatch(r"wheels/[A-Za-z0-9_.+-]+\.whl",p) for p in wheelpaths),
                "package payload allowlist")
        for n,v in m["files"].items():
            require(set(v)=={"bytes","sha256"} and z.getinfo(n).file_size==v["bytes"]
                    and HEX.fullmatch(v["sha256"]),"member metadata")
            with z.open(n) as f:
                require(hashlib.file_digest(f,"sha256").hexdigest()==v["sha256"],"member digest")
    return m

def native_module(archive,expected):
    # Authenticated archive has already been checked. Reuse Compi's real ACL helper.
    if os.name!="nt":
        return None
    require(importlib.metadata.version("pywin32")=="311","bootstrap pywin32 311 required")
    with zipfile.ZipFile(archive) as z:
        raw=z.read("app/companion_h3_2/native_fs.py")
    require(digest(raw)==expected,"native helper digest mismatch")
    n=types.ModuleType("package_native_fs")
    exec(compile(raw,"verified-native-fs","exec"),n.__dict__)
    return n

def private(path,native,create=False):
    if native:
        import ctypes
        require(ctypes.windll.kernel32.GetDriveTypeW(str(path.anchor))==3,"local fixed drive required")
    if create:
        plain(path.parent)
        if native: native.make_private(path)
        else: path.mkdir(mode=0o700)
    plain(path)
    require(path.is_dir(),"private directory required")
    if native: native.verify_private(path)
    else:
        s=path.lstat()
        require(s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700,"private code root required")
    return path

def inventory(root,native,normalize=False):
    result={}
    total=0
    count=0
    for parent,dirs,files in os.walk(root,followlinks=False):
        for name in sorted(dirs+files):
            p=Path(parent)/name
            plain(p)
            rel=p.relative_to(root).as_posix()
            if rel==SEAL: continue
            s=p.lstat()
            require(stat.S_ISDIR(s.st_mode) or stat.S_ISREG(s.st_mode),"nonregular installed object")
            if normalize:
                if native: native.own_new(p)
                else: p.chmod(0o700 if p.is_dir() or s.st_mode&0o111 else 0o600)
            if native: native.verify_private(p)
            else:
                s=p.lstat()
                require(s.st_uid==os.getuid() and not s.st_mode&0o077,"installed permissions")
            count+=1
            require(count<=MAX_FILES,"installed entry limit")
            if p.is_dir():
                result[rel]={"directory":True}
            if p.is_file():
                total+=s.st_size
                require(total<=MAX_BYTES,"installed size limit")
                result[rel]={"bytes":s.st_size,"sha256":sha(p)}
    return result

def python_at(release):
    return release/"venv"/("Scripts/python.exe" if os.name=="nt" else "bin/python")

def install(a):
    m=verify(a.archive,a.sha256)
    phase("install_checkouts")
    checkout(a.renderer,m["renderer_commit"])
    checkout(a.engine,m["engine_commit"])
    phase("install_custody")
    native=native_module(a.archive,m['files']['app/companion_h3_2/native_fs.py']['sha256'])
    root=private(a.root,native,create=not a.root.exists())
    # No current pointer, no activation, no deletion of partial or old release.
    release=private(root/a.sha256,native,create=True)
    phase("install_extract")
    with zipfile.ZipFile(a.archive) as z:
        for name in sorted(set(m["files"])|{MANIFEST}):
            dest=release/name
            dest.parent.mkdir(parents=True,exist_ok=True)
            with z.open(name) as src,dest.open("xb") as out:
                shutil.copyfileobj(src,out)
    require(sha(a.archive)==a.sha256,"archive changed")
    for n,v in m["files"].items():
        require(sha(release/n)==v["sha256"],"extracted digest mismatch")
    # Final path from the start. Never relocate a venv.
    phase("install_venv")
    venv.EnvBuilder(with_pip=True,symlinks=False).create(release/"venv")
    py=python_at(release)
    wheel_paths=[release/w["file"] for w in m["wheels"].values()]
    phase("install_wheels")
    command([py,"-I","-B","-m","pip","install","--no-index","--no-deps","--no-compile","--no-cache-dir",*wheel_paths])
    command([py,"-I","-B","-m","pip","check"])
    for n,v in m["files"].items():
        require(sha(release/n)==v["sha256"],"package payload changed")
    phase("install_entrypoints")
    # Admission invokes only import/help, never pairing, discovery or render.
    for entry in ("pairing","lifecycle"):
        command([py,"-I","-B",release/"app/launch.py",entry,"--help"],cwd=root)
    phase("install_seal")
    sealed=inventory(release,native,normalize=True)
    record={"format":1,"archive_sha256":a.sha256,"manifest_sha256":sha(release/MANIFEST),
            "files":sealed}
    with (release/SEAL).open("xb") as f:
        f.write(encoded(record)); f.flush(); os.fsync(f.fileno())
    if native: native.own_new(release/SEAL)
    else: (release/SEAL).chmod(0o600)
    print("PACKAGE_INSTALLED_USER_CODE_ONLY=PASS")
    print("PACKAGE_RELEASE="+a.sha256)

def verify_installed(a):
    m=verify(a.archive,a.sha256)
    native=native_module(a.archive,m['files']['app/companion_h3_2/native_fs.py']['sha256'])
    root=private(a.root,native)
    release=private(root/a.sha256,native)
    p=plain(release/SEAL)
    require(p.is_file() and p.stat().st_size<=8*1024**2,"seal missing")
    if native: native.verify_private(p)
    else: require(p.stat().st_uid==os.getuid() and stat.S_IMODE(p.stat().st_mode)==0o600,"seal permissions")
    seal=json.loads(p.read_bytes())
    require(seal["format"]==1 and seal["archive_sha256"]==a.sha256
            and seal["manifest_sha256"]==digest(encoded(m))
            and inventory(release,native)==seal["files"],"installed inventory mismatch")
    for n,v in m["files"].items():
        require(seal["files"].get(n)==v,"installed payload mismatch")
    checkout(a.renderer,m["renderer_commit"]); checkout(a.engine,m["engine_commit"])
    return release

def main():
    parser=argparse.ArgumentParser(description="Companion experimental package; no production installation")
    sub=parser.add_subparsers(dest="action",required=True)
    b=sub.add_parser("build")
    b.add_argument("--source",type=Path,required=True)
    b.add_argument("--commit",required=True)
    b.add_argument("--wheels",type=Path,required=True)
    b.add_argument("--output",type=Path,required=True)
    b.add_argument("--build-run",required=True)
    for action in ("install","verify","preflight","run"):
        p=sub.add_parser(action)
        p.add_argument("--archive",type=Path,required=True)
        p.add_argument("--sha256",required=True)
        p.add_argument("--root",type=Path,required=True)
    sub.choices["run"].add_argument("--entry",choices=("pairing","lifecycle"),required=True)
    sub.choices["run"].add_argument("client_args",nargs=argparse.REMAINDER)
    for p in sub.choices.values():
        p.add_argument("--renderer",type=Path,required=True)
        p.add_argument("--engine",type=Path,required=True)
    a=parser.parse_args()
    if a.action=="build": build(a)
    elif a.action=="install": install(a)
    else:
        release=verify_installed(a)
        if a.action=="preflight":
            code=("import sys; from pathlib import Path; "
                  "from montara_core.adapters.zucker_engine import ZuckerEngineAdapter; "
                  "ZuckerEngineAdapter(Path(sys.argv[1]),Path(sys.argv[2])).preflight_native()")
            command([python_at(release),"-I","-B","-c",code,a.renderer,a.engine],cwd=a.root)
            print("INSTALLED_NATIVE_TOOLCHAIN_PREFLIGHT=PASS; RENDERS=0")
        print("INSTALLED_PACKAGE_VERIFIED=PASS",flush=True)
        if a.action=="run":
            args=a.client_args
            require(args and args[0]=="--","client arguments require -- separator")
            # Inherited terminal for local consent; no shell or auto-start.
            result=subprocess.run([str(python_at(release)),"-I","-B",str(release/"app/launch.py"),a.entry,*args[1:]],
                                  cwd=a.root,env=clean_env())
            raise SystemExit(result.returncode)

if __name__=="__main__":
    try: main()
    except PackageRefused as exc:
        print("PACKAGE_OPERATION_REFUSED phase="+PHASE+" reason="+str(exc),file=sys.stderr)
        raise SystemExit(1)
    except (OSError,ValueError,RuntimeError,KeyError,TypeError,subprocess.SubprocessError,zipfile.BadZipFile) as exc:
        print("PACKAGE_OPERATION_REFUSED phase="+PHASE+" class="+type(exc).__name__+"; preserve evidence; no retry or deletion",file=sys.stderr)
        raise SystemExit(1)
