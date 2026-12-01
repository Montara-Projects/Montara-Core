"""Dependency-only Windows profile gate; metadata/preflight only, no media or package build."""
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path, PurePosixPath
import platform
import shutil
import stat
import subprocess
import sys
import zipfile

CORE="8acd735d5699cdbfa1917437bb158bbec8bae2f5"
TREE="b529cf5e5b6e3b630fff3f7104250a0cb0e4b516"
RENDERER="1fb15f87eb8df9e1ac08123fb7a8e79ffad1c24d"
ENGINE="9af275b18535005e36bd289a68ceb4a1d2f6c506"
PYTHON="4d6f5f81a4bca11191c4c7c6b43632694d0a4ce74e068619d8fdc161d469859a"
WRAPPER="45eef0942b43380f7d5ba250ddbe9aa01b9aa72671ceb86b53584f05ca6709c4"
ZIP="bf975e7dba647d72581e1a3caa79dcb6276aed72518efd2fc880f5e8bf04bcff"
MANIFEST="39b09b9f6dcea3aa4612bc60440273b6bb096321acc281a925867f37b8f33dc6"
GYAN="b9bbbb3acece000cbeec994f856649354e52c773807841e78908374b24d658fd"
# Historical manifest hashes refer to the PATH-resolved executables, not proven real AV bytes.
HISTORICAL_AV={"ffmpeg":"334c24273d8ddb1ed3d7e3232222d3072c8978a3f2ce1a1a132e1e8767d24aa4",
               "ffprobe":"f295a3ddf79bb137b54ae88040ee7c03e847ad39ee3da7d1b6e0facdeaa5ecc7"}
# Real Gyan 9.1 payload: provenance run46540678270; Eugenia ACK7295929911, Alfred GO7295978761.
AV={"ffmpeg":"ed8f66cb877087a96f5bbb40a2944f0e764f2ad8870d5cb647360d912e62bc07",
    "ffprobe":"df0199f606faa88e9ad192732a7c3987acfb647663534c297772e17730611a08"}
AV_BYTES={"ffmpeg":110590976,"ffprobe":110374912}
LICENSE_HASH="8ceb4b9ee5adedde47b31e975c1d90c73ad27b6b165a1dcd80c7c545eb65b903"
RUNTIME_TREE="b878bbedc91c97430f5e97323f6b81fc366d83799a9426999db05c6b7274e5eb"
LIMIT=2*1024**3

def need(ok,msg):
    if not ok:
        raise RuntimeError(msg)

def sha(p):
    with p.open("rb") as f: return hashlib.file_digest(f,"sha256").hexdigest()

def digest(b): return hashlib.sha256(b).hexdigest()

def emit(key,val): print(key+"="+str(val),flush=True)

def cmd(args,cwd,timeout=120):
    executable=Path(args[0])
    need(executable.is_absolute() and executable.is_file(),"absolute executable absent: "+executable.name)
    return subprocess.check_output([str(x) for x in args],executable=str(executable),cwd=cwd,
        stderr=subprocess.STDOUT,timeout=timeout,text=True,encoding="utf-8",errors="replace").strip()

def plain(p):
    need(p.is_absolute() and p.resolve()==p,"noncanonical path")
    for x in (*reversed(p.parents),p):
        st=x.lstat()
        need(not stat.S_ISLNK(st.st_mode) and not getattr(st,"st_file_attributes",0)&0x400,"reparse")
    return p

def members(z):
    infos=z.infolist()
    need(0<len(infos)<=30000 and sum(x.file_size for x in infos)<=LIMIT,"archive bounds")
    names={}
    for x in infos:
        n=x.filename
        p=PurePosixPath(n.rstrip("/"))
        need(not p.is_absolute() and p.as_posix()==n.rstrip("/") and "\\" not in n and ":" not in n
             and all(v not in (".","..") and not v.endswith(("."," ")) for v in p.parts),"unsafe ZIP path")
        need(n.casefold() not in names,"duplicate member")
        need(stat.S_IFMT(x.external_attr>>16) in (0,stat.S_IFREG,stat.S_IFDIR),"nonregular ZIP member")
        names[n.casefold()]=x
    return {x.filename:x for x in infos}

def extract(z,name,dest):
    need(not z.getinfo(name).is_dir(),"file required")
    with z.open(name) as a,dest.open("xb") as b: shutil.copyfileobj(a,b)
    return sha(dest)

def inventory(root):
    records={}
    for p in sorted(root.rglob("*")):
        plain(p)
        if p.is_file():
            records[p.relative_to(root).as_posix()]={"bytes":p.stat().st_size,"sha256":sha(p)}
        else: need(p.is_dir(),"unexpected runtime object")
    return records

def tree_hash(records):
    return digest(json.dumps(records,sort_keys=True,separators=(",",":")).encode("ascii"))

def checkout(git,root,rev,tree=None):
    plain(root)
    need(cmd([git,"-C",root,"rev-parse","HEAD"],root)==rev,"checkout revision")
    if tree: need(cmd([git,"-C",root,"rev-parse","HEAD^{tree}"],root)==tree,"checkout tree")
    need(not cmd([git,"-C",root,"-c","core.fsmonitor=false","status","--porcelain","--untracked-files=all"],root),"dirty checkout")

def prepare(root,source,renderer,engine,git):
    need(sys.platform=="win32" and platform.machine().lower()=="amd64" and
         sys.version_info[:3]==(3,12,10),"wrong interpreter")
    need(Path(sys._base_executable).resolve()==(root/"runtime/python.exe").resolve(),"global Python")
    plain(root); plain(root/"runtime")
    runtime=inventory(root/"runtime")
    emit("RUNTIME_TREE_SHA256",tree_hash(runtime))
    emit("RUNTIME_FILE_COUNT",len(runtime))
    base=sha(root/"runtime/python.exe")
    emit("PYTHON_BASE_MATCH_HISTORICAL",str(base==PYTHON).lower())
    need(base==PYTHON and len(runtime)==1322 and tree_hash(runtime)==RUNTIME_TREE,
         "private Python differs from accredited candidate")
    emit("PYTHON_CANDIDATE_SHA256",base)
    plain(git)
    need(git.name.lower()=="git.exe" and git.is_file(),"runner Git executable absent")
    emit("RUNNER_GIT_SHA256",sha(git)); emit("RUNNER_GIT_VERSION",cmd([git,"--version"],root))
    checkout(git,source,CORE,TREE); checkout(git,renderer,RENDERER); checkout(git,engine,ENGINE)
    emit("CORE_AND_EXTERNAL_CHECKOUTS","PASS")
    media=root/"media"; media.mkdir()
    need((root/"ffmpeg-9.1.zip").stat().st_size==119467219 and sha(root/"ffmpeg-9.1.zip")==GYAN,"Gyan digest/size")
    with zipfile.ZipFile(root/"ffmpeg-9.1.zip") as z:
        mm=members(z)
        for name,expected in AV.items():
            member="ffmpeg-9.1-essentials_build/bin/"+name+".exe"
            found=[n for n in mm if n.endswith("/bin/"+name+".exe")]
            need(found==[member] and mm[member].file_size==AV_BYTES[name],"missing/duplicate AV tool or size mismatch")
            dest=media/(name+".exe")
            need(extract(z,member,dest)==expected and dest.stat().st_size==AV_BYTES[name],
                 "AV binary differs from agreed real payload; stop before execution")
            emit("GYAN_REAL_MEMBER_"+name.upper(),f"{dest.stat().st_size}; {expected}")
        license_member="ffmpeg-9.1-essentials_build/LICENSE"
        need(mm[license_member].file_size==35147 and
             extract(z,license_member,media/"LICENSE")==LICENSE_HASH,"Gyan license mismatch")
    emit("GYAN_REAL_BINARIES_AND_LICENSE","PASS; PROVENANCE_RUN=46540678270")
    need(sha(root/"historical.zip")==WRAPPER,"historical wrapper digest")
    inner=root/"historical-inner.zip"
    with zipfile.ZipFile(root/"historical.zip") as outer:
        need(set(members(outer))=={"companion-lab.zip","companion-lab.sha256","companion-lab.manifest.json"},"wrapper members")
        need(extract(outer,"companion-lab.zip",inner)==ZIP,"historical ZIP digest")
        need(outer.getinfo("companion-lab.sha256").file_size<=128,"sidecar bounds")
        need(outer.read("companion-lab.sha256").decode("ascii").strip()==ZIP,"sidecar")
        need(outer.getinfo("companion-lab.manifest.json").file_size<=1024**2,"manifest bounds")
        raw=outer.read("companion-lab.manifest.json")
        need(digest(raw)==MANIFEST,"historical manifest digest")
    m=json.loads(raw)
    need(m["core_commit"]=="7176e73eab5e7b14fe590e24b3d5f973ca3a244a" and
         m["renderer_commit"]==RENDERER and m["engine_commit"]==ENGINE and
         m["runtime"]["python_sha256"]==PYTHON and m["runtime"]["machine"]=="amd64","historical manifest pins")
    for name,h in HISTORICAL_AV.items():
        need(m["tools"][name]["sha256"]==h,"historical tool manifest identity")
    emit("HISTORICAL_TOOL_HASHES_PRESERVED","PASS; NOT REAL PAYLOAD PINS")
    wheelroot=root/"wheels"; wheelroot.mkdir()
    wheelpaths={w["file"] for k,w in m["wheels"].items() if k!="montara-core"}
    need(m["wheels"]["pywin32"]["version"]=="311","pywin32 pin")
    with zipfile.ZipFile(inner) as z:
        mm=members(z)
        need(set(mm)==set(m["files"])|{"manifest.json"},"inner set")
        need(z.read("manifest.json")==raw,"inner manifest")
        for n,v in m["files"].items():
            need(mm[n].file_size==v["bytes"],"member size")
            with z.open(n) as stream:
                need(hashlib.file_digest(stream,"sha256").hexdigest()==v["sha256"],"member digest")
            if n in wheelpaths:
                need(n.startswith("wheels/") and len(PurePosixPath(n).parts)==2 and n.endswith(".whl"),"wheel path")
                need(extract(z,n,wheelroot/PurePosixPath(n).name)==v["sha256"],"wheel rehash")
    need(len(list(wheelroot.iterdir()))==len(wheelpaths),"wheel set")
    emit("HISTORICAL_THIRD_PARTY_WHEELS_VERIFIED",len(wheelpaths))
    emit("HISTORICAL_CORE_WHEEL_EXCLUDED","PASS")
    # Use only private AV paths, private interpreter, validated runner Git, and OS essentials.
    os.environ["PATH"]=os.pathsep.join(map(str,[media,root/"runtime",git.parent,
                       Path(os.environ["SystemRoot"])/"System32",Path(os.environ["SystemRoot"])]))
    versions={}
    for name in AV:
        tool=media/(name+".exe")
        need(Path(shutil.which(name) or "").resolve()==tool.resolve(),"wrong media resolution")
        lines=cmd([tool,"-version"],root).splitlines()
        need(lines[0]==m["tools"][name]["version"],"AV version mismatch")
        config=[line for line in lines if line.startswith("configuration:")]
        need(len(config)==1 and "--enable-libx264" in config[0].split(),"AV configuration missing libx264")
        versions[name]=lines[0]
        emit("PRIVATE_"+name.upper()+"_VERSION",lines[0])
        emit("PRIVATE_"+name.upper()+"_CONFIG",config[0])
    encoders=cmd([media/"ffmpeg.exe","-hide_banner","-encoders"],root)
    need(all(any(name in line.split() for line in encoders.splitlines()) for name in ("libx264","aac")),
         "required encoders unavailable")
    emit("PRIVATE_AV_ENCODERS","PASS; libx264,aac")
    emit("PRIVATE_AV_RESOLUTION","PASS")
    os.environ["PIP_CONFIG_FILE"]=os.devnull
    os.environ["PIP_DISABLE_PIP_VERSION_CHECK"]="1"
    os.environ["PIP_NO_INDEX"]="1"
    os.environ["PYTHONDONTWRITEBYTECODE"]="1"
    emit("ENSUREPIP_VERSION",cmd([sys.executable,"-I","-B","-m","ensurepip","--version"],root))
    # No relocation, no global packages.
    venv=root/"venv"
    need(not venv.exists(),"venv already exists")
    cmd([sys.executable,"-I","-B","-m","venv","--copies",venv],root,180)
    py=venv/"Scripts/python.exe"
    cmd([py,"-I","-B","-m","pip","install","--no-index","--no-deps","--no-compile","--no-cache-dir",
         *sorted(wheelroot.iterdir())],root,240)
    emit("PIP_CHECK",cmd([py,"-I","-B","-m","pip","check"],root))
    expected={k:w["version"] for k,w in m["wheels"].items() if k!="montara-core"}
    evidence=root/"expected.json"
    with evidence.open("x",encoding="ascii") as f: json.dump(expected,f,sort_keys=True)
    subprocess.run([str(py),"-I","-B",str(Path(__file__).resolve()),"probe",
                    str(root),str(source),str(renderer),str(engine),str(git),base],executable=str(py),cwd=root,check=True,timeout=240)
    need(inventory(root/"runtime")==runtime,"runtime bytes changed")
    for name,h in AV.items():
        need(sha(media/(name+".exe"))==h and (media/(name+".exe")).stat().st_size==AV_BYTES[name],"AV changed")
    need(sha(media/"LICENSE")==LICENSE_HASH,"license changed")
    emit("AV_FINAL_REHASH","PASS")
    checkout(git,source,CORE,TREE); checkout(git,renderer,RENDERER); checkout(git,engine,ENGINE)
    emit("RUNTIME_AND_PINS_UNCHANGED","PASS")
    emit("PROFILE_GATE_PASS","RUNNER_ONLY; PACKAGE_BUILDS=0; AV_RENDERS=0")

def probe(root,source,renderer,engine,git,base):
    import ctypes
    import ssl
    import sqlite3
    import ensurepip
    need(sys.version_info[:3]==(3,12,10) and sys.prefix!=sys.base_prefix,"not private venv")
    need(Path(sys.prefix).resolve()==(root/"venv").resolve() and
         Path(sys._base_executable).resolve()==(root/"runtime/python.exe").resolve() and
         sha(Path(sys._base_executable).resolve())==base,"venv base mismatch")
    need(ctypes.sizeof(ctypes.c_void_p)==8,"ABI not 64-bit")
    expected=json.loads((root/"expected.json").read_text(encoding="ascii"))
    for name,version in expected.items():
        need(importlib.metadata.version(name)==version,"installed wheel version mismatch")
        loc=Path(importlib.metadata.distribution(name).locate_file("")).resolve()
        need(loc.is_relative_to(root/"venv"),"global distribution")
    import numpy,scipy,cv2,PIL,cryptography,jwt,win32api,win32security,win32file,win32job
    for module in (numpy,scipy,cv2,PIL,cryptography,jwt,win32api,win32security,win32file,win32job):
        need(Path(module.__file__).resolve().is_relative_to(root/"venv"),"global native dependency")
    from contextlib import closing
    with closing(sqlite3.connect(":memory:")) as db:
        need(db.execute("select 42").fetchone()==(42,),"SQLite probe")
    need(ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).minimum_version>=ssl.TLSVersion.TLSv1_2,"SSL default")
    emit("PRIVATE_VENV_ABI_SSL_SQLITE_PYWIN32","PASS")
    sys.path[:0]=[str(source/"experiments/companion_h3_2"),str(source/"src")]
    import native_fs
    need(Path(native_fs.__file__).resolve()==source/"experiments/companion_h3_2/native_fs.py","ACL helper origin")
    native_fs.verify_private(root)
    need(ctypes.windll.kernel32.GetDriveTypeW(str(root.anchor))==3,"local fixed drive")
    for dirname in ("runtime","media","venv","wheels"):
        directory=root/dirname
        native_fs.own_new(directory)
        for parent,dirs,files in os.walk(directory,followlinks=False):
            for name in sorted(dirs+files): native_fs.own_new(Path(parent)/name)
    check=root/"acl-probe"
    native_fs.make_private(check)
    with closing(native_fs.Directory(check)) as d:
        with native_fs.open_file(d,"probe.txt",write=True) as f: f.write(b"synthetic ACL only")
        with native_fs.open_file(d,"probe.txt") as f: need(f.read()==b"synthetic ACL only","ACL readback")
        native_fs.unlink(d,"probe.txt")
    check.rmdir()
    emit("PRIVATE_ACL_NATIVE_READBACK","PASS")
    for name in AV:
        need(Path(shutil.which(name) or "").resolve()==(root/"media"/(name+".exe")).resolve(),"venv AV resolution")
    need(Path(shutil.which("git") or "").resolve()==git.resolve(),"venv Git resolution")
    from montara_core.adapters.zucker_engine import ZuckerEngineAdapter
    import montara_core.adapters.zucker_engine as module
    need(Path(module.__file__).resolve()==source/"src/montara_core/adapters/zucker_engine.py","Core source origin")
    result=ZuckerEngineAdapter(renderer,engine).preflight_native()
    need(result["engine_revision"]==ENGINE and result["renderer_revision"]==RENDERER,"adapter pins")
    emit("NATIVE_PREFLIGHT","PASS; SOURCE_FIXTURE_ONLY; RENDERS=0")
    emit("DEPENDENCY_PROFILE_JSON",json.dumps({"python_version":platform.python_version(),
        "python_sha256":base,"historical_python_match":base==PYTHON,"ssl":ssl.OPENSSL_VERSION,
        "sqlite":sqlite3.sqlite_version,"ensurepip":ensurepip.version(),"wheels":expected,
        "media":AV,"media_bytes":AV_BYTES,"gyan_zip_sha256":GYAN,"historical_media_path_hashes":HISTORICAL_AV,
        "license_sha256":LICENSE_HASH,"provenance_run":46540678270,"runtime_tree_sha256":RUNTIME_TREE,
        "core":CORE,"core_tree":TREE,"renderer":RENDERER,"engine":ENGINE,
        "scope":"runner source preflight, not installed package or Win10 human"},sort_keys=True))

if __name__=="__main__":
    if len(sys.argv)==8 and sys.argv[1]=="probe":
        probe(*[Path(x).resolve() for x in sys.argv[2:7]],sys.argv[7])
    elif len(sys.argv)==7 and sys.argv[1]=="prepare":
        emit("GATE_ENTRY","prepare; argc=6")
        prepare(*[Path(x).resolve() for x in sys.argv[2:]])
    else:
        print(f"GATE_ENTRY_INVALID argc={len(sys.argv)-1}; expected prepare+5 or probe+6",file=sys.stderr,flush=True)
        raise SystemExit(2)
