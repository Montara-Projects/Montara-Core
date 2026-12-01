"""H3.7 successor: acquisition/closure checks reused from accredited profile; one installed gate."""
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
from types import SimpleNamespace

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

    # A separate bootstrap venv is only a build/ACL tool; never mutate the base.
    media=root/"media"
    private_env(root,git)
    historical=root/"historical-manifest.json"
    with historical.open("xb") as f: f.write(raw)
    lock={k:{"version":m["wheels"][k]["version"],"file":m["wheels"][k]["file"],
             **m["files"][m["wheels"][k]["file"]]} for k in sorted(m["wheels"]) if k!="montara-core"}
    need(len(lock)==22,"approved wheel closure count")
    emit("THIRD_PARTY_WHEEL_LOCK_JSON",json.dumps(lock,sort_keys=True,separators=(",",":")))
    bootstrap=root/"bootstrap"
    cmd([sys.executable,"-I","-B","-m","venv","--copies",bootstrap],root,180)
    py=bootstrap/"Scripts/python.exe"
    tools=root/"build-tools"; tools.mkdir()
    req=root/"build-requirements.txt"
    req.write_text("setuptools==75.8.2 --hash=sha256:558e47c15f1811c1fa7adbd0096669bf76c1d3f433f58324df69f3f5ecac4e8f\n"
                   "wheel==0.45.1 --hash=sha256:708e7481cc80179af0e556bbf0cc00b8444c7321e2700b8d8580231d13017248\n",encoding="ascii")
    cmd([py,"-I","-B","-m","pip","--isolated","download","--index-url","https://pypi.org/simple",
         "--no-deps","--only-binary=:all:","--require-hashes","--dest",tools,"-r",req],root,180)
    expected_tools={"setuptools-75.8.2-py3-none-any.whl":"558e47c15f1811c1fa7adbd0096669bf76c1d3f433f58324df69f3f5ecac4e8f",
                    "wheel-0.45.1-py3-none-any.whl":"708e7481cc80179af0e556bbf0cc00b8444c7321e2700b8d8580231d13017248"}
    need({p.name:sha(p) for p in tools.iterdir()}==expected_tools,"build tool identities")
    emit("BUILD_TOOLS_LOCK_JSON",json.dumps(expected_tools,sort_keys=True))
    cmd([py,"-I","-B","-m","pip","--isolated","install","--no-index","--no-deps","--no-compile",
         *sorted(tools.iterdir()),wheelroot/PurePosixPath(m["wheels"]["pywin32"]["file"]).name],root,180)
    # Build exactly once from a disposable copy of the clean pinned checkout.
    srczip=root/"client-build.zip"
    cmd([git,"-C",source,"archive","--format=zip","--output="+str(srczip),"HEAD"],root)
    builddir=root/"client-build"; builddir.mkdir()
    with zipfile.ZipFile(srczip) as z:
        mm=members(z)
        z.extractall(builddir)
    os.environ["SOURCE_DATE_EPOCH"]=cmd([git,"-C",source,"show","-s","--format=%ct","HEAD"],root)
    cmd([py,"-I","-B","-m","pip","--isolated","wheel","--no-index","--no-build-isolation","--no-deps",
         "--wheel-dir",wheelroot,builddir],root,240)
    need(len(list(wheelroot.iterdir()))==23,"new wheel closure count")
    checkout(git,source,CORE,TREE)
    subprocess.run([str(py),"-I","-B",str(Path(__file__).resolve()),"assemble",
                    str(root),str(source),str(renderer),str(engine),str(git)],
                    executable=str(py),cwd=root,check=True,timeout=900)
    need(inventory(root/"runtime")==runtime,"runtime bytes changed")
    for name,h in AV.items():
        need(sha(media/(name+".exe"))==h and (media/(name+".exe")).stat().st_size==AV_BYTES[name],"AV changed")
    need(sha(media/"LICENSE")==LICENSE_HASH,"license changed")
    checkout(git,source,CORE,TREE); checkout(git,renderer,RENDERER); checkout(git,engine,ENGINE)
    emit("SUCCESSOR_RUNTIME_AND_PINS_UNCHANGED","PASS")
    emit("SUCCESSOR_SCRATCH_PASS","AV_RENDERS=0; PUBLIC_BINARY_UPLOADS=0; HUMAN_INSTALLATION=0")

def private_env(root,git):
    # Process-only PATH; no user/global changes. Git is the exact runner prerequisite, not a human installer dependency.
    os.environ["PATH"]=os.pathsep.join(map(str,[root/"media",root/"runtime",git.parent,
                       Path(os.environ["SystemRoot"])/"System32",Path(os.environ["SystemRoot"])]))
    for name in ("home","tmp"):
        p=root/name
        if not p.exists(): p.mkdir()
        plain(p)
    os.environ.update(HOME=str(root/"home"),USERPROFILE=str(root/"home"),TEMP=str(root/"tmp"),TMP=str(root/"tmp"),
                      PIP_CONFIG_FILE=os.devnull,PIP_DISABLE_PIP_VERSION_CHECK="1",
                      PYTHONDONTWRITEBYTECODE="1")
    for name in AV:
        need(Path(shutil.which(name) or "").resolve()==root/"media"/(name+".exe"),"private AV resolution")
    need(Path(shutil.which("git") or "").resolve()==git,"runner Git resolution")

def assemble(root,source,renderer,engine,git):
    need(sys.flags.isolated and sys.flags.dont_write_bytecode,"isolated bootstrap required")
    need(Path(sys.prefix).resolve()==root/"bootstrap" and
         Path(sys._base_executable).resolve()==root/"runtime/python.exe","bootstrap identity")
    # Only tooling directory imported here, not application or Core source.
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import package as pkg
    import test_installed_lifecycle as gate
    need(Path(pkg.__file__).resolve()==Path(__file__).with_name("package.py").resolve(),"package origin")
    need(Path(gate.__file__).resolve()==Path(__file__).with_name("test_installed_lifecycle.py").resolve(),"gate origin")
    output=root/"companion-successor.zip"
    a=SimpleNamespace(source=source,commit=CORE,wheels=root/"wheels",output=output,
        build_run=os.environ["GITHUB_RUN_ID"]+"-"+os.environ["GITHUB_RUN_ATTEMPT"],
        historical_manifest=root/"historical-manifest.json",renderer=renderer,engine=engine)
    pkg.build(a)
    h=pkg.sha(output)
    a.archive=output; a.sha256=h; a.root=root/"slots"
    m=pkg.verify(output,h)
    native=pkg.native_module(output,m["files"]["app/companion_h3_2/native_fs.py"]["sha256"])
    native.verify_private(root)
    for name in ("runtime","media","wheels","bootstrap"):
        directory=root/name
        native.own_new(directory)
        pkg.inventory(directory,native,normalize=True)
    emit("PRIVATE_PROVISIONED_TREE_ACL","PASS")
    # Code and scratch/state roots created with native private ACL; slot venv created in final path.
    scratch=pkg.private(root/"gate",native,create=True)
    state=pkg.private(root/"external-state",native,create=True)
    marker=state/"preserved.marker"
    with marker.open("xb") as f: f.write(b"synthetic external state; preserve")
    native.own_new(marker)
    before=pkg.sha(marker)
    # Refuse wrong archive identity before creating a slot (new manifest/profile boundary).
    try: pkg.verify(output,"0"*64)
    except pkg.PackageRefused: pass
    else: raise RuntimeError("wrong archive digest admitted")
    need(not a.root.exists(),"unexpected slot before admission")
    pkg.install(a)
    release=pkg.verify_installed(a)
    py=pkg.python_at(release)
    need(Path(py).is_file(),"slot venv missing")
    # Actual installed wheel preflight, not source fixture as a substitute.
    code=("import sys; from pathlib import Path; import montara_core;"
          "assert Path(montara_core.__file__).resolve().is_relative_to(Path(sys.prefix).resolve());"
          "from montara_core.adapters.zucker_engine import ZuckerEngineAdapter;"
          "ZuckerEngineAdapter(Path(sys.argv[1]),Path(sys.argv[2])).preflight_native()")
    pkg.command([py,"-I","-B","-c",code,renderer,engine],cwd=scratch)
    emit("INSTALLED_NATIVE_TOOLCHAIN_PREFLIGHT","PASS; RENDERS=0")
    # One Compi gate, no second build or historical matrix.
    gate.test(release,py,renderer,engine,scratch,source=source)
    need(pkg.verify_installed(a)==release,"post-gate slot verification")
    need(pkg.sha(marker)==before,"external state changed")
    emit("VERIFIED_SLOT_RESELECTION_EXTERNAL_STATE","PASS; NO_VERSION_DOWNGRADE")
    # Preserve only sanitized metadata/digests, not binaries, on public runner output.
    with zipfile.ZipFile(output) as z:
        raw=z.read("manifest.json")
    emit("SUCCESSOR_ARCHIVE_BYTES",output.stat().st_size)
    emit("SUCCESSOR_ARCHIVE_SHA256",h)
    emit("SUCCESSOR_MANIFEST_SHA256",digest(raw))
    emit("SUCCESSOR_MANIFEST_JSON",raw.decode("ascii").strip())
    emit("SUCCESSOR_CUSTODY","SCRATCH_ONLY; RECIPE_AND_METADATA; NO_BINARY_UPLOAD")

if __name__=="__main__":
    if len(sys.argv)!=7 or sys.argv[1] not in ("prepare","assemble"):
        raise SystemExit("explicit mode and five paths required")
    if os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("RUNNER_OS")!="Windows":
        raise SystemExit("runner only")
    (prepare if sys.argv[1]=="prepare" else assemble)(*[Path(x).resolve() for x in sys.argv[2:]])
