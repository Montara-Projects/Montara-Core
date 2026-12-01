"""Proposed H3.8 Windows FER laboratory provisioning; no auto-start, pairing or render.

Reuse the exact H3.7 helper/packaging logic, inputs and pins. This is a new
candidate on the host, not the scratch ZIP. Invoke only from reviewed
prepare-fer.ps1 after explicit human authorization; no global installation.
"""
import os
import sys
import json
import platform
import shutil
import subprocess
import zipfile
import hashlib
from pathlib import Path, PurePosixPath
from types import SimpleNamespace

HERE=Path(__file__).resolve().parent
H37=HERE.parent/"companion-h3.7"
sys.path.insert(0,str(H37))
from successor import (need,sha,digest,emit,cmd,plain,members,extract,inventory,tree_hash,checkout,private_env,
    CORE,TREE,RENDERER,ENGINE,PYTHON,WRAPPER,ZIP,MANIFEST,GYAN,HISTORICAL_AV,AV,AV_BYTES,LICENSE_HASH,RUNTIME_TREE)
import package as pkg

GIT_ZIP="4a92850b6e917da4fd010669b614b55dccf5b0ec333a534cc4be4700dfefdafd"
GIT_EXE="177bc8a9af84fa3a400c694c975fda731d048279c074e1a93947ce8b067ebb48"
LOCK_SHA="913ba0dbd243a171600dae6fc833e9be02acdbec376c83cbec3dd20685ec439f"
RENDERER_TREE="08d1f8698f105b3dd5d972880a15b810b751f55f"
ENGINE_TREE="6f128e48e8691b613e8694ef9de14386bbcb7cda"

def verify_sources(git,source,renderer,engine,recipe,recipe_commit,recipe_tree):
    checkout(git,source,CORE,TREE)
    checkout(git,renderer,RENDERER,RENDERER_TREE)
    checkout(git,engine,ENGINE,ENGINE_TREE)
    checkout(git,recipe,recipe_commit,recipe_tree)

# Acquisition checks carried over from H3.7 successor.py, no invocation of its CI gate.
def prepare(root,source,renderer,engine,git,recipe_commit,recipe_tree):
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
    need(sha(git)==GIT_EXE and cmd([git,"--version"],root)=="git version 2.56.1.windows.1","private Git identity")
    need(sha(root/"mingit.zip")==GIT_ZIP and (root/"mingit.zip").stat().st_size==39849768,"private Git archive")
    git_inventory=inventory(root/"git")
    emit("PRIVATE_GIT_TREE_SHA256",tree_hash(git_inventory))
    verify_sources(git,source,renderer,engine,root/"checkouts/recipe",recipe_commit,recipe_tree)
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
    approved=Path(__file__).with_name("wheel-lock.json")
    need(sha(approved)==LOCK_SHA,"approved lock digest")
    approved=json.loads(approved.read_bytes())
    need(len(lock)==22 and lock==approved["third_party_wheels"],"approved wheel closure differs")
    emit("THIRD_PARTY_WHEEL_LOCK_JSON",json.dumps(lock,sort_keys=True,separators=(",",":")))
    bootstrap=root/"bootstrap"
    cmd([sys.executable,"-I","-B","-m","venv","--copies",bootstrap],root,180)
    py=bootstrap/"Scripts/python.exe"
    tools=root/"build-tools"; tools.mkdir()
    req=root/"build-requirements.txt"
    req.write_text("setuptools==75.8.2 --hash=sha256:558e47c15f1811c1fa7adbd0096669bf76c1d3f433f58324df69f3f5ecac4e8f\n"
                   "wheel==0.45.1 --hash=sha256:708e7481cc80179af0e556bbf0cc00b8444c7321e2700b8d8580231d13017248\n",encoding="ascii")
    cmd([py,"-I","-B","-m","pip","--isolated","download","--no-cache-dir","--index-url","https://pypi.org/simple",
         "--no-deps","--only-binary=:all:","--require-hashes","--dest",tools,"-r",req],root,180)
    expected_tools={"setuptools-75.8.2-py3-none-any.whl":"558e47c15f1811c1fa7adbd0096669bf76c1d3f433f58324df69f3f5ecac4e8f",
                    "wheel-0.45.1-py3-none-any.whl":"708e7481cc80179af0e556bbf0cc00b8444c7321e2700b8d8580231d13017248"}
    need({p.name:sha(p) for p in tools.iterdir()}==expected_tools,"build tool identities")
    emit("BUILD_TOOLS_LOCK_JSON",json.dumps(expected_tools,sort_keys=True))
    cmd([py,"-I","-B","-m","pip","--isolated","install","--no-cache-dir","--no-index","--no-deps","--no-compile",
         *sorted(tools.iterdir()),wheelroot/PurePosixPath(m["wheels"]["pywin32"]["file"]).name],root,180)
    # Build exactly once from a disposable copy of the clean pinned checkout.
    srczip=root/"client-build.zip"
    cmd([git,"-C",source,"archive","--format=zip","--output="+str(srczip),"HEAD"],root)
    builddir=root/"client-build"; builddir.mkdir()
    with zipfile.ZipFile(srczip) as z:
        mm=members(z)
        z.extractall(builddir)
    os.environ["SOURCE_DATE_EPOCH"]=cmd([git,"-C",source,"show","-s","--format=%ct","HEAD"],root)
    cmd([py,"-I","-B","-m","pip","--isolated","wheel","--no-cache-dir","--no-index","--no-build-isolation","--no-deps",
         "--wheel-dir",wheelroot,builddir],root,240)
    need(len(list(wheelroot.iterdir()))==23,"new wheel closure count")
    checkout(git,source,CORE,TREE)
    subprocess.run([str(py),"-I","-B",str(Path(__file__).resolve()),"assemble",str(root),recipe_commit,recipe_tree],
        executable=str(py),cwd=root,check=True,timeout=900)
    need(inventory(root/"runtime")==runtime and inventory(root/"git")==git_inventory,"base runtime or Git changed")
    for name,h in AV.items():
        need(sha(media/(name+".exe"))==h and (media/(name+".exe")).stat().st_size==AV_BYTES[name],"AV changed")
    need(sha(media/"LICENSE")==LICENSE_HASH,"license changed")
    verify_sources(git,source,renderer,engine,root/"checkouts/recipe",recipe_commit,recipe_tree)
    pending=root/"candidate.pending.json"
    need(pending.is_file() and not (root/"candidate.json").exists(),"candidate record admission")
    record=json.loads(pending.read_bytes())
    need(record["archive_sha256"]==sha(root/"companion-local.zip") and
         record["manifest_sha256"]==sha(root/"candidate-manifest.json") and
         record["installed_seal_sha256"]==sha(root/record["slot_relative_path"]/"installed.json"),
         "post-install record integrity")
    pending.rename(root/"candidate.json")
    emit("FER_CANDIDATE_JSON",json.dumps(record,sort_keys=True,separators=(",",":")))
    emit("LOCAL_CANDIDATE_PREPARED","PASS; NO_RENDER; NO_PAIRING; NO_AUTOSTART")

def assemble(root,recipe_commit,recipe_tree):
    need(sys.flags.isolated and sys.flags.dont_write_bytecode,"isolated bootstrap required")
    need(Path(sys.prefix).resolve()==root/"bootstrap" and Path(sys._base_executable).resolve()==root/"runtime/python.exe","bootstrap identity")
    source,renderer,engine=(root/"checkouts"/name for name in ("core","renderer","engine"))
    git=root/"git/cmd/git.exe"
    private_env(root,git)
    verify_sources(git,source,renderer,engine,root/"checkouts/recipe",recipe_commit,recipe_tree)
    archive=root/"companion-local.zip"
    a=SimpleNamespace(source=source,commit=CORE,wheels=root/"wheels",output=archive,
        build_run="FER-H38-local-"+recipe_commit[:12],
        historical_manifest=root/"historical-manifest.json",renderer=renderer,engine=engine)
    pkg.build(a)
    h=pkg.sha(archive)
    a.archive=archive;a.sha256=h;a.root=root/"slots"
    m=pkg.verify(archive,h)
    native=pkg.native_module(archive,m["files"]["app/companion_h3_2/native_fs.py"]["sha256"])
    native.verify_private(root)
    # Normalize only freshly created V2 objects under private root. No selected originals or V1 paths.
    for name in ("runtime","media","git","wheels","bootstrap","checkouts"):
        p=root/name
        native.own_new(p)
        pkg.inventory(p,native,normalize=True)
    state=pkg.private(root/"state",native,create=True)
    scratch=pkg.private(root/"experiment",native,create=True)
    need(not a.root.exists(),"existing slot root refused")
    pkg.install(a)
    slot=pkg.verify_installed(a)
    py=pkg.python_at(slot)
    # Reuse only H3.7 installed origin/ABI/profile helpers, never its lifecycle gate.
    code=("import sys,ssl,sqlite3; from pathlib import Path; "
          "sys.path.insert(0,sys.argv[1]); import test_installed_lifecycle as t; "
          "slot=Path(sys.argv[2]); t.installed(slot); t.profile(slot,full=True); "
          "from montara_core.adapters.zucker_engine import ZuckerEngineAdapter; "
          "ZuckerEngineAdapter(Path(sys.argv[3]),Path(sys.argv[4])).preflight_native(); "
          "assert sqlite3.sqlite_version and ssl.OPENSSL_VERSION; "
          "print('INSTALLED_HOST_PREFLIGHT=PASS; RENDERS=0')")
    print(pkg.command([py,"-I","-B","-c",code,H37,slot,renderer,engine],cwd=scratch),flush=True)
    need(pkg.verify_installed(a)==slot,"installed candidate integrity")
    need(not list(state.iterdir()),"state seeded before experiment")
    with zipfile.ZipFile(archive) as z: raw=z.read("manifest.json")
    manifest=root/"candidate-manifest.json"
    with manifest.open("xb") as f:f.write(raw)
    native.own_new(manifest)
    record={"format":1,"scope":"FER-synthetic-laboratory-only","recipe_commit":recipe_commit,
        "recipe_tree":recipe_tree,"recipe_files":{name:sha(HERE/name) for name in ("prepare-fer.ps1","provision.py","wheel-lock.json","experiment.py","ENSAYO-FER.md","README.md")},
        "core_commit":CORE,"core_tree":TREE,"renderer_commit":RENDERER,"renderer_tree":RENDERER_TREE,
        "engine_commit":ENGINE,"engine_tree":ENGINE_TREE,
        "git_archive_sha256":GIT_ZIP,"git_exe_sha256":GIT_EXE,
        "git_tree_sha256":tree_hash(inventory(root/"git")),"runtime_tree_sha256":RUNTIME_TREE,
        "archive_sha256":h,"archive_bytes":archive.stat().st_size,"manifest_sha256":digest(raw),
        "slot_relative_path":"slots/"+h,"installed_seal_sha256":sha(slot/"installed.json"),
        "profile":"h37-windows-x64-lab","preflight":"installed-no-render","runtime":"runtime","state":"state","experiment":"experiment"}
    with (root/"candidate.pending.json").open("xb") as f:f.write(pkg.encoded(record))
    native.own_new(root/"candidate.pending.json")

if __name__=="__main__":
    need(os.name=="nt" and sys.flags.isolated and sys.flags.dont_write_bytecode,"Windows isolated Python only")
    need(len(sys.argv) in (4,5),"explicit root/recipe identity required")
    mode="assemble" if len(sys.argv)==5 and sys.argv[1]=="assemble" else "prepare"
    need(mode=="assemble" or len(sys.argv)==4,"invalid mode")
    root,recipe_commit,recipe_tree=(sys.argv[2:] if mode=="assemble" else sys.argv[1:])
    root=Path(root).resolve()
    need(root.name=="MontaraV2Lab" and HERE==root/"checkouts/recipe/release/companion-h3.8","wrong private recipe root")
    import re
    need(all(re.fullmatch(r"[a-f0-9]{40}",v) for v in (recipe_commit,recipe_tree)),"recipe identity")
    if mode=="assemble":assemble(root,recipe_commit,recipe_tree)
    else:prepare(root,root/"checkouts/core",root/"checkouts/renderer",root/"checkouts/engine",root/"git/cmd/git.exe",recipe_commit,recipe_tree)
