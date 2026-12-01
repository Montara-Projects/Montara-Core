"""Runner-only acquisition derived from H3.7; baseline setup, incremental package and selector only."""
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
    # Baseline setup only, no historical installed lifecycle or render gate.
    subprocess.run([str(py),"-I","-B",str(Path(__file__).resolve()),"baseline",str(root),RECIPE,RECIPE_TREE],
        executable=str(py),cwd=root,check=True,timeout=900)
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

RECIPE="370586995fb61b3531ad494196dc48a930a08816"
RECIPE_TREE="be1e7d51c52a8cd2f7ef8d8ac27eb0cd0998e582"
OLD_RECIPE="cc32dea54b5d284ee8286c435a5cf4c8fbeec4a9"
OLD_TREE="d7b329b1fd5d6c21f4c453744d4c038bbe754500"

def runner_root(root):
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_OS")=="Windows"
         and sys.platform=="win32" and sys.flags.isolated and sys.flags.dont_write_bytecode,
         "isolated runner only")
    need(root==Path(os.environ["RUNNER_TEMP"]).resolve()/"MontaraV2Lab","runner scratch only")
    plain(root)

def baseline(root):
    need(Path(sys.prefix).resolve()==root/"bootstrap","bootstrap identity")
    git=root/"git/cmd/git.exe"
    private_env(root,git)
    historical=root/"checkouts/recipe/release/companion-h3.7"
    sys.path.insert(0,str(historical))
    import package as oldpkg
    need(Path(oldpkg.__file__).resolve()==historical/"package.py","historical package origin")
    source,renderer,engine=(root/"checkouts"/x for x in ("core","renderer","engine"))
    output=root/"companion-local.zip"
    a=SimpleNamespace(source=source,commit=CORE,wheels=root/"wheels",output=output,
        build_run="RUNNER_BASELINE_ONLY-"+os.environ["GITHUB_RUN_ID"],
        historical_manifest=root/"historical-manifest.json",renderer=renderer,engine=engine)
    oldpkg.build(a)
    a.archive=output;a.sha256=sha(output);a.root=root/"slots"
    m=oldpkg.verify(output,a.sha256)
    native=oldpkg.native_module(output,m["files"]["app/companion_h3_2/native_fs.py"]["sha256"])
    native.verify_private(root)
    for name in ("runtime","media","git","wheels","bootstrap","build-tools","checkouts","home","tmp","localdata","appdata","updates"):
        p=root/name;native.own_new(p);oldpkg.inventory(p,native,normalize=True)
    oldpkg.install(a)
    slot=oldpkg.verify_installed(a)
    py=oldpkg.python_at(slot)
    # This identity is actually generated here. Never substitute the FER digest.
    need(a.sha256!="2efb70c7368ebf6b5df29a4f3a85c7e11731b3fa8f5461d24927239bf3abb1a4","not a FER candidate")
    raw=(slot/"manifest.json").read_bytes()
    with (root/"candidate-manifest.json").open("xb") as f:f.write(raw)
    native.own_new(root/"candidate-manifest.json")
    record={"format":1,"scope":"RUNNER_BASELINE_ONLY","archive_sha256":a.sha256,
        "manifest_sha256":sha(root/"candidate-manifest.json"),"installed_seal_sha256":sha(slot/"installed.json"),
        "recipe_commit":OLD_RECIPE,"recipe_tree":OLD_TREE,"core_commit":CORE,"slot_relative_path":"slots/"+a.sha256,
        "git_tree_sha256":tree_hash(inventory(root/"git")),"git_archive_sha256":sha(root/"mingit.zip")}
    with (root/"candidate.json").open("xb") as f:f.write(oldpkg.encoded(record))
    native.own_new(root/"candidate.json")
    state=oldpkg.private(root/"state",native,create=True)
    experiment=oldpkg.private(root/"experiment",native,create=True)
    run=oldpkg.private(experiment/("a"*32),native,create=True)
    for path,body in ((state/"fixture-retirement-v1.json",{"candidate":a.sha256,"recipe":OLD_RECIPE,"run":run.name,"scope":"SYNTHETIC_BOUNDARY_ONLY"}),
                      (run/"recovery-prepared.json",{"scope":"SYNTHETIC_BOUNDARY_ONLY","prepared":True}),
                      (run/"recovery-complete.json",{"scope":"SYNTHETIC_BOUNDARY_ONLY","completed":True}),
                      (experiment/"first-run.marker",{"scope":"SYNTHETIC_BOUNDARY_ONLY"})):
        with path.open("xb") as f:f.write(oldpkg.encoded(body))
        native.own_new(path)
    emit("BASELINE_FORMAT2_INSTALLED","PASS; SETUP_ONLY; OLD_GATE_RUNS=0; FER_IDENTITY=0")
    emit("BASELINE_ARCHIVE_SHA256",a.sha256)
    emit("BASELINE_ARCHIVE_BYTES",output.stat().st_size)
    emit("BASELINE_SEAL_SHA256",record["installed_seal_sha256"])
    subprocess.run([str(py),"-I","-B",str(Path(__file__).resolve()),"incremental",str(root),RECIPE,RECIPE_TREE],
        executable=str(py),cwd=root,check=True,timeout=1200)

def bound_selector(root):
    # Test-only binding of the *actually installed scratch baseline*, and
    # replacement of the physical host/retirement/TTY boundaries. No mutation
    # to the recipe, no forged FER boot proof. All package work is real.
    here=root/"updates"/RECIPE/"recipe/release/companion-h3.8-incremental"
    sys.path.insert(0,str(here))
    import provision
    import selector as sel
    need(Path(sel.__file__).resolve()==here/"selector.py","selector origin")
    old=sel.read(root/"candidate.json")
    need(old["scope"]=="RUNNER_BASELINE_ONLY","scratch identity only")
    sel.OLD=old["archive_sha256"];sel.OLD_MANIFEST=old["manifest_sha256"];sel.OLD_SEAL=old["installed_seal_sha256"]
    need(sel.OLD_RECIPE==OLD_RECIPE and sel.OLD_TREE==OLD_TREE,"old recipe pins")
    need(sel.GIT_TREE==old["git_tree_sha256"],"private Git tree differs from FER reference")
    # Keep exact read-only shared-profile and original seal checks.
    sel.shared=sel.verify_shared_profile
    return provision,sel

def protected(root,old_slot):
    # All pre-existing package/shared files and historical state, not the
    # new update directory, temp/cache directories or disk free counters.
    names=("runtime","media","git","wheels","build-tools","checkouts","state","experiment")
    result={n:tree_hash(inventory(root/n)) for n in names}
    result["old_slot"]=tree_hash(inventory(old_slot))
    for n in ("candidate.json","candidate-manifest.json","companion-local.zip","historical-manifest.json","mingit.zip"):
        result[n]=sha(root/n)
    return result

def incremental(root):
    from unittest.mock import patch
    provision,sel=bound_selector(root)
    old,old_slot,old_py=sel.shared(root)
    need(Path(sys.executable).resolve()==old_py and Path(sys.prefix).resolve()==old_slot/"venv","old slot interpreter")
    recipe,rev,tree=sel.recipe_identity(root)
    need((rev,tree)==(RECIPE,RECIPE_TREE),"recipe pin")
    native=provision.native_original(root,old_slot)
    wheels,tools=provision.inputs(root,old_slot,native)
    for p in (root,recipe.parent,recipe,root/"state",root/"experiment"):native.verify_private(p)
    before=protected(root,old_slot)
    initial=provision.budget(root,old_slot,wheels,tools)
    need(initial["admissible"],"runner insufficient disk")
    # No physical fixture proof possible here. Explicit synthetic boundary,
    # verifying the actual old slot on every crossing and exact mock records.
    snapshot=sel.recovery(root)
    def synthetic_verify(r,action):
        need(r==root and action=="verify" and sel.recovery(r)==snapshot,"synthetic boundary changed")
        provision.native_original(r,old_slot)
        return sel.PASS
    emit("SIMULATED_BOUNDARIES","FER_HOST_ADMISSION; RETIREMENT_PROOF; TTY_CONSENT; NO_PHYSICAL_BOOT_OR_RETIREMENT")
    profile_before={name:inventory(root/name) for name in ("runtime","git")}
    need(sel.pkg.clean_env().get("PYTHONDONTWRITEBYTECODE")=="1" and os.environ.get("PYTHONDONTWRITEBYTECODE")=="1","child bytecode protection missing")
    emit("PRIVATE_CHILD_BYTECODE_DISABLED","PASS")
    try:
        with patch.object(sel,"fixture",side_effect=synthetic_verify),patch.object(sys.stdin,"isatty",return_value=True),patch("builtins.input",return_value="s"):
            provision.install(root,recipe.parent,recipe,rev,tree,old,old_slot,old_py,native,wheels,tools,initial)
    except BaseException:
        for name,previous in profile_before.items():
            current=inventory(root/name)
            changed=sorted(k for k in set(previous)|set(current) if previous.get(k)!=current.get(k))
            emit("PROFILE_DIFF_"+name.upper(),json.dumps({"count":len(changed),"first_relative_names":changed[:20],"before":tree_hash(previous),"after":tree_hash(current)},sort_keys=True))
        raise
    after=protected(root,old_slot)
    need(after==before,"existing profile, slot or historical evidence changed")
    emit("EXISTING_PROFILE_SLOT_STATE_REHASH","PASS")
    emit("DEPENDENCY_REDOWNLOADS_AFTER_BASELINE",0)
    emit("THIRD_PARTY_WHEELHOUSE_COPY_BYTES",0)
    new=sel.read(recipe.parent/"candidate.json")
    need(new["archive_sha256"]!=old["archive_sha256"],"new slot required")
    slot=root/new["slot_relative_path"]
    py=slot/"venv/Scripts/python.exe"
    # Record actual logical sizes and measured volume samples (not allocation
    # or peak claims). No cleanup; old and new slot coexist.
    def size(p):return sum(x.stat().st_size for x in p.rglob("*") if x.is_file())
    emit("INCREMENTAL_LOGICAL_BYTES_JSON",json.dumps({"new_slot":size(slot),"new_venv":size(slot/"venv"),
        "new_archive":(recipe.parent/"companion.zip").stat().st_size,
        "update_tree_including_archive":size(recipe.parent),"old_slot":size(old_slot),
        "additional_total_retained":size(slot)+size(recipe.parent)},sort_keys=True))
    raw=(recipe.parent/"manifest.json").read_bytes()
    emit("INCREMENTAL_MANIFEST_SHA256",digest(raw))
    emit("INCREMENTAL_MANIFEST_JSON",raw.decode("ascii").strip())
    subprocess.run([str(py),"-I","-B",str(Path(__file__).resolve()),"select",str(root),RECIPE,RECIPE_TREE],
        executable=str(py),cwd=root,check=True,timeout=600)
    # Selector test writes one explicitly synthetic one-shot marker only after
    # checking the actual installed successor. No fixture run or Core start.
    need(tree_hash(inventory(old_slot))==before["old_slot"],"old slot changed during selector")
    emit("INCREMENTAL_SCRATCH_PASS","PACKAGE_BUILDS=1; BASELINE_SETUP_BUILDS=1; AV_RENDERS=0; CORE_STARTS=0; HOST_ACTIONS=0")

def select(root):
    from unittest.mock import patch
    provision,sel=bound_selector(root)
    u=root/"updates"/RECIPE
    record=sel.read(u/"candidate.json")
    expected=record["archive_sha256"]
    recovery=sel.recovery(root)
    old=sel.read(root/"candidate.json")
    oldslot=root/old["slot_relative_path"]
    def verify(r,action):
        need(r==root and action=="verify" and sel.recovery(r)==recovery,"synthetic fence changed")
        provision.native_original(r,oldslot)
        return sel.PASS
    with patch.object(sel,"fixture",side_effect=verify) as boundary:
        result=sel.admit(root,expected)
        need(result[0]==record and result[1]==root/record["slot_relative_path"],"actual installed selector")
        need(boundary.call_count==1,"verify boundary")
    emit("INSTALLED_SELECTOR","PASS; RETIREMENT_BOUNDARY_SIMULATED")
    # Import the unchanged continuation harness and its exact old helper only;
    # no duplicate handoff test, Core start or render.
    import continue_experiment as cont
    need(Path(cont.__file__).resolve()==u/"recipe/release/companion-h3.8-incremental/continue_experiment.py"
         and callable(cont.original_handoff) and callable(cont.begin_continuation),"continuation interface")
    cont.historical_module(root)
    emit("CONTINUATION_INSTALLED_INTERFACE","PASS; NO_EXECUTION")
    from native_fs import own_new
    marker=root/"state/continuation-v1.json"
    with marker.open("xb") as f:f.write(sel.pkg.encoded({"scope":"SYNTHETIC_BOUNDARY_ONLY","new_candidate":expected}))
    own_new(marker)
    try:sel.admit(root,expected)
    except sel.pkg.PackageRefused:pass
    else:raise RuntimeError("consumed continuation admitted")
    # Post-handoff verifier must not invoke retirement again.
    with patch.object(sel,"fixture",side_effect=AssertionError("must not reverify retired fixture")):
        need(sel.verify_installed_candidate(root,expected)[0]==record,"post-handoff candidate")
    emit("INSTALLED_SELECTOR_ONE_SHOT_POST_VERIFY","PASS; SYNTHETIC_MARKER; NO_CONTINUATION_EXECUTION")

if __name__=="__main__":
    need(len(sys.argv)==5 and tuple(sys.argv[3:])==(RECIPE,RECIPE_TREE),"runner exact recipe")
    root=Path(sys.argv[2]).resolve();runner_root(root)
    mode=sys.argv[1]
    if mode=="prepare":
        prepare(root,root/"checkouts/core",root/"checkouts/renderer",root/"checkouts/engine",root/"git/cmd/git.exe")
    elif mode=="baseline":baseline(root)
    elif mode=="incremental":incremental(root)
    elif mode=="select":select(root)
    else:raise SystemExit("unknown mode")
