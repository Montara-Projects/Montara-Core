"""H3.10a selector; preserve the accepted H3.8 predecessor and its state."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from types import SimpleNamespace
import ctypes

HERE=Path(__file__).resolve().parent
OLD="cc2d4a7a4441b701b756b7d83eeb8755dff425e0831103e63e64e270ae674fd8"
OLD_RECIPE="370586995fb61b3531ad494196dc48a930a08816"
OLD_TREE="be1e7d51c52a8cd2f7ef8d8ac27eb0cd0998e582"
OLD_MANIFEST="438fc85416e38e4e428a318562e5353683e9acdbf8cf0d0802687878c7cd5e8e"
OLD_SEAL="8f3f7e9641feda628de8a3de0efef06a0e8ce75d361b3b2eda9971c9b28c4384"
GIT="177bc8a9af84fa3a400c694c975fda731d048279c074e1a93947ce8b067ebb48"
GIT_TREE="64288c543ccf3760ad3fd13eca1fb8319b803d81aaf72926e7be499b9f9681b2"
RENDERER_TREE="08d1f8698f105b3dd5d972880a15b810b751f55f"
ENGINE_TREE="6f128e48e8691b613e8694ef9de14386bbcb7cda"
PASS="FIXTURE_RETIREMENT_VERIFIED=PASS; NO_MUTATION"

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module

pkg=load("incremental_package",HERE/"package.py")
need=pkg.require
sha=lambda p:pkg.sha(pkg.plain(p))
def hexid(v,n=64):
    return isinstance(v,str) and re.fullmatch("[0-9a-f]{"+str(n)+"}",v) is not None

def read(path,limit=8*1024**2):
    pkg.plain(path);need(path.is_file() and path.stat().st_size<=limit,"record bounds")
    return json.loads(path.read_bytes())

def environment(root):
    git=root/"git/cmd/git.exe"
    need(sha(git)==GIT,"private Git identity")
    system=Path(os.environ["SystemRoot"])
    for k in tuple(os.environ):
        if k.startswith(("GIT_","PYTHON","PIP_")): del os.environ[k]
    os.environ.update(PATH=os.pathsep.join(map(str,(root/"media",root/"runtime",git.parent,system/"System32",system))),
        HOME=str(root/"home"),USERPROFILE=str(root/"home"),APPDATA=str(root/"appdata"),
        LOCALAPPDATA=str(root/"localdata"),TEMP=str(root/"tmp"),TMP=str(root/"tmp"),
        GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL=os.devnull,GIT_TERMINAL_PROMPT="0",GIT_OPTIONAL_LOCKS="0",
        GIT_CONFIG_COUNT="1",GIT_CONFIG_KEY_0="core.autocrlf",GIT_CONFIG_VALUE_0="false",
        PYTHONDONTWRITEBYTECODE="1",PIP_CONFIG_FILE=os.devnull,PIP_NO_INDEX="1",PIP_DISABLE_PIP_VERSION_CHECK="1")
    return git

def checkout(folder,commit,tree):
    need(hexid(commit,40) and hexid(tree,40),"pin identity")
    pkg.checkout(folder,commit)
    need(pkg.command(["git","-C",folder,"rev-parse","HEAD^{tree}"])==tree,"checkout tree mismatch")

def recipe_identity(root):
    recipe=HERE.parent.parent
    need(recipe.parent.parent==root/"updates" and recipe.name=="recipe","private incremental recipe path")
    revision=recipe.parent.name
    need(hexid(revision,40),"recipe revision")
    tree=pkg.command(["git","-C",recipe,"rev-parse","HEAD^{tree}"])
    checkout(recipe,revision,tree)
    return recipe,revision,tree

def recipe_files(recipe):
    paths=pkg.command(["git","-C",recipe,"ls-files","--","release/companion-h3.10-wan","release/companion-h3.8-incremental","release/companion-h3.8"]).splitlines()
    need(paths and len(paths)<=64 and all(p.startswith(("release/companion-h3.10-wan/","release/companion-h3.8-incremental/","release/companion-h3.8/")) for p in paths),"recipe set")
    return {p:sha(recipe/p) for p in paths}

def predecessor_record(root):
    return root/"updates"/OLD_RECIPE/"candidate.json"

def original(root):
    u=root/"updates"/OLD_RECIPE
    record=read(predecessor_record(root))
    slot=root/"slots"/OLD
    need((record["archive_sha256"],record["manifest_sha256"],record["installed_seal_sha256"],
          record["recipe_commit"],record["recipe_tree"],record["slot_relative_path"])==
         (OLD,OLD_MANIFEST,OLD_SEAL,OLD_RECIPE,OLD_TREE,"slots/"+OLD),"H3.8 predecessor identity")
    need(sha(u/"companion.zip")==OLD and sha(u/"manifest.json")==OLD_MANIFEST
         and sha(slot/"installed.json")==OLD_SEAL,"H3.8 predecessor evidence")
    seal=read(slot/"installed.json")
    py=slot/"venv/Scripts/python.exe"
    need(sha(py)==seal["files"]["venv/Scripts/python.exe"]["sha256"],"H3.8 interpreter")
    return record,slot,py

def recovery(root):
    marker=root/"state/continuation-v1.json"
    row=read(marker)
    need(row["new_candidate"]==OLD and row["new_recipe"]==OLD_RECIPE and
         hexid(row["new_run"],32),"accepted H3.8 handoff required")
    report=root/"experiment"/row["new_run"]/"report.json"
    result=read(report)
    need(result["status"]=="PASS" and result["phase"]=="complete" and
         result["candidate_sha256"]==OLD and result["manifest_sha256"]==OLD_MANIFEST and
         result["recipe_commit"]==OLD_RECIPE and result["render_calls"]==1 and
         result["receipts"]==1 and result["reexecutions"]==0 and
         result["media_publications"]==0 and result["reservation_released"] is True and
         result["teardown"]=="PASS" and result["slot_integrity"]=="PASS" and
         result["historical_evidence_unchanged"] is True,"H3.8 closure incomplete")
    return {"handoff_sha256":sha(marker),"report_sha256":sha(report),
            "predecessor_record_sha256":sha(predecessor_record(root))}

def completed_predecessor(root):
    # The accepted physical run already created this stable installation lock.
    # Never let the historical verifier silently recreate a missing lock.
    lock=pkg.plain(root/"state/companion.lock")
    need(lock.is_file() and lock.stat().st_size==1,"historical lock missing or invalid")
    return recovery(root)

def shared(root):
    need(sys.platform=="win32" and sys.flags.isolated and sys.flags.dont_write_bytecode
         and sys.getwindowsversion().build==19045 and not ctypes.windll.shell32.IsUserAnAdmin(),
         "ordinary Windows 10 slot required")
    need(root.name=="MontaraV2Lab","original root name")
    pkg.plain(root);environment(root)
    old,slot,py=original(root)
    completed_predecessor(root)
    recipe=root/"updates"/OLD_RECIPE/"recipe"
    checkout(recipe,OLD_RECIPE,OLD_TREE)
    # Run the accredited predecessor verifier in its own sealed interpreter;
    # never import its code into the new slot or use its one-shot admission.
    code=("import sys;from pathlib import Path;sys.path.insert(0,sys.argv[1]);"
          "import selector as s;import continue_experiment as c;"
          "r=Path(sys.argv[2]);record=s.verify_installed_candidate(r,sys.argv[3])[0];"
          "row=s.read(r/'state/continuation-v1.json');"
          "c.verify_history_after(r,record,row,c.recovery_module().file_info);"
          "print('H38_PREDECESSOR_READONLY=PASS')")
    result=subprocess.check_output([str(py),"-I","-B","-c",code,
          str(recipe/"release/companion-h3.8-incremental"),str(root),OLD],
          executable=str(py),cwd=root,env=pkg.clean_env(),timeout=300,
          stderr=subprocess.STDOUT,text=True,encoding="utf-8",errors="strict")
    need("H38_PREDECESSOR_READONLY=PASS" in result.splitlines(),"predecessor verification")
    recovery(root)
    return old,slot,py

def state_snapshot(root):
    # Read-only comparison before/after construction. No state copying.
    result={}
    for folder in (root/"state",root/"experiment"):
        pkg.plain(folder)
        for p in sorted(folder.rglob("*")):
            pkg.plain(p)
            need(p.is_dir() or p.is_file(),"unexpected state object")
            result[p.relative_to(root).as_posix()]=None if p.is_dir() else sha(p)
            need(len(result)<=30000,"state inventory limit")
    return result

def verify_installed_candidate(root,expected):
    need(hexid(expected) and expected!=OLD,"new candidate required")
    old,old_slot,old_py=shared(root)
    recipe,rev,tree=recipe_identity(root)
    u=recipe.parent
    record=read(u/"candidate.json")
    need(record["format"]==1 and record["scope"]=="FER-synthetic-wan-preparation" and
         record["layout"]==pkg.LAYOUT and record["old_candidate_sha256"]==OLD and
         (record["recipe_commit"],record["recipe_tree"],record["core_commit"],record["core_tree"])==
         (rev,tree,pkg.CORE,pkg.CORE_TREE),"incremental identity")
    need(record["recipe_files"]==recipe_files(recipe) and record["recovery"]==recovery(root),"recipe/recovery evidence changed")
    need(record["original_record_sha256"]==sha(predecessor_record(root)) and record["archive_sha256"]==expected and
         record["slot_relative_path"]=="slots/"+expected,"candidate admission mismatch")
    renderer,engine=root/"checkouts/renderer",root/"checkouts/engine"
    source=u/"src"
    checkout(source,pkg.CORE,pkg.CORE_TREE)
    need((record["renderer_commit"],record["renderer_tree"],record["engine_commit"],record["engine_tree"])==
         (pkg.RENDERER,RENDERER_TREE,pkg.ENGINE,ENGINE_TREE),"external pins")
    archive=u/"companion.zip"
    need(archive.stat().st_size==record["archive_bytes"] and sha(archive)==expected
         and sha(u/"manifest.json")==record["manifest_sha256"],"new archive/manifest")
    args=SimpleNamespace(archive=archive,sha256=expected,root=root/"slots",renderer=renderer,engine=engine)
    slot=pkg.verify_installed(args)
    need(sha(slot/"manifest.json")==record["manifest_sha256"] and sha(slot/"installed.json")==record["installed_seal_sha256"],"new seal")
    need(Path(sys.executable).resolve()==slot/"venv/Scripts/python.exe" and Path(sys.prefix).resolve()==slot/"venv","new interpreter required")
    helper=load("historical_installed_helpers",root/"checkouts/recipe/release/companion-h3.7/test_installed_lifecycle.py")
    launch=helper.installed(slot);helper.profile(slot,full=True)
    from native_fs import verify_private
    for label,p in (("root",root),("update",u),("recipe",recipe),("source",source),
        ("state",root/"state"),("experiment",root/"experiment"),("record",u/"candidate.json"),
        ("archive",archive),("manifest",u/"manifest.json")):
        try:verify_private(p)
        except OSError as exc:raise RuntimeError("private installed custody: "+label) from exc
    import credentials
    need(Path(credentials.__file__).resolve()==slot/"app/companion_h3_3/credentials.py","managed module origin")
    from lifecycle import SHORT_LAYOUT
    from montara_core.adapters.zucker_engine import check_workspace_path_budget,EngineFailedDrained
    need(SHORT_LAYOUT==pkg.LAYOUT and callable(check_workspace_path_budget) and issubclass(EngineFailedDrained,Exception),"layout capability")
    return record,slot,launch,source,renderer,engine,pkg,args

def managed_layout_admission(state,manifest,native):
    """Managed selectors only: no promise about direct historic binaries.
    Caller holds the EXISTING installation lock. Never mutate the fence."""
    native.verify_private(state)
    def checked_json(path):
        native.verify_private(pkg.plain(path))
        def unique(pairs):
            obj={}
            for key,val in pairs:
                need(key not in obj,"duplicate layout journal");obj[key]=val
            return obj
        need(path.is_file() and path.stat().st_size<=1024**2,"layout journal bounds")
        return json.loads(path.read_bytes(),object_pairs_hook=unique)
    short=False
    for assoc in state.iterdir():
        if not hexid(assoc.name):continue
        native.verify_private(pkg.plain(assoc))
        intents=assoc/"owner-intents"
        if os.path.lexists(intents):
            native.verify_private(pkg.plain(intents))
            if any(intents.iterdir()):short=True
        mixes=assoc/"mix-attempts"
        if not os.path.lexists(mixes):continue
        native.verify_private(pkg.plain(mixes))
        for attempt in mixes.iterdir():
            native.verify_private(pkg.plain(attempt))
            need(attempt.is_dir(),"MIX journal type")
            record=checked_json(attempt/"attempt.json")
            if "layout" in record:
                need(record["layout"]=="short-v1","unknown MIX layout")
                short=True
            else:
                need(not os.path.lexists(attempt/"workspace.json"),"ambiguous MIX layout")
    if short:
        compatibility=manifest.get("compatibility",{})
        need(type(manifest.get("format")) is int and manifest["format"]>=6 and
             manifest.get("layout")=="short-v1" and compatibility.get("mix_workspace")=="short-v1" and
             compatibility.get("owner_journal")=="intent-v1","managed downgrade forbidden by local journal")
    return short

def managed_slot(root,expected,seal_digest,native):
    """Verify exact candidate metadata under the caller's lock, before spawn."""
    need(hexid(expected) and hexid(seal_digest),"slot pins")
    slot=root/"slots"/expected
    for path in (slot,slot/"manifest.json",slot/"installed.json"):
        native.verify_private(pkg.plain(path))
    need(sha(slot/"manifest.json")==expected and sha(slot/"installed.json")==seal_digest,"managed slot identity")
    manifest=read(slot/"manifest.json");seal=read(slot/"installed.json")
    need(seal["manifest_sha256"]==expected and seal["format"]==manifest["format"],"managed seal identity")
    managed_layout_admission(root/"state",manifest,native)
    return manifest

def admit(root,expected):
    return verify_installed_candidate(root,expected)

def main():
    need(len(sys.argv)==5 and sys.argv[1]=="verify","verify ROOT CANDIDATE RECIPE_COMMIT only")
    root=Path(sys.argv[2]).absolute()
    need(recipe_identity(root)[1]==sys.argv[4],"reviewed recipe pin")
    admit(root,sys.argv[3])
    print("WAN_INSTALLED_SELECTOR=PASS; NO_NETWORK; NO_RENDER")

if __name__=="__main__":
    try:main()
    except (Exception,KeyboardInterrupt) as exc:
        print("WAN_SELECTOR_STOP="+type(exc).__name__+"; PRESERVE; NO_RETRY",file=sys.stderr,flush=True)
        raise SystemExit(1) from None
