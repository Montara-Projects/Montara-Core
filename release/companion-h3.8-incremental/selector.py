"""Managed selector for one incremental H3.8 candidate; no activation or recovery mutation."""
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
OLD="2efb70c7368ebf6b5df29a4f3a85c7e11731b3fa8f5461d24927239bf3abb1a4"
OLD_RECIPE="cc32dea54b5d284ee8286c435a5cf4c8fbeec4a9"
OLD_TREE="d7b329b1fd5d6c21f4c453744d4c038bbe754500"
OLD_MANIFEST="d7b30a56bf855bf2e3ef6bf729fd6acfe0996da311ba5b1bdddb88b6c6162b51"
OLD_SEAL="8fd536097e16304b2e0a21ecb1e88f81b8dce5c2bb98793c8716eefe0aaf20d1"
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
    paths=pkg.command(["git","-C",recipe,"ls-files","--","release/companion-h3.8-incremental","release/companion-h3.8"]).splitlines()
    need(paths and len(paths)<=64 and all(p.startswith(("release/companion-h3.8-incremental/","release/companion-h3.8/")) for p in paths),"recipe set")
    return {p:sha(recipe/p) for p in paths}

def original(root):
    record=read(root/"candidate.json")
    slot=root/"slots"/OLD
    need((record["archive_sha256"],record["manifest_sha256"],record["installed_seal_sha256"],
          record["recipe_commit"],record["recipe_tree"],record["slot_relative_path"])==
         (OLD,OLD_MANIFEST,OLD_SEAL,OLD_RECIPE,OLD_TREE,"slots/"+OLD),"original identity")
    need(sha(root/"companion-local.zip")==OLD and sha(root/"candidate-manifest.json")==OLD_MANIFEST
         and sha(slot/"installed.json")==OLD_SEAL,"original evidence")
    seal=read(slot/"installed.json")
    py=slot/"venv/Scripts/python.exe"
    need(sha(py)==seal["files"]["venv/Scripts/python.exe"]["sha256"],"original interpreter")
    return record,slot,py

def recovery(root):
    fence=root/"state/fixture-retirement-v1.json"
    f=read(fence)
    need(f["candidate"]==OLD and f["recipe"]==OLD_RECIPE and hexid(f["run"],32),"fixture fence identity")
    run=root/"experiment"/f["run"]
    return {"fence_sha256":sha(fence),"plan_sha256":sha(run/"recovery-prepared.json"),
            "complete_sha256":sha(run/"recovery-complete.json")}

def no_continuation(root):
    need(not os.path.lexists(root/"state/continuation-v1.json"),"continuation already admitted; no retry")

def fixture(root,action):
    need(action in ("inspect","verify"),"read-only fixture action")
    _,_,py=original(root)
    script=HERE.parent/"companion-h3.8/recover_fixture.py"
    pkg.plain(script)
    output=subprocess.check_output([str(py),"-I","-B",str(script),action,"--root",str(root),"--candidate",OLD],
          executable=str(py),cwd=root,env=pkg.clean_env(),timeout=300,text=True,encoding="utf-8",errors="strict")
    marker=PASS if action=="verify" else "FIXTURE_INSPECT=PASS;"
    need(any(l.strip()==marker if action=="verify" else l.startswith(marker) for l in output.splitlines()),"fixture verifier refused")
    return output.splitlines()[-1]

def shared(root):
    need(sys.platform=="win32" and sys.flags.isolated and sys.flags.dont_write_bytecode
         and sys.getwindowsversion().build==19045 and not ctypes.windll.shell32.IsUserAnAdmin(),"ordinary Windows 10 slot required")
    need(root.name=="MontaraV2Lab","original root name")
    return verify_shared_profile(root)

def verify_shared_profile(root):
    """Read-only profile and original identity checks; admission is shared()."""
    pkg.plain(root)
    environment(root)
    old,old_slot,old_py=original(root)
    checkout(root/"checkouts/recipe",OLD_RECIPE,OLD_TREE)
    old_tools=root/"checkouts/recipe/release/companion-h3.7"
    helper=load("historical_successor_helpers",old_tools/"successor.py")
    need(helper.tree_hash(helper.inventory(root/"runtime"))==pkg.PYTHON_TREE,"shared Python runtime tree")
    need(helper.tree_hash(helper.inventory(root/"git"))==old["git_tree_sha256"]==GIT_TREE,"shared private Git tree")
    need(sha(root/"mingit.zip")==old["git_archive_sha256"]=="4a92850b6e917da4fd010669b614b55dccf5b0ec333a534cc4be4700dfefdafd","Git archive")
    pkg.target();pkg.tools()
    checkout(root/"checkouts/renderer",pkg.RENDERER,RENDERER_TREE)
    checkout(root/"checkouts/engine",pkg.ENGINE,ENGINE_TREE)
    return old,old_slot,old_py

def verify_installed_candidate(root,expected):
    need(hexid(expected) and expected!=OLD,"new candidate required")
    old,old_slot,old_py=shared(root)
    recipe,rev,tree=recipe_identity(root)
    u=recipe.parent
    record=read(u/"candidate.json")
    need(record["format"]==1 and record["scope"]=="FER-synthetic-laboratory-incremental" and
         record["layout"]==pkg.LAYOUT and record["old_candidate_sha256"]==OLD and
         (record["recipe_commit"],record["recipe_tree"],record["core_commit"],record["core_tree"])==
         (rev,tree,pkg.CORE,pkg.CORE_TREE),"incremental identity")
    need(record["recipe_files"]==recipe_files(recipe) and record["recovery"]==recovery(root),"recipe/recovery evidence changed")
    need(record["original_record_sha256"]==sha(root/"candidate.json") and record["archive_sha256"]==expected and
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
    from lifecycle import SHORT_LAYOUT
    from montara_core.adapters.zucker_engine import check_workspace_path_budget,EngineFailedDrained
    need(SHORT_LAYOUT==pkg.LAYOUT and callable(check_workspace_path_budget) and issubclass(EngineFailedDrained,Exception),"layout capability")
    return record,slot,launch,source,renderer,engine,pkg,args

def admit(root,expected):
    no_continuation(root)
    result=verify_installed_candidate(root,expected)
    fixture(root,"verify")
    no_continuation(root)
    # Compi's admit-continuation rechecks the retirement atomically under original lock.
    return result

if __name__=="__main__":
    raise SystemExit("Managed import only; no automatic activation")
