"""Incremental provision only: existing FER profile; never pair, render or retire."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile
from types import SimpleNamespace
import hashlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import selector as sel
pkg=sel.pkg
need=sel.need
sha=sel.sha
LOCK="913ba0dbd243a171600dae6fc833e9be02acdbec376c83cbec3dd20685ec439f"
FLOOR=2*1024**3
MIB=1024**2

def durable(path,data,native):
    with path.open("xb") as f:
        f.write(data);f.flush();os.fsync(f.fileno())
    native.own_new(path)

def native_original(root,old_slot):
    old_package=sel.load("old_package",root/"updates"/sel.OLD_RECIPE/"recipe/release/companion-h3.8-incremental/package.py")
    archive=root/"updates"/sel.OLD_RECIPE/"companion.zip"
    old_args=SimpleNamespace(archive=archive,sha256=sel.OLD,root=root/"slots",
         renderer=root/"checkouts/renderer",engine=root/"checkouts/engine")
    need(old_package.verify_installed(old_args)==old_slot,"H3.8 sealed predecessor")
    manifest=old_package.verify(archive,sel.OLD)
    return old_package.native_module(archive,manifest["files"]["app/companion_h3_2/native_fs.py"]["sha256"])

def inputs(root,old_slot,native):
    need(sha(HERE/"wheel-lock.json")==LOCK,"wheel lock")
    lock=sel.read(HERE/"wheel-lock.json")
    native.verify_private(root/"wheels");native.verify_private(root/"build-tools")
    wheels=[]
    for key,v in sorted(lock["third_party_wheels"].items()):
        path=root/"wheels"/Path(v["file"]).name
        need(path.name==Path(v["file"]).name and path.stat().st_size==v["bytes"] and sha(path)==v["sha256"],"local wheel identity")
        native.verify_private(path);wheels.append(path)
    need(len(wheels)==22 and len(set(wheels))==22,"wheel closure")
    tools=[]
    for name,h in pkg.PROVIDERS["build_tools"].items():
        path=root/"build-tools"/name
        need(sha(path)==h,"local build tool identity");native.verify_private(path);tools.append(path)
    need(sha(root/"historical-manifest.json")==pkg.PROVIDERS["historical_wrapper"]["manifest_sha256"],"historical manifest")
    return wheels,tools

def budget(root,old_slot,wheels,tools):
    seal=sel.read(old_slot/"installed.json")["files"]
    venv=sum(v.get("bytes",0) for n,v in seal.items() if n.startswith("venv/"))
    # Bytes from the exact previous seal, and central directories of verified wheel files.
    expanded=0;entries=0
    for p in wheels+tools:
        with zipfile.ZipFile(p) as z:
            expanded+=sum(x.file_size for x in z.infolist());entries+=len(z.infolist())
    payload=sum(p.stat().st_size for p in wheels)
    # Reserve conservative room for new Core/metadata, fresh lightweight build venv,
    # temporary wheel expansion and allocation overhead. This is not a quota.
    zip_est=(root/"companion-local.zip").stat().st_size+8*MIB
    payload_est=payload+8*MIB
    venv_est=max(venv,expanded)+32*MIB
    recipe_est=32*MIB
    build_est=64*MIB
    persistent=zip_est+payload_est+venv_est+recipe_est+build_est
    peak=persistent+expanded+64*MIB+max(entries,1)*4096
    free=shutil.disk_usage(root).free
    return {"old_venv_logical_bytes":venv,"wheel_expanded_bytes":expanded,"wheel_entries":entries,
            "persistent_budget_bytes":persistent,"peak_budget_bytes":peak,"free_bytes":free,
            "floor_bytes":FLOOR,"admissible":free>=peak+FLOOR,
            "scope":"estimate from previous seal/ZIP central directory; not allocated bytes or hard cap"}

def run(args,cwd,timeout=300):
    exe=Path(args[0]);pkg.plain(exe)
    result=subprocess.run([str(x) for x in args],executable=str(exe),cwd=cwd,env=pkg.clean_env(),
          stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=timeout,check=True)
    return result.stdout.decode("utf-8","replace").strip()

def fetch_core(root,u,git,native):
    src=u/"src"
    native.make_private(src)
    run([git,"init","--template=",src],u)
    run([git,"-C",src,"-c","credential.helper=","-c","protocol.file.allow=never",
          "fetch","--depth=1","--no-tags","https://github.com/Montara-Projects/Montara-Core.git",pkg.CORE],u)
    run([git,"-C",src,"-c","core.hooksPath=NUL","checkout","--detach",pkg.CORE],u)
    sel.checkout(src,pkg.CORE,pkg.CORE_TREE)
    return src

def install(root,u,recipe,rev,tree,old,old_slot,old_py,native,wheels,tools,initial):
    sel.shared(root)
    recovery=sel.recovery(root)
    previous=sel.state_snapshot(root)
    need(sys.stdin.isatty(),"interactive update required")
    print("INCREMENTAL_BUDGET_JSON="+json.dumps(initial,sort_keys=True),flush=True)
    need(initial["admissible"] and input("¿Autorizar la actualización incremental con este presupuesto, sin borrar ni renderizar? [s/N] ").strip().lower()=="s","update refused")
    need(shutil.disk_usage(root).free>=initial["peak_budget_bytes"]+FLOOR,"free space changed after consent")
    # Exclusive durable start marker; preserve partial state, no automatic retry.
    marker=u/"build-started.json"
    need(not any(os.path.lexists(u/n) for n in ("build-started.json","candidate.json","candidate.pending.json","src","build","build-venv","companion.zip")),"existing update; preserve, no retry")
    durable(marker,pkg.encoded({"recipe":rev,"tree":tree,"core":pkg.CORE,"old":sel.OLD,"recovery":recovery,"budget":initial}),native)
    free_start=shutil.disk_usage(root).free;free_min=free_start
    def checkpoint():
        nonlocal free_min
        free=shutil.disk_usage(root).free;free_min=min(free_min,free)
        need(free>=FLOOR and free_start-free<=initial["peak_budget_bytes"],"space budget exhausted; preserve")
    git=sel.environment(root);checkpoint()
    source=fetch_core(root,u,git,native);checkpoint()
    build=u/"build";native.make_private(build)
    source_zip=build/"source.zip"
    run([git,"-C",source,"archive","--format=zip","--output="+str(source_zip),"HEAD"],u)
    helpers=sel.load("historical_build_helpers",root/"checkouts/recipe/release/companion-h3.7/successor.py")
    buildsrc=build/"src";native.make_private(buildsrc)
    with zipfile.ZipFile(source_zip) as z:
        helpers.members(z);z.extractall(buildsrc)
    # Fresh small build venv avoids trusting unsealed existing bootstrap; no provider download.
    base=root/"runtime/python.exe";bv=u/"build-venv"
    run([base,"-I","-B","-m","venv","--copies",bv],u)
    bp=bv/"Scripts/python.exe"
    run([bp,"-I","-B","-m","pip","--isolated","install","--no-index","--no-deps","--no-compile","--no-cache-dir",*tools],u)
    run([bp,"-I","-B","-m","pip","check"],u)
    corew=build/"wheel";native.make_private(corew)
    os.environ["SOURCE_DATE_EPOCH"]=run([git,"-C",source,"show","-s","--format=%ct","HEAD"],u)
    run([bp,"-I","-B","-m","pip","--isolated","wheel","--no-index","--no-build-isolation","--no-deps","--no-cache-dir","--wheel-dir",corew,buildsrc],u)
    candidates=list(corew.glob("*.whl"));need(len(candidates)==1,"one new Core wheel");checkpoint()
    archive=u/"companion.zip"
    a=SimpleNamespace(source=source,commit=pkg.CORE,wheel_paths=[*wheels,candidates[0]],output=archive,
        build_run="FER-H310-WAN-"+rev[:12],historical_manifest=root/"historical-manifest.json",
        renderer=root/"checkouts/renderer",engine=root/"checkouts/engine")
    pkg.build(a)
    # This file was created exclusively by this build; establish owner/DACL
    # before any installed candidate can reference it.
    native.own_new(archive)
    a.archive=archive;a.sha256=sha(archive);a.root=root/"slots"
    need(a.sha256!=sel.OLD and not os.path.lexists(a.root/a.sha256),"new slot identity");checkpoint()
    pkg.install(a)
    slot=pkg.verify_installed(a);checkpoint()
    py=pkg.python_at(slot)
    # Only new installed origin/ABI/guard/preflight. No lifecycle/AV matrix.
    code=("import sys;from pathlib import Path;sys.path.insert(0,sys.argv[1]);"
          "import test_installed_lifecycle as t;s=Path(sys.argv[2]);t.installed(s);t.profile(s,full=True);"
          "import credentials;assert Path(credentials.__file__).resolve()==s/'app/companion_h3_3/credentials.py';"
          "from lifecycle import SHORT_LAYOUT;from montara_core.adapters.zucker_engine import "
          "ZuckerEngineAdapter,check_workspace_path_budget,EngineFailedDrained;"
          "assert SHORT_LAYOUT=='short-v1';check_workspace_path_budget(Path(sys.argv[3]));"
          "ZuckerEngineAdapter(Path(sys.argv[4]),Path(sys.argv[5])).preflight_native();"
          "print('INCREMENTAL_INSTALLED_PREFLIGHT=PASS; AV_RENDERS=0')")
    out=run([py,"-I","-B","-c",code,root/"checkouts/recipe/release/companion-h3.7",slot,
         root/"state/w/00000000-0000-0000-0000-000000000000",a.renderer,a.engine],u)
    need("INCREMENTAL_INSTALLED_PREFLIGHT=PASS; AV_RENDERS=0" in out,"new installed preflight")
    sel.shared(root);sel.checkout(source,pkg.CORE,pkg.CORE_TREE);sel.checkout(recipe,rev,tree)
    need(sel.recovery(root)==recovery and sel.state_snapshot(root)==previous,"historical state changed")
    need(pkg.verify_installed(a)==slot,"new slot changed");checkpoint()
    raw=(slot/"manifest.json").read_bytes()
    durable(u/"manifest.json",raw,native)
    record={"format":1,"scope":"FER-synthetic-wan-preparation","layout":pkg.LAYOUT,
        "old_candidate_sha256":sel.OLD,"original_record_sha256":sha(sel.predecessor_record(root)),
        "core_commit":pkg.CORE,"core_tree":pkg.CORE_TREE,"recipe_commit":rev,"recipe_tree":tree,
        "renderer_commit":pkg.RENDERER,"renderer_tree":sel.RENDERER_TREE,"engine_commit":pkg.ENGINE,"engine_tree":sel.ENGINE_TREE,
        "recipe_files":sel.recipe_files(recipe),"recovery":recovery,"archive_sha256":a.sha256,
        "archive_bytes":archive.stat().st_size,"manifest_sha256":sha(u/"manifest.json"),
        "installed_seal_sha256":sha(slot/"installed.json"),"slot_relative_path":"slots/"+a.sha256}
    # All newly generated files retained. No cleanup authorization.
    durable(u/"candidate.pending.json",pkg.encoded(record),native)
    # Fail before admitting a candidate if any object required by the
    # installed selector lacks private custody. Never normalize old objects.
    for label,path in (("root",root),("update",u),("recipe",recipe),("source",source),
        ("state",root/"state"),("experiment",root/"experiment"),("archive",archive),
        ("manifest",u/"manifest.json"),("pending_record",u/"candidate.pending.json")):
        try:native.verify_private(path)
        except OSError as exc:raise RuntimeError("private admission custody: "+label) from exc
    os.rename(u/"candidate.pending.json",u/"candidate.json")
    native.verify_private(u/"candidate.json")
    print("INCREMENTAL_INSTALLED_PREFLIGHT=PASS; AV_RENDERS=0",flush=True)
    print("INCREMENTAL_CANDIDATE_JSON="+json.dumps(record,sort_keys=True),flush=True)
    print("INCREMENTAL_SPACE_JSON="+json.dumps({"before_free_bytes":free_start,"after_free_bytes":shutil.disk_usage(root).free,
           "minimum_sampled_free_bytes":free_min,"scope":"checkpoint samples, not physical peak"}),flush=True)

def main():
    need(len(sys.argv)==5 and sys.argv[1] in ("plan","install"),"explicit mode/root/recipe required")
    mode=sys.argv[1];root=Path(sys.argv[2]).absolute()
    old,old_slot,old_py=sel.shared(root)
    need(Path(sys.executable).resolve()==old_py and Path(sys.prefix).resolve()==old_slot/"venv","original slot orchestrator")
    recipe,rev,tree=sel.recipe_identity(root);u=recipe.parent
    need((rev,tree)==tuple(sys.argv[3:]),"reviewed recipe pin")
    native=native_original(root,old_slot)
    for p in (root,u,recipe,root/"state",root/"experiment"):native.verify_private(p)
    wheels,tools=inputs(root,old_slot,native)
    initial=budget(root,old_slot,wheels,tools)
    if mode=="plan":
        print("H38_PREDECESSOR_READONLY=PASS; NO_RECOVERY_OR_RENDER",flush=True)
        print("INCREMENTAL_BUDGET_JSON="+json.dumps(initial,sort_keys=True),flush=True)
        need(initial["admissible"],"insufficient space before recovery")
        return
    install(root,u,recipe,rev,tree,old,old_slot,old_py,native,wheels,tools,initial)

if __name__=="__main__":
    try: main()
    except (Exception,KeyboardInterrupt) as exc:
        print("INCREMENTAL_STOP="+type(exc).__name__+"; PRESERVE; NO_RETRY",file=sys.stderr,flush=True)
        raise SystemExit(1) from None
