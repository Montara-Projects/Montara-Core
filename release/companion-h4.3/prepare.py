"""Private Windows successor. PLAN is read-only. BUILD is later authorized,
offline, in a new slot; no physical action has been performed by this recipe.
No downloads, archive upload, global install, cleanup, activation or render.
"""
import argparse
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import zipfile

HERE=Path(__file__).resolve().parent
RECIPE=HERE.parent.parent
sys.path.insert(0,str(HERE))
import protected_release as protected
import song_release as song
CORE,TREE=protected.CORE,protected.TREE
OLD="a4051f60143619869fd80499deddeefcf407825362ab5940f2206068c8a29dc8"
OLD_SEAL="eca3ea4548573a315d67a77836e718e74f7f42e45578c85bd4b9e254427e2595"
FLOOR=2*1024**3

def need(ok,msg):
    if not ok:raise RuntimeError(msg)
def sha(path):
    with path.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def enc(value):return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def read(path):
    need(path.is_file() and path.stat().st_size<=8*1024**2,"bounded metadata")
    def unique(pairs):
        result={}
        for k,v in pairs:
            need(k not in result,"duplicate metadata")
            result[k]=v
        return result
    return json.loads(path.read_bytes(),object_pairs_hook=unique)
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

def payload_paths():
    result={}
    for folder,names in (
        ("companion_h3_2",("local.py","native_fs.py")),
        ("companion_h3_3",("client.py","credentials.py","lifecycle.py","pairing.py")),
        ("companion_h4_2",("composition.py","integrated_client.py","integrated_state.py","mix_session.py",
            "frame_session.py","preview.py","song_range.py","slice.py","local_page.py","local-page.html")),
        ("av_h4_2",("mix_pcm.py",))):
        for name in names:result["app/"+folder+"/"+name]=RECIPE/"experiments"/folder/name
    for name in ("bridge.py",):result["app/h41/"+name]=RECIPE/"release/companion-h4.1"/name
    for name in ("physical.py","song_selection.py","renew_leaf.py","slot_runtime.py","launch.py","protected_release.py","song_release.py","protected-bundle-manifest.json"):result["app/h43/"+name]=HERE/name
    result["app/h43/package_helper.py"]=RECIPE/"release/companion-h3.10-wan/package.py"
    return result

def wheels(root,update,plan,*,require_extra=False):
    found={};missing=[]
    for group,folder in ((plan["historical"],root/"wheels"),(plan["additional"],update/"delta-wheels")):
        for name,row in sorted(group.items()):
            p=folder/Path(row["file"]).name
            if not p.exists() and name in plan["additional"]:
                # Two exact known cache locations from H43 Stage and recovery.
                # Any reuse is hash-pinned; no online download or search of user folders.
                cached=[root/"updates"/rev/"delta-wheels"/Path(row["file"]).name for rev in
                        ("e3dfcfdfff5c9a53509ba33601a915efbd667da0","f066c446a188e3542d598084db088ac7797d9ece")]
                cached=[x for x in cached if os.path.lexists(x)]
                for x in cached:need(x.is_file() and x.stat().st_size==row["bytes"] and sha(x)==row["sha256"],"historical wheel identity")
                if not cached:missing.append(name);continue
                p=cached[0]
            need(p.is_file() and p.stat().st_size==row["bytes"] and sha(p)==row["sha256"],"wheel identity")
            found[name]=(p,row)
    need(not require_extra or not missing,"four approved delta wheels required")
    return found,missing

def identity(root,revision,tree,core_manifest_sha256):
    need(sys.platform=="win32" and sys.flags.isolated and sys.flags.dont_write_bytecode and
         sys.getwindowsversion().build==19045 and not ctypes.windll.shell32.IsUserAnAdmin(),
         "ordinary physical Windows only")
    need(root.is_absolute() and root.resolve()==root and root.name=="MontaraV2Lab" and
         RECIPE==root/"updates"/revision/"recipe","private recipe path")
    old=root/"slots"/OLD
    sealpath=old/"installed.json"
    need(sha(sealpath)==OLD_SEAL and Path(sys.prefix).resolve()==old/"venv" and
         Path(sys.executable).resolve()==old/"venv/Scripts/python.exe","exact previous slot")
    seal=read(sealpath)
    helper=old/"app/companion_h3_2/native_fs.py"
    need(sha(helper)==seal["files"]["app/companion_h3_2/native_fs.py"]["sha256"] and
         sha(Path(sys.executable))==seal["files"]["venv/Scripts/python.exe"]["sha256"],"old executable/helper")
    sys.path[:0]=[str(old/"app/companion_h3_3"),str(helper.parent)]
    import native_fs as native
    native.verify_private(root);native.verify_private(old);native.verify_private(sealpath)
    selector=load("h310_selector",RECIPE/"release/companion-h3.10-wan/selector.py")
    pkg=selector.pkg
    git=selector.environment(root)
    selector.checkout(RECIPE,revision,tree)
    provenance=RECIPE.parent/song.PROVENANCE
    native.verify_private(provenance)
    p=song.source_manifest(provenance,core_manifest_sha256)
    song.verify_source(p,pkg.command,git,RECIPE)
    protected.verify_provenance(HERE/"protected-bundle-manifest.json")
    need(pkg.inventory(old,native)==seal["files"],"old slot integrity")
    historical=root/"slots"/"b11b73e15d317f3afed457f47f57470ebf6977525c1887e4f02f4e71ad82d73a"
    native.verify_private(historical)
    hs=historical/"installed.json";native.verify_private(hs)
    need(sha(hs)=="05cf6a600ec5808f02ba464c680aa523e140a9b3cb9311d7048de27eb8d171c4" and
         pkg.inventory(historical,native)==read(hs)["files"],"H43 historical slot integrity")
    protected.verify_wheel(historical/"wheels"/protected.WHEEL)
    verify_slot08(root,pkg,native)
    cw=song.wheel_path(RECIPE.parent)
    native.verify_private(cw);song.verify_wheel(cw,p,RECIPE/"src")
    native.verify_private(root/"state");native.verify_private(root/"state/companion.lock")
    need((root/"state/companion.lock").stat().st_size==1,"historic lock")
    runtime=pkg.target();tools=pkg.tools()
    for path in (RECIPE,RECIPE.parent,root/"wheels",root/"build-tools"):
        native.verify_private(path)
    return old,native,selector,pkg,git,runtime,tools,p

def verify_slot08(root,pkg,native):
    slot=root/"slots"/song.SLOT08
    native.verify_private(slot)
    manifest=slot/"manifest.json";seal=slot/"installed.json"
    native.verify_private(manifest);native.verify_private(seal)
    need(sha(manifest)==song.SLOT08 and sha(seal)==song.SLOT08_SEAL and
         read(seal)["manifest_sha256"]==song.SLOT08 and pkg.inventory(slot,native)==read(seal)["files"],
         "accepted slot08 inventory")
    protected.verify_slot_manifest(read(manifest))
    protected.verify_wheel(slot/"wheels"/protected.WHEEL)
    protected.verify_provenance(slot/"app/h43/protected-bundle-manifest.json")

def durable(path,data,native):
    with path.open("xb") as f:f.write(data);f.flush();os.fsync(f.fileno())
    native.own_new(path)

def run(pkg,args,cwd):
    return pkg.command(args,cwd=cwd)

def donor_status(root,pkg,git,plan):
    rows={"renderer":plan["renderer_pin"],"engine":plan["engine_pin"],
          "mix-wrapper-h43":plan["wrapper_pin"],"mixer-h43":plan["mixer_pin"]}
    missing=[]
    for name,pin in rows.items():
        path=root/"checkouts"/name
        if not path.exists():missing.append(name);continue
        pkg.checkout(path,pin)
    if "mixer-h43" not in missing:
        m=root/"checkouts/mixer-h43"
        for name,key in (("LICENSE","mixer_license_blob"),("THIRD_PARTY_NOTICES.md","mixer_notices_blob")):
            need(run(pkg,[git,"-C",m,"rev-parse","HEAD:"+name],root)==plan[key],"MIX notices pin")
    return missing

def locked_state_snapshot(root,selector,native):
    """H4.3 only, called while installation_lock is held.
    Windows locks the byte against reads through other handles, even in this
    process. Observe the permanent lock by metadata/ACL, not file contents.
    All other historical state and experiment entries retain the old snapshot.
    """
    import win32security
    flags=win32security.OWNER_SECURITY_INFORMATION|win32security.DACL_SECURITY_INFORMATION
    result={}
    lock=root/"state/companion.lock"
    for folder in (root/"state",root/"experiment",root/"wan-profiles",root/"h43-trust",root/"maintenance"):
        if not os.path.lexists(folder):
            result[folder.relative_to(root).as_posix()]="absent";continue
        selector.pkg.plain(folder)
        result[folder.relative_to(root).as_posix()]="present"
        for p in sorted(folder.rglob("*")):
            selector.pkg.plain(p)
            need(p.is_dir() or p.is_file(),"unexpected state object")
            key=p.relative_to(root).as_posix()
            if p==lock:
                native.verify_private(p)
                info=p.lstat()
                need(stat.S_ISREG(info.st_mode) and info.st_size==1 and
                     info.st_ino!=0 and info.st_nlink==1,"stable installation lock identity")
                acl=win32security.GetNamedSecurityInfo(str(p),win32security.SE_FILE_OBJECT,flags)
                result[key]=("locked-metadata-v1",info.st_dev,info.st_ino,info.st_size,
                             info.st_nlink,info.st_mode,info.st_mtime_ns,info.st_ctime_ns,
                             getattr(info,"st_file_attributes",0),
                             win32security.ConvertSecurityDescriptorToStringSecurityDescriptor(
                                 acl,win32security.SDDL_REVISION_1,flags))
            else:
                result[key]=None if p.is_dir() else selector.sha(p)
            need(len(result)<=30000,"state inventory limit")
    need("state/companion.lock" in result,"installation lock missing")
    return result

def build(a,ctx,plan,found,update):
    old,native,selector,pkg,git,runtime,tools,provenance=ctx
    root=a.root
    need(a.approval=="FER_APPROVED_H43_PRIVATE_BUILD" and a.closure is not None and
         a.closure_sha256 is not None,"separate authorized private build required")
    native.verify_private(a.closure)
    need(sha(a.closure)==a.closure_sha256,"private release decision changed")
    decision=read(a.closure)
    need(decision=={"schema":2,"scope":"private-synthetic-windows","status":"GO_PRIVATE_BUILD",
                    "recipe_commit":a.recipe_commit,"recipe_tree":a.recipe_tree,**song.pins(provenance),
                    "baseline_manifest_sha256":song.SLOT08,"baseline_seal_sha256":song.SLOT08_SEAL},"release decision not applicable")
    need(len(found)==26 and not donor_status(root,pkg,git,plan),"complete private inputs required")
    for p,row in found.values():native.verify_private(p)
    build_tools=[]
    for name,h in pkg.PROVIDERS["build_tools"].items():
        p=root/"build-tools"/name;native.verify_private(p);need(sha(p)==h,"build tool pin");build_tools.append(p)
    # Reuse the proven disk estimate; no separate user prompt in this approved block.
    provision=load("h310_provision",RECIPE/"release/companion-h3.10-wan/provision.py")
    budget=provision.budget(root,old,[p for p,_ in found.values()]+[song.wheel_path(update)],build_tools)
    need(budget["admissible"],"insufficient space")
    from lifecycle import installation_lock,private
    with installation_lock(private(root/"state")):
        verify_slot08(root,pkg,native)
        before=locked_state_snapshot(root,selector,native)
        need(not any(os.path.lexists(update/n) for n in ("h43-build","h43-started.json","candidate-h43.json")),
             "previous build preserved")
        durable(update/"h43-started.json",enc({"recipe":a.recipe_commit,"budget":budget}),native)
        scratch=update/"h43-build";native.make_private(scratch)
        delta=update/"delta-wheels"
        if not os.path.lexists(delta):native.make_private(delta)
        native.verify_private(delta)
        for name,(source,row) in list(found.items()):
            if name not in plan["additional"]:continue
            target=delta/Path(row["file"]).name
            if source!=target:
                need(not os.path.lexists(target),"delta reuse target occupied")
                native.verify_private(source)
                with source.open("rb") as inp,target.open("xb") as out:
                    shutil.copyfileobj(inp,out);out.flush();os.fsync(out.fileno())
                native.own_new(target)
                need(target.stat().st_size==row["bytes"] and sha(target)==row["sha256"],"reused delta identity")
                found[name]=(target,row)
        free0=shutil.disk_usage(root).free
        def space():
            free=shutil.disk_usage(root).free
            need(free>=FLOOR and free0-free<=budget["peak_budget_bytes"],"space budget exhausted")
        sourcezip=scratch/"source.zip"
        run(pkg,[git,"-C",RECIPE,"archive","--format=zip","--output="+str(sourcezip),provenance["core_commit"],"--","src","pyproject.toml","README.md"],scratch)
        native.own_new(sourcezip)
        src=scratch/"src";native.make_private(src)
        with zipfile.ZipFile(sourcezip) as z:
            infos=z.infolist()
            need(len(infos)<30000 and sum(i.file_size for i in infos)<64*1024**2,"source archive bounds")
            for i in infos:
                pkg.filename(i.filename.rstrip("/"))
                need(stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG,stat.S_IFDIR),"nonregular archive member")
            z.extractall(src)
        pkg.inventory(src,native,normalize=True)
        base=root/"runtime/python.exe"
        wheel_dir=scratch/"wheel";native.make_private(wheel_dir)
        cw=song.wheel_path(update)
        native.verify_private(cw);song.verify_wheel(cw,provenance,src/"src")
        space()
        expected={f.relative_to(src/"src").as_posix():sha(f) for f in (src/"src/montara_core").rglob("*") if f.is_file()}
        with zipfile.ZipFile(cw) as z:
            names=[n for n in z.namelist() if n.startswith("montara_core/") and not n.endswith("/")]
            need(len(names)==len(set(names)) and set(names)==set(expected) and
                 all(hashlib.sha256(z.read(n)).hexdigest()==expected[n] for n in names),"Core wheel exact source")
        members=payload_paths();members["wheels/"+cw.name]=cw
        members["app/h43/"+song.PROVENANCE]=update/song.PROVENANCE
        local_page=load("work009_local_page",RECIPE/"experiments/companion_h4_2/local_page.py")
        bundle=scratch/"local-bundle.js"
        durable(bundle,local_page.build_local_bundle(RECIPE/"experiments/companion_h4_2"),native)
        members["app/companion_h4_2/local-bundle.js"]=bundle
        files={rel:{"bytes":p.stat().st_size,"sha256":sha(p)} for rel,p in sorted(members.items())}
        versions={k:{"version":v["version"],"sha256":v["sha256"],"bytes":v["bytes"],"file":p.name} for k,(p,v) in found.items()}
        versions["montara-core"]={"version":pkg.wheel_info(cw)["version"],"sha256":sha(cw),"bytes":cw.stat().st_size,"file":cw.name}
        owner_assets={name:sha(RECIPE/"experiments/owner_h4_3"/name) for name in
                      ("index.html","owner.js","frame-editor.js","mix-levels.js","montara.css")}
        manifest={"format":6,"scope":"private-synthetic-windows","layout":"short-v1",**song.pins(provenance),
            "compatibility":{"protocol":1,"capabilities":["lifecycle.v1","mix.pcm.v1","export.stage-frame-v1","song.full.v1"],
                             "mix_workspace":"short-v1","owner_journal":"intent-v1","owner_assets":owner_assets,
                             "local_bundle_sha256":files["app/companion_h4_2/local-bundle.js"]["sha256"]},
            "recipe_commit":a.recipe_commit,"recipe_tree":a.recipe_tree,"baseline_seal_sha256":song.SLOT08_SEAL,
            "release_decision_sha256":a.closure_sha256,"runtime":runtime,"tools":tools,"wheels":versions,"files":files}
        song.verify_slot_manifest(manifest,provenance)
        raw=enc(manifest);digest=hashlib.sha256(raw).hexdigest()
        slot=root/"slots"/digest
        native.make_private(slot)
        for rel,p in members.items():
            pkg.filename(rel)
            target=slot/rel
            target.parent.mkdir(parents=True,exist_ok=True)
            with p.open("rb") as source,target.open("xb") as dest:shutil.copyfileobj(source,dest)
            need(sha(target)==files[rel]["sha256"],"payload changed")
        durable(slot/"manifest.json",raw,native)
        run(pkg,[base,"-I","-B","-m","venv","--copies",slot/"venv"],scratch)
        py=slot/"venv/Scripts/python.exe"
        run(pkg,[py,"-I","-B","-m","pip","--isolated","install","--no-index","--no-deps","--no-compile","--no-cache-dir",
                 *[p for p,_ in found.values()],slot/"wheels"/cw.name],scratch)
        run(pkg,[py,"-I","-B","-m","pip","check"],scratch);space()
        pkg.inventory(slot,native,normalize=True)
        result=run(pkg,[py,"-I","-B",slot/"app/h43/slot_runtime.py",digest],scratch)
        need("H43_NATIVE_PREFLIGHT=PASS; MIX_ABI=PASS; AV=0" in result.splitlines(),"installed native preflight")
        need(locked_state_snapshot(root,selector,native)==before and sha(old/"installed.json")==OLD_SEAL and
             pkg.inventory(old,native)==read(old/"installed.json")["files"],"historic evidence changed")
        verify_slot08(root,pkg,native)
        selector.checkout(RECIPE,a.recipe_commit,a.recipe_tree)
        inventory=pkg.inventory(slot,native)
        durable(slot/"installed.json",enc({"format":6,"manifest_sha256":digest,"files":inventory}),native)
        seal=sha(slot/"installed.json")
        need(pkg.inventory(slot,native)==inventory,"new seal changed");space()
        durable(update/"candidate-h43.json",enc({"format":6,"manifest_sha256":digest,"seal_sha256":seal,
             "recipe_commit":a.recipe_commit,"recipe_tree":a.recipe_tree,"scope":"private-synthetic-windows",
             "activation":"NOT_AUTHORIZED"}),native)
        print("H43_CANDIDATE_PREPARED=PASS; AV=0; ACTIVATION=NO; MANIFEST="+digest+"; SEAL="+seal,flush=True)

def verify_candidate(a,ctx,update):
    old,native,selector,pkg,git,runtime,tools,provenance=ctx
    need(a.manifest_sha256 is not None and a.seal_sha256 is not None,"exact candidate and seal required")
    need(pkg.HEX.fullmatch(a.manifest_sha256) and pkg.HEX.fullmatch(a.seal_sha256),"candidate digests")
    from lifecycle import installation_lock,private
    # This selector is the admission point even for a request to choose an
    # older sealed slot. Its decision is based on actual persisted layout.
    with installation_lock(private(a.root/"state")):
        selected=selector.managed_slot(a.root,a.manifest_sha256,a.seal_sha256,native)
    need(selected["format"]==6 and selected.get("compatibility",{}).get("owner_journal")=="intent-v1",
         "ordinary managed format6 required")
    record=update/"candidate-h43.json";native.verify_private(record)
    row=read(record)
    need(row=={"format":6,"manifest_sha256":a.manifest_sha256,"seal_sha256":a.seal_sha256,
               "recipe_commit":a.recipe_commit,"recipe_tree":a.recipe_tree,"scope":"private-synthetic-windows",
               "activation":"NOT_AUTHORIZED"},"candidate record")
    slot=a.root/"slots"/a.manifest_sha256
    native.verify_private(slot)
    manifest=slot/"manifest.json";seal=slot/"installed.json"
    native.verify_private(manifest);native.verify_private(seal)
    s=read(seal);m=read(manifest)
    song.verify_slot_manifest(m,provenance)
    need(m["baseline_seal_sha256"]==song.SLOT08_SEAL,"slot08 baseline pin")
    embedded=slot/"app/h43"/song.PROVENANCE;native.verify_private(embedded)
    need(song.source_manifest(embedded,a.core_manifest_sha256)==provenance,"installed provenance")
    song.verify_wheel(slot/"wheels"/song.WHEEL,provenance,RECIPE/"src")
    protected.verify_provenance(slot/"app/h43/protected-bundle-manifest.json")
    need(sha(manifest)==a.manifest_sha256 and sha(seal)==a.seal_sha256 and
         s["format"]==6 and s["manifest_sha256"]==a.manifest_sha256 and
         m["recipe_commit"]==a.recipe_commit and m["recipe_tree"]==a.recipe_tree and
         s["files"]==pkg.inventory(slot,native),"candidate verification")
    local_page=load("work009_local_page_verify",RECIPE/"experiments/companion_h4_2/local_page.py")
    bundle=slot/"app/companion_h4_2/local-bundle.js"
    need(bundle.read_bytes()==local_page.build_local_bundle(RECIPE/"experiments/companion_h4_2") and
         m["compatibility"]["local_bundle_sha256"]==sha(bundle),"sealed static local bundle")
    need(m["compatibility"]["owner_assets"]=={name:sha(RECIPE/"experiments/owner_h4_3"/name) for name in
         ("index.html","owner.js","frame-editor.js","mix-levels.js","montara.css")},"owner asset identity")
    for rel,source in payload_paths().items():
        need(m["files"][rel]=={"bytes":source.stat().st_size,"sha256":sha(source)} and
             s["files"][rel]==m["files"][rel],"installed source identity")
    need(m["runtime"]==runtime and m["tools"]==tools,"shared profile drift")
    print("H43_CANDIDATE_VERIFY=PASS; AV=0; ACTIVATION=NO",flush=True)

def main():
    p=argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("--root",type=Path,required=True)
    p.add_argument("--recipe-commit",required=True);p.add_argument("--recipe-tree",required=True)
    p.add_argument("--core-manifest-sha256",required=True)
    p.add_argument("--mode",choices=("plan","build","verify","session","maintenance"),default="plan")
    p.add_argument("--approval");p.add_argument("--closure",type=Path);p.add_argument("--closure-sha256")
    p.add_argument("--manifest-sha256");p.add_argument("--seal-sha256")
    p.add_argument("--config",type=Path);p.add_argument("--config-sha256")
    p.add_argument("--maintenance-plan",type=Path);p.add_argument("--plan-sha256")
    a=p.parse_args()
    ctx=identity(a.root,a.recipe_commit,a.recipe_tree,a.core_manifest_sha256)
    plan=read(HERE/"wheel-plan.json");update=RECIPE.parent
    protected.verify_plan(plan)
    if a.mode in ("verify","session","maintenance"):
        verify_candidate(a,ctx,update)
        if a.mode=="maintenance":
            need(a.approval=="FER_APPROVED_H44_LEAF_7D_MAINTENANCE" and a.maintenance_plan is not None and
                 song.hexid(a.plan_sha256,64) and a.config is None,"separate leaf maintenance approval")
            old,native,selector,pkg,git,runtime,tools,provenance=ctx
            native.verify_private(a.maintenance_plan)
            need(sha(a.maintenance_plan)==a.plan_sha256,"maintenance plan pin")
            slot=a.root/"slots"/a.manifest_sha256
            py=slot/"venv/Scripts/python.exe";launch=slot/"app/h43/launch.py"
            native.verify_private(py);native.verify_private(launch)
            need(subprocess.run([str(py),"-I","-B",str(launch),"--manifest-sha256",a.manifest_sha256,
                "--seal-sha256",a.seal_sha256,"--maintenance-plan",str(a.maintenance_plan),
                "--plan-sha256",a.plan_sha256,"--approval",a.approval],cwd=a.root,check=False).returncode==0,
                "maintenance stopped")
        if a.mode=="session":
            need(a.approval=="FER_APPROVED_H43_PHYSICAL_SESSION" and a.config is not None and
                 a.config_sha256 is not None,"explicit managed session approval")
            old,native,selector,pkg,git,runtime,tools,provenance=ctx
            native.verify_private(a.config)
            need(sha(a.config)==a.config_sha256,"managed config pin")
            slot=a.root/"slots"/a.manifest_sha256
            py=slot/"venv/Scripts/python.exe";launch=slot/"app/h43/launch.py"
            native.verify_private(py);native.verify_private(launch)
            # New launcher revalidates its own format6 seal and profile.
            result=subprocess.run([str(py),"-I","-B",str(launch),"--manifest-sha256",a.manifest_sha256,
                "--seal-sha256",a.seal_sha256,"--config",str(a.config),"--config-sha256",a.config_sha256,
                "--approval",a.approval],cwd=a.root,check=False)
            need(result.returncode==0,"managed session stopped")
        return
    need(len(plan["historical"])==22 and len(plan["additional"])==4 and plan["core_commit"]==CORE,"wheel plan")
    found,missing=wheels(a.root,update,plan,require_extra=a.mode=="build")
    old,native,selector,pkg,git,runtime,tools,provenance=ctx
    donors=donor_status(a.root,pkg,git,plan)
    print("H43_PLAN="+json.dumps({"reused_wheels":22,"additional_wheels":4,"missing_delta":missing,
        "missing_donors":donors,"additional_compressed_bytes":sum(x["bytes"] for x in plan["additional"].values()),
        "free_bytes":shutil.disk_usage(a.root).free,"activation":"NOT_AUTHORIZED","AV":0},sort_keys=True),flush=True)
    if a.mode=="build":build(a,ctx,plan,found,update)

if __name__=="__main__":
    try:main()
    except (Exception,KeyboardInterrupt) as exc:
        print("H43_PREPARE_STOP="+type(exc).__name__+"; PRESERVE; NO_RETRY",flush=True)
        raise SystemExit(1) from None
