"""First native Mac bootstrap of the ordinary H4.3 slot.
PLAN is RO. BUILD requires a reviewed private profile and explicit separate
decision. VERIFY/SESSION reuse the sealed slot. No distribution or acquisition,
no global install, no V1 state, no automatic activation and no retry.
"""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import sys

HERE=Path(__file__).resolve().parent
RECIPE=HERE.parent.parent
sys.path.insert(0,str(HERE))
import prepare as common
import protected_release as protected
import song_release as song
import mac_profile as mac
import mac_wheel_plan as wheels
need=mac.need
sha=mac.sha
enc=common.enc
def load(name,path):return common.load(name,path)
pkg=load("h43_common_package",RECIPE/"release/companion-h3.10-wan/package.py")

def durable(path,data):
    with path.open("xb") as f:
        f.write(data);f.flush();os.fsync(f.fileno())
    path.chmod(0o600);mac.verify_private(path)
def newdir(path):
    path.mkdir(mode=0o700);mac.private_dir(path)
def identity(a):
    root=mac.private_dir(a.root)
    need(RECIPE==root/"updates"/a.recipe_commit/"recipe","ordinary private recipe path")
    for p in (root/"updates",RECIPE.parent,RECIPE,root/"checkouts",root/"wheels"):
        mac.private_dir(p)
        need(p.stat().st_dev==root.stat().st_dev,"private stage volume")
    profile,runtime,tools=mac.admit(root,a.profile_sha256,pkg)
    git=root/mac.TOOLS["git"]
    selector=load("h43_common_selector",RECIPE/"release/companion-h3.10-wan/selector.py")
    selector.checkout(RECIPE,a.recipe_commit,a.recipe_tree)
    manifest=mac.verify_private(RECIPE.parent/song.PROVENANCE)
    provenance=song.source_manifest(manifest,a.core_manifest_sha256)
    song.verify_source(provenance,pkg.command,git,RECIPE)
    protected.verify_provenance(HERE/"protected-bundle-manifest.json")
    plan,rows=wheels.load_closure(core_row=provenance['wheel'])
    protected.verify_plan(plan)
    need(len(rows)==26,"Mac combined closure")
    mac.private_dir(root/"wheels")
    need(not os.path.lexists(root/"wheels"/song.WHEEL),"new Core wheel must be staged separately")
    missing=wheels.check_wheels(root/"wheels",{k:v for k,v in rows.items() if k!="montara-core"},allow_missing=True)
    cw=mac.verify_private(song.wheel_path(RECIPE.parent))
    song.verify_wheel(cw,provenance,RECIPE/"src")
    for name,row in rows.items():
        if name!="montara-core" and name not in missing:mac.verify_private(root/"wheels"/row["file"])
    donors=common.donor_status(root,pkg,git,plan)
    for name in ("renderer","engine","mix-wrapper-h43","mixer-h43"):
        if name not in donors:
            folder=mac.private_dir(root/"checkouts"/name)
            need(folder.stat().st_dev==root.stat().st_dev,"private donor volume")
    return root,selector,runtime,tools,plan,rows,missing,donors,provenance
def input_wheel(root,row):
    return song.wheel_path(RECIPE.parent) if row['name']=='montara-core' else root/'wheels'/row['file']

def manifest_members(root,rows,provenance):
    # Exact shared payload allowlist from the Windows ordinary recipe. Only
    # Mac admission/lock metadata is added; no alternative client/renderer.
    members={rel:path.read_bytes() for rel,path in common.payload_paths().items()}
    for name in ("mac_profile.py","mac_wheel_plan.py","mac_browser.py","wheel-plan.json","mac-wheel-delta.json"):
        members["app/h43/"+name]=(HERE/name).read_bytes()
    local=load("work009_local_page",RECIPE/"experiments/companion_h4_2/local_page.py")
    members["app/companion_h4_2/local-bundle.js"]=local.build_local_bundle(RECIPE/"experiments/companion_h4_2")
    cw=mac.verify_private(song.wheel_path(RECIPE.parent))
    song.verify_wheel(cw,provenance,RECIPE/"src")
    members["app/h43/"+song.PROVENANCE]=(RECIPE.parent/song.PROVENANCE).read_bytes()
    members["wheels/"+cw.name]=cw.read_bytes()
    return members
def file_rows(members):
    return {rel:{"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()} for rel,raw in sorted(members.items())}
def compatibility(files):
    return {"protocol":1,"capabilities":["lifecycle.v1","mix.pcm.v1","export.stage-frame-v1","song.full.v1"],
            "mix_workspace":"short-v1","owner_journal":"intent-v1",
            "owner_assets":{name:sha(RECIPE/"experiments/owner_h4_3"/name) for name in
                 ("index.html","owner.js","frame-editor.js","mix-levels.js","montara.css")},
            "local_bundle_sha256":files["app/companion_h4_2/local-bundle.js"]["sha256"]}
def initial_names(root):
    return [root/name for name in ("slots","state","wan-profiles","h43-trust","home","tmp")]
@contextmanager
def existing_lock(root):
    # Same stable file and flock protocol as lifecycle.installation_lock.
    # Bootstrap never invents/replaces a lock on an existing installation.
    path=mac.verify_private(root/"state/companion.lock")
    need(path.stat().st_size==1 and stat.S_IMODE(path.stat().st_mode)==0o600,"stable installation lock")
    fd=os.open(path,os.O_RDWR|os.O_NOFOLLOW)
    try:
        s=os.fstat(fd);t=path.lstat()
        need((s.st_dev,s.st_ino)==(t.st_dev,t.st_ino),"installation lock changed")
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
    finally:os.close(fd)
def first_build(a,ctx):
    root,selector,runtime,tools,plan,rows,missing,donors,provenance=ctx
    need(a.approval=="FER_JM_APPROVED_H43_PRIVATE_MAC_BUILD" and a.closure is not None and
         a.closure.parent==RECIPE.parent and mac.hex64(a.closure_sha256),"separate FER/JM build decision")
    need(sha(mac.verify_private(a.closure))==a.closure_sha256 and mac.read(a.closure)=={
        "schema":2,"scope":mac.SCOPE,"status":"GO_PRIVATE_BUILD","recipe_commit":a.recipe_commit,
        "recipe_tree":a.recipe_tree,"profile_sha256":a.profile_sha256,**song.pins(provenance),
        "baseline_manifest_sha256":None,"baseline_seal_sha256":None},"Mac build decision")
    need(not missing and not donors,"incomplete private inputs")
    update=RECIPE.parent
    need(not any(os.path.lexists(p) for p in [*initial_names(root),update/"mac-started.json",update/"candidate-h43.json"]),
         "first Mac install only; preserve existing or partial installation")
    # Budget accounts for uncompressed wheel contents + copies + reserve.
    import zipfile
    unpacked=0
    for row in rows.values():
        with zipfile.ZipFile(input_wheel(root,row)) as z:
            unpacked+=sum(i.file_size for i in z.infolist())
    required=2*1024**3+2*unpacked+sum(x["bytes"] for x in rows.values())+512*1024**2
    need(shutil.disk_usage(root).free>=required,"insufficient private installation headroom")
    members=manifest_members(root,rows,provenance);files=file_rows(members)
    # First bootstrap is fenced durably before any new directory is created.
    durable(update/"mac-started.json",enc({"recipe_commit":a.recipe_commit,"profile_sha256":a.profile_sha256}))
    for p in initial_names(root):newdir(p)
    durable(root/"state/companion.lock",b"0")
    mac.clean_environment(root)
    versions={k:{f:v[f] for f in ("file","version","bytes","sha256")} for k,v in rows.items()}
    manifest={"format":6,"scope":mac.SCOPE,"layout":"short-v1",**song.pins(provenance),
        "compatibility":compatibility(files),
        "recipe_commit":a.recipe_commit,"recipe_tree":a.recipe_tree,"baseline_seal_sha256":None,
        "release_decision_sha256":a.closure_sha256,"mac_profile_sha256":a.profile_sha256,
        "runtime":runtime,"tools":{k:tools[k] for k in ("ffmpeg","ffprobe")},"wheels":versions,"files":files}
    song.verify_slot_manifest(manifest,provenance)
    raw=enc(manifest);digest=hashlib.sha256(raw).hexdigest()
    slot=root/"slots"/digest
    with existing_lock(root):
        newdir(slot)
        for rel,data in members.items():
            pkg.filename(rel);p=slot/rel
            p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            durable(p,data)
        durable(slot/"manifest.json",raw)
        # Final venv path from the outset; no relocating venv or global pip.
        base=root/mac.RUNTIME;py=slot/"venv/bin/python"
        from mac_venv import create
        py=create(base,slot/"venv",lambda args:pkg.command(args,cwd=root/"tmp"))
        pkg.command([py,"-I","-B","-m","pip","--isolated","install","--no-index","--no-deps","--no-compile","--no-cache-dir",
            *[input_wheel(root,v) for v in rows.values()]],cwd=root/"tmp")
        pkg.command([py,"-I","-B","-m","pip","check"],cwd=root/"tmp")
        need(shutil.disk_usage(root).free>=2*1024**3,"installation reserve exhausted")
        pkg.inventory(slot,None,normalize=True)
        result=pkg.command([py,"-I","-B",slot/"app/h43/slot_runtime.py",digest],cwd=root)
        need("H43_NATIVE_PREFLIGHT=PASS; MIX_ABI=PASS; AV=0" in result.splitlines(),"Mac native preflight")
        need(list((root/"state").iterdir())==[root/"state/companion.lock"] and
             not list((root/"wan-profiles").iterdir()) and not list((root/"h43-trust").iterdir()),"unexpected activation")
        selector.checkout(RECIPE,a.recipe_commit,a.recipe_tree)
        inventory=pkg.inventory(slot,None)
        for rel in inventory:mac.verify_private(slot/rel)
        durable(slot/"installed.json",enc({"format":6,"manifest_sha256":digest,"files":inventory}))
        seal=sha(slot/"installed.json")
        need(pkg.inventory(slot,None)==inventory,"slot changed after seal")
        durable(update/"candidate-h43.json",enc({"format":6,"manifest_sha256":digest,"seal_sha256":seal,
             "recipe_commit":a.recipe_commit,"recipe_tree":a.recipe_tree,"scope":mac.SCOPE,"activation":"NOT_AUTHORIZED"}))
    print("H43_MAC_CANDIDATE_PREPARED=PASS; AV=0; ACTIVATION=NO; MANIFEST="+digest+"; SEAL="+seal,flush=True)
    return digest,seal
def verify(a,ctx):
    root,selector,runtime,tools,plan,rows,missing,donors,provenance=ctx
    need(not missing and not donors and mac.hex64(a.manifest_sha256) and mac.hex64(a.seal_sha256),"exact Mac candidate")
    for name in ("state","slots","wan-profiles","h43-trust","home","tmp"):mac.private_dir(root/name)
    with existing_lock(root):
        selected=selector.managed_slot(root,a.manifest_sha256,a.seal_sha256,mac)
        record=mac.read(RECIPE.parent/"candidate-h43.json")
        need(record=={"format":6,"manifest_sha256":a.manifest_sha256,"seal_sha256":a.seal_sha256,
                     "recipe_commit":a.recipe_commit,"recipe_tree":a.recipe_tree,"scope":mac.SCOPE,"activation":"NOT_AUTHORIZED"},
             "candidate record")
        slot=root/"slots"/a.manifest_sha256
        manifest=mac.read(slot/"manifest.json");seal=mac.read(slot/"installed.json")
        song.verify_slot_manifest(manifest,provenance)
        embedded=mac.verify_private(slot/"app/h43"/song.PROVENANCE)
        need(song.source_manifest(embedded,a.core_manifest_sha256)==provenance,"installed provenance")
        song.verify_wheel(slot/"wheels"/song.WHEEL,provenance,RECIPE/"src")
        need(manifest==selected and manifest["scope"]==mac.SCOPE and manifest["format"]==6 and
             manifest["recipe_commit"]==a.recipe_commit and manifest["recipe_tree"]==a.recipe_tree and
             manifest["mac_profile_sha256"]==a.profile_sha256 and manifest["runtime"]==runtime and
             manifest["tools"]=={k:tools[k] for k in ("ffmpeg","ffprobe")} and
             manifest["baseline_seal_sha256"] is None,"Mac manifest")
        need(seal["files"]==pkg.inventory(slot,None) and
             manifest["wheels"]=={k:{f:v[f] for f in ("file","version","bytes","sha256")} for k,v in rows.items()},
             "Mac slot inventory and wheel closure")
        for rel in seal["files"]:mac.verify_private(slot/rel)
        # At verify, no local bundle regeneration: compare sealed bundle to the
        # exact recipe source bytes through the common deterministic builder.
        members=manifest_members(root,rows,provenance)
        need(manifest["files"]==file_rows(members) and manifest["compatibility"]==compatibility(manifest["files"]),
             "ordinary payload identity")
    print("H43_MAC_CANDIDATE_VERIFY=PASS; AV=0; ACTIVATION=NO",flush=True)
    return slot
def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("--root",type=Path,required=True)
    for k in ("recipe-commit","recipe-tree","profile-sha256","core-manifest-sha256"):p.add_argument("--"+k,required=True)
    p.add_argument("--mode",choices=("plan","build","verify","session"),default="plan")
    for k in ("approval","closure-sha256","manifest-sha256","seal-sha256","config-sha256"):p.add_argument("--"+k)
    p.add_argument("--closure",type=Path);p.add_argument("--config",type=Path)
    a=p.parse_args()
    ctx=identity(a)
    root,selector,runtime,tools,plan,rows,missing,donors,provenance=ctx
    if a.mode=="plan":
        print("H43_MAC_PLAN="+json.dumps({"wheel_count":len(rows),"missing_wheels":missing,"missing_donors":donors,
             "existing_installation":any(os.path.lexists(x) for x in initial_names(root)),
             "free_bytes":shutil.disk_usage(root).free,"AV":0,"ACTIVATION":"NOT_AUTHORIZED"},sort_keys=True),flush=True)
        return
    if a.mode=="build":
        a.manifest_sha256,a.seal_sha256=first_build(a,ctx)
        verify(a,identity(a))
        return
    slot=verify(a,ctx)
    if a.mode=="session":
        need(a.approval=="FER_JM_APPROVED_H43_PHYSICAL_MAC_SESSION" and a.config is not None and
             a.config.parent==root/"h43-trust" and mac.hex64(a.config_sha256) and
             sha(mac.verify_private(a.config))==a.config_sha256,"separate authorized FER/JM session")
        # No shell, no alternative launcher, no new authority.
        import subprocess
        py=slot/"venv/bin/python"
        cmd=[py,"-I","-B",slot/"app/h43/launch.py","--manifest-sha256",a.manifest_sha256,
             "--seal-sha256",a.seal_sha256,"--config",a.config,"--config-sha256",a.config_sha256,"--approval","FER_APPROVED_H43_PHYSICAL_SESSION"]
        need(subprocess.run(list(map(str,cmd)),cwd=root,check=False).returncode==0,"session stopped")
if __name__=="__main__":
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        print("H43_MAC_STOP="+type(e).__name__+"; PRESERVE; NO_RETRY; CONSULT_OWNER",flush=True)
        raise SystemExit(1) from None
