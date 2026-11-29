"""The one new audiovisual H3.2 gate; requires exact #40/#41 dependencies.

Trusted, isolated Linux process boundary; no network/device authentication claim.
No output media or journal is uploaded. Only sanitized quality/metrics report.
"""
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import resource
import sqlite3
import subprocess
import sys
import time
from uuid import uuid4

from montara_core.bootstrap.config import Config
from montara_core.bootstrap.core import build_core
from montara_core.domain.companion import envelope_digest
from montara_core.domain.execution import Shot, canonical_json
from montara_core.domain.jobs import AttemptRef, JobNotFound, JobState, TransitionError
from montara_core.adapters.zucker_engine import ZuckerEngineAdapter

from local import Registry, Publication, LocalError, require, validate_envelope, verify_portable_receipt


def config(root):
    return Config(sqlite_path=root/"core.db", media_root=root/"catalog",
                  workspace_root=root/"core-work", artifact_root=root/"core-artifacts")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


class ControlBoundary:
    """Actual serialization of control data crossing the in-process bridge.

    No network socket or cloud exists here. Counters describe this boundary,
    not host-wide egress, transport confidentiality or mislabelled payloads.
    """
    def __init__(self):
        self.bytes = dict(metadata=0, receipt=0, original=0, candidate=0,
                          proxy=0, preview=0)

    def control(self, kind, value):
        require(kind in {"metadata", "receipt"}, "media transfer disabled")
        raw = canonical_json(value).encode("utf-8")
        self.bytes[kind] += len(raw)
        return json.loads(raw)


def args_from_scope(scope):
    return (scope["owner"], AttemptRef(scope["job"],scope["attempt"],
                                       scope["generation"],scope["task"]),
            scope["device"], scope["origin"], scope["environment"])


def recover(root, scope, request_id):
    """Fresh interpreter, no adapter invocation, no registry or original I/O."""
    core = build_core(config(root), enable_companion=True)
    pub = Publication(root/"exports")
    intent = pub.read_intent(scope["attempt"])
    require(intent["scope"] == scope and intent["request_id"] == request_id,
            "local recovery context mismatch")
    args = args_from_scope(scope)
    token = core.companion.issue_receipt(*args, request_id, now=1000)
    boundary = ControlBoundary()
    receipt = boundary.control("receipt", core.companion.read_receipt(*args,token,now=1001))
    workspace=root/"local-work"/scope["attempt"]
    final=pub.reconcile(attempt=scope["attempt"],workspace=workspace,
                        receipt=receipt,verify_receipt=verify_portable_receipt)
    require(digest(final) == receipt["sha256"], "recovered result mismatch")
    require(core.jobs.get_job(scope["owner"],scope["job"]).state == JobState.SUCCEEDED,
            "logical result missing")
    return {"receipt_sha256": hashlib.sha256(canonical_json(receipt).encode()).hexdigest(),
            "output_sha256": digest(final), "bytes": boundary.bytes,
            "renders": 0, "available": True}


def disk_usage(root):
    # Allocated blocks, deduplicated by inode; checkpoint, not continuous peak.
    seen=set()
    blocks=0
    for path in root.rglob("*"):
        if path.is_symlink():
            continue
        info=path.stat()
        key=(info.st_dev,info.st_ino)
        if key not in seen:
            blocks += info.st_blocks * 512
            seen.add(key)
    return blocks


def main(jm, engine, root, tests):
    sys.path.insert(0,str(tests))
    from h3_av_oracle import load_fixture, execute_measured, verify_candidate
    root.mkdir(mode=0o700)
    for name in ("catalog","core-work","core-artifacts","local-work","exports"):
        (root/name).mkdir(mode=0o700)
    core=build_core(config(root),enable_companion=True)
    owner=core.projects.provision_account().id
    other=core.projects.provision_account().id
    project=core.projects.create_project(owner,"H3 isolated").id
    bank=root/"catalog"/project
    media=load_fixture(jm,bank)
    reps={}
    for filename,kind in (("camera-a.mp4","video"),("camera-b.mp4","video"),("master.wav","audio")):
        _,rep,_=core.media.register_original(owner,project,kind,filename)
        reps[filename]=rep.id
    # Fixture catalog provisioned in the same trusted lab, then physically
    # separated. No copy or network transfer of the originals to Core.
    originals=root/"local-originals"
    bank.rename(originals)
    media.h3_bank=originals
    require(media.verify_inputs(originals)==media.h3_manifest, "fixture move changed media")
    require(not list((root/"catalog").iterdir()), "originals remain in Core root")
    a,b,m=(reps[n] for n in ("camera-a.mp4","camera-b.mp4","master.wav"))
    recipe=core.media.save_recipe(owner,project,None,m,
                                  (Shot(a,0,2000),Shot(b,2000,4000),Shot(a,4000,6000)))
    job=core.companion.create_job(owner,project,"h3-local-export",recipe.id)
    require(core.jobs.claim() is None,"H2 worker claimed local task")
    ref=core.companion.claim(owner,job.id)
    require(ref is not None,"local claim failed")
    device=str(uuid4())
    request_id="h3-delivery-"+str(uuid4())
    scope={"owner":owner,"device":device,"origin":"https://h3.invalid","environment":"isolated",
           "project":project,"job":job.id,"task":ref.task_id,"attempt":ref.id,
           "generation":ref.generation,"operation":"export"}
    args=args_from_scope(scope)
    require(args[1]==ref,"ref mismatch")
    token,issued=core.companion.issue_execution(*args,request_id,now=10,ttl=300)
    fp=envelope_digest(issued)
    authorized=core.companion.authorize_execution(*args,token,fp,now=11)
    boundary=ControlBoundary()
    envelope=boundary.control("metadata",authorized)
    validate_envelope(envelope,fp,scope,request_id)
    context=(scope["environment"],owner,project,device)
    by_rep={v:k for k,v in reps.items()}
    registry=Registry()
    start=time.monotonic()
    for source in envelope["sources"]:
        registry.register(context,source,originals,by_rep[source["representation_id"]])
    registration_sec=time.monotonic()-start
    baseline_disk=disk_usage(root)
    spec,staging=registry.stage(context,envelope["sources"],envelope["snapshot"],
                                envelope["snapshot_sha256"],scope,root/"local-work")
    staged_disk=disk_usage(root)
    require(set(spec.workspace.iterdir())=={i.path for i in spec.inputs}, "unexpected staging")
    # Recheck authorization immediately before entering the single adapter call.
    core.companion.authorize_execution(*args,token,fp,now=12)
    print("H3_RENDER_START=1",flush=True)
    candidate,engine_metrics=execute_measured(ZuckerEngineAdapter(jm,engine),spec)
    print("H3_RENDER_FINISHED=1",flush=True)
    oracle=verify_candidate(media,spec,candidate)
    rendered_disk=disk_usage(root)
    manifest=json.loads((spec.workspace/"engine/candidate-manifest.json").read_text())
    require(candidate.size_bytes<=envelope["max_candidate_bytes"],"candidate exceeds limit")
    pub=Publication(root/"exports")
    location=str(uuid4())
    pub.prepare(scope=scope,envelope_sha256=fp,request_id=request_id,manifest=manifest,
                workspace=spec.workspace,location_id=location)
    # An expired execute grant must not publish even this valid candidate.
    try:
        core.companion.commit(*args,token,fp,manifest,location,now=310)
    except TransitionError:
        pass
    else:
        raise LocalError("expired grant committed")
    require(not list((root/"exports").glob("*.mp4")),"visible result before commit")
    new_token,new_envelope=core.companion.issue_execution(*args,request_id,now=311)
    require(new_envelope==envelope,"snapshot changed on reauthorization")
    # Cross-boundary bytes are canonical metadata, never candidate/original.
    start=time.monotonic()
    receipt=core.companion.commit(*args,new_token,fp,boundary.control("metadata",manifest),
                                 location,now=312)
    commit_sec=time.monotonic()-start
    receipt_hash=hashlib.sha256(canonical_json(receipt).encode()).hexdigest()
    require(verify_portable_receipt(pub.read_intent(ref.id),receipt),"commit receipt mismatch")
    require(receipt["availability"]=="unverified_local","Core claimed local availability")
    require(not list((root/"exports").glob("*.mp4")),"publication before reconcile")
    core.companion.revoke(*args,new_token)
    # Model lost ACK: discard receipt, restart real process and ask Core afresh.
    del receipt,core
    command=[sys.executable,"-I","-c",
             "import runpy,sys; sys.path.insert(0,sys.argv.pop(1)); runpy.run_path(sys.argv.pop(1),run_name='__main__')",
             str(Path(__file__).parent),str(Path(__file__)), "--recover",str(root),
             canonical_json(scope),request_id]
    start=time.monotonic()
    result=json.loads(subprocess.check_output(command,text=True,timeout=45))
    reconcile_sec=time.monotonic()-start
    require(result["receipt_sha256"]==receipt_hash and result["output_sha256"]==candidate.sha256
            and result["renders"]==0,"reopened receipt/result mismatch")
    final=root/"exports"/(location+".mp4")
    require(final.is_file() and digest(final)==candidate.sha256,"published bytes changed")
    # A second recovery after dropping the private candidate link must not rerender.
    candidate.path.unlink()
    replay=json.loads(subprocess.check_output(command,text=True,timeout=45))
    require(replay["receipt_sha256"]==receipt_hash and replay["output_sha256"]==candidate.sha256
            and replay["renders"]==0,"receipt replay failed")
    # Availability loss is not permission to rerender; leave final restored after test.
    hidden=final.with_suffix(".held")
    final.rename(hidden)
    try:
        try:
            recover(root,scope,request_id)
        except LocalError:
            pass
        else:
            raise LocalError("missing final incorrectly available")
    finally:
        hidden.rename(final)
    core=build_core(config(root),enable_companion=True)
    try:
        core.companion.issue_receipt(other,ref,device,scope["origin"],scope["environment"],
                                     request_id,now=1200)
    except (JobNotFound,TransitionError):
        pass
    else:
        raise LocalError("other owner recovered receipt")
    with sqlite3.connect(root/"core.db") as db:
        require(db.execute("SELECT count(*) FROM companion_deliveries WHERE receipt IS NOT NULL").fetchone()==(1,),
                "duplicate logical result")
        require(db.execute("SELECT count(*) FROM artifact_publications").fetchone()==(0,),
                "H2 publication unexpectedly used")
    require(not list((root/"catalog").iterdir()) and not list((root/"core-work").iterdir())
            and not list((root/"core-artifacts").iterdir()), "media in Core roots")
    require(media.verify_inputs(originals)==media.h3_manifest,"original fixture changed")
    require(digest(final)==candidate.sha256,"local publication changed")
    counts={k:boundary.bytes[k]+result["bytes"][k]+replay["bytes"][k] for k in boundary.bytes}
    report={"status":"PASS","scope":"isolated Linux trusted in-process H3.2",
            "render_calls":1,"restart_render_calls":0,"oracle":oracle,
            "local_publication":"PASS","receipt_recovery":"PASS","receipt_replay":"PASS",
            "missing_availability":"PASS","foreign_owner":"PASS","expired_execute":"PASS",
            "core_media_roots_empty":True,"originals_unchanged":True,
            "control_boundary_bytes":counts,"traffic_scope":"serialized in-process metadata only, not network capture",
            "registration_wall_sec":registration_sec,**staging,"commit_wall_sec":commit_sec,
            "reconcile_wall_sec":reconcile_sec,"engine":engine_metrics,
            "allocated_disk_checkpoints_bytes":{"before_staging":baseline_disk,"after_staging":staged_disk,
                 "after_render":rendered_disk,"final":disk_usage(root)},
            "rss_self_high_water_kib":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            "rss_reaped_children_high_water_kib":resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
            "native_auth":"NOT RUN","network_egress_capture":"NOT RUN","native_win_mac":"NOT RUN"}
    (root/"quality-report.json").write_text(json.dumps(report,indent=2))
    print(json.dumps(report),flush=True)


if __name__=="__main__":
    if sys.argv[1]=="--recover":
        print(json.dumps(recover(Path(sys.argv[2]),json.loads(sys.argv[3]),sys.argv[4])))
    else:
        main(*(Path(x).resolve() for x in sys.argv[1:]))
