"""MIX execution under existing lease, installation lock and global reservation.
One real isolated donor worker per exact authorized attempt. Never re-run after
uncertain ACK; verified candidates can reconcile the same Core receipt.
Linux lab default; native execution requires an explicit physical profile.
"""
import hashlib
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import time
from uuid import uuid4
from client import check,uuid4_value,sha_value,validated_ref
from integrated_client import MIX_CAP,LIMIT,SONG_MIX_PROFILE,validate_mix_envelope,binding
from local import regular,exclusive,hash_stream,mkdir_at,sync_dir
from lifecycle import (private,read,write,installation_lock,reserve,release,Lease,Watch,
                       same_running,FREE_FLOOR,admit_short_workspace,SHORT_LAYOUT)
from mix_pcm import verify_master,verify_bound_master,verify_checkout,MIXER_PIN,WRAPPER_PIN
from montara_core.domain.companion import envelope_digest
from montara_core.domain.execution import canonical_json
from montara_core.adapters.native_engine_process import (native_env,run_native,NativeStopped,
    NativeTimeoutDrained,NativeStopUnconfirmed)

CORRELATION={"scope","mix_revision_id","mix_plan_sha256"}
TERMINAL={"failed","cancelled","interrupted","superseded"}
def mix_choice(body,scope):
    check(type(body) is dict and set(body)==CORRELATION and body["scope"]==scope and
          uuid4_value(body["mix_revision_id"]) and sha_value(body["mix_plan_sha256"]),"MIX correlation")
    return dict(body)

def record_for(state,row):
    ref=validated_ref(row["ref"]);request=row["request_id"]
    check(row["state"]=="running" and request.startswith("h42-") and uuid4_value(request[4:]),"MIX request")
    env=row["envelope"]
    scope={**state.scope,"job":ref["job_id"],"task":ref["task_id"],"attempt":ref["id"],
           "generation":ref["generation"],"operation":"mix"}
    validate_mix_envelope(env,scope,request,song_enabled=getattr(state,"song_enabled",False),
                          original_budget=getattr(state,"original_budget",8*1024**3))
    return {"ref":ref,"request_id":request,"envelope":env,"envelope_sha256":envelope_digest(env)}

def exact_receipt(record,verified,receipt):
    ref=record["ref"];env=record["envelope"];plan=env["snapshot"];master=verified["manifest"]["master"]
    b=binding(receipt["binding"],profile=plan["profile"])
    expected={"schema":1,"receipt_id":ref["id"],"job_id":ref["job_id"],"task_id":ref["task_id"],
              "attempt_id":ref["id"],"generation":ref["generation"],"request_id":record["request_id"],
              "mix_revision_id":plan["mix_revision_id"],"mix_plan_sha256":env["snapshot_sha256"],
              "envelope_sha256":record["envelope_sha256"],"binding":b,
              "location":{"kind":"local","id":verified["location_id"],"device":env["scope"]["device"]},
              "availability":"unverified_local"}
    check(receipt==expected and (b["mix_revision_id"],b["mix_plan_sha256"],b["sha256"],b["size_bytes"])==
          (plan["mix_revision_id"],env["snapshot_sha256"],master["sha256"],master["size_bytes"]),
          "MIX receipt identity")
    return b

def private_child(root,label):
    with root.open() as fd:
        mkdir_at(fd,label);sync_dir(fd)
    return private(root.path/label)

# Exact bounded profile inventory (Eugenia #90 7480451215).
# This is a conservative admission policy, not a universal OS path limit.
# All paths include their actual directory and temporary-file suffixes.
_MIX_PROJECT="worker/ZuckerMixer/tracks-"+ "a"*20
_MIX_STATE=_MIX_PROJECT+"/.zuckermixer"
_MIX_PATHS=(
    _MIX_PROJECT+"/.migrating-"+"a"*32,
    _MIX_PROJECT+"/project.json",_MIX_PROJECT+"/renders",
    _MIX_STATE+"/.song_analysis_1_"+"a"*64+".npz.tmp.npz",
    _MIX_STATE+"/cache/stem-envelopes/"+"a"*64+".npy",
    _MIX_STATE+"/whisper_second_pass_candidate.json.tmp",
    _MIX_STATE+"/cache/.jam_detection_envelopes_"+"a"*16+".npz.tmp.npz",
    "worker/mix/cache/stem-envelopes/"+"a"*64+".npy",
    "worker/state/audio_cache/"+"a"*24+"/.track-0.wav.tmp",
    "worker/state/runtime/default","worker/state/job_status","worker/state/render_diagnostics",
    "worker/state/.jam_detection_envelopes_"+"a"*16+".npz.tmp.npz",
    "worker/donor/mixer_adapter/single_song.py","worker/donor/mixer_adapter/extract.py",
    "worker/donor/track_types.py","worker/tracks/track-0.wav","worker/tracks/track-1.wav",
    "worker/master.wav","worker/master-manifest.json","worker/delivery.mp3",
    "worker/mix/pcm-artifacts/song_01_premaster.wav","worker/mix/pcm-artifacts/song_01_master.wav",
    "tmp/jam_song_01_"+"a"*16+"/song_01_premaster.wav",
    "tmp/zucker_safe_master_"+"a"*16+".wav","tmp/tmp"+"a"*16+".npy",
    "tmp/ZuckerMixerPreviewCache/"+"a"*20,"tmp/ZuckerMixerCutAudioCache/"+"a"*64,
    "home/Local","home/Roaming","home/.config","home/.cache",
    "worker-config.json","worker.log","state-"+"a"*32+".partial",
    "inputs/00000000-0000-4000-8000-000000000000.wav",
)
_JOURNAL_PATHS=("attempt.json","workspace.json","started.json","stopped.json",
                "verified.json","receipt.json","failure.json","state-"+"a"*32+".partial")


def check_mix_paths(workspace,journal,*,guard=None):
    """The same PR45 UTF-16 budget covers both logical and processing roots."""
    from montara_core.adapters.zucker_engine import check_windows_path_budget
    guard=check_windows_path_budget if guard is None else guard
    # The pinned project_storage.project_directory has special branches for
    # ancestors raw/zzsesions. Deny those before any donor code can escape.
    check(not any(p.casefold() in {"raw","zzsesions"} for p in workspace.parts),
          "MIX source project path escapes workspace")
    for root,rows in ((workspace,_MIX_PATHS),(journal,_JOURNAL_PATHS)):
        guard(root)
        for relative in rows:guard(root/relative)


def check_mix_admission_paths(install,scope_root,attempt):
    from montara_core.adapters.zucker_engine import check_windows_path_budget
    check_mix_paths(install/"w"/attempt,scope_root/"mix-attempts"/attempt)
    for folder in (scope_root/"reservations",scope_root/"derived-masters",scope_root/"attempts"):
        for filename in (attempt+".released",attempt+".json","state-"+"a"*32+".partial"):
            check_windows_path_budget(folder/filename)
    check_windows_path_budget(install/("state-"+"a"*32+".partial"))


def resource_guard(root,budget,workspace=None):
    try:
        from montara_core.adapters.zucker_engine import check_windows_path_budget
        if shutil.disk_usage(root.path).free<FREE_FLOOR:return False
        roots=(root,) if workspace is None or workspace.path==root.path else (root,workspace)
        total=0;entries=0
        for tree in roots:
            with tree.open():pass
            check(tree.identity[0]==root.identity[0],"MIX resource volume")
            for parent,dirs,files in os.walk(tree.path,followlinks=False):
                for name in dirs+files:
                    path=Path(parent)/name
                    check_windows_path_budget(path)
                    try:info=path.lstat()
                    except FileNotFoundError:continue # worker's atomic temporary rename
                    entries+=1
                    if entries>8192 or stat.S_ISLNK(info.st_mode) or getattr(info,"st_file_attributes",0)&0x400:return False
                    if stat.S_ISREG(info.st_mode):total+=info.st_size
                    elif not stat.S_ISDIR(info.st_mode):return False
                    if total>budget-FREE_FLOOR:return False
        return True
    except Exception:
        # Resource/path/identity failures deny the heartbeat. Never interpret
        # them as confirmed worker drainage.
        return False

class MixFailedDrained(RuntimeError):
    """Native supervisor returned with nonzero status and drained tree."""

class MixWorker:
    """Trusted configuration only; no browser path, command or environment."""
    def __init__(self,*,worker,v1,mixer,ffmpeg,ffprobe,git,worker_sha256,tool_sha256,timeout=180,native_platform=None):
        check((sys.platform=="linux" and native_platform is None or
               native_platform==sys.platform and sys.platform in ("win32","darwin")) and
              type(timeout) is int and 0<timeout<=180,"explicit MIX runtime profile")
        self.native_platform=native_platform
        self.worker,self.v1,self.mixer,self.ffmpeg,self.ffprobe,self.git=map(Path,(worker,v1,mixer,ffmpeg,ffprobe,git))
        check(set(tool_sha256)=={"ffmpeg","ffprobe","git"},"exact MIX tool profile")
        self.tool_sha256=dict(tool_sha256)
        self.worker_sha256=worker_sha256;self.timeout=timeout
    def admit(self):
        from montara_core.adapters.native_engine_process import plain_path
        from montara_core.adapters.zucker_engine import check_windows_path_budget
        paths=(self.worker,self.v1,self.mixer,self.ffmpeg,self.ffprobe,self.git)
        if self.native_platform is not None:
            paths+=(Path(sys.executable),self.mixer/"project_storage.py",self.mixer/"jam_app.py",
                    self.mixer/"jam_mix_pipeline.py",self.v1/"mixer_adapter/single_song.py",
                    self.v1/"mixer_adapter/extract.py")
        for p in paths:
            check(p.is_absolute() and p.resolve(strict=True)==p,"noncanonical MIX tool or donor")
            if self.native_platform is not None:
                check(plain_path(p),"native MIX path")
                check_windows_path_budget(p)
        import mix_pcm
        check(Path(mix_pcm.__file__).resolve()==self.worker and sha_value(self.worker_sha256) and
              hashlib.sha256(self.worker.read_bytes()).hexdigest()==self.worker_sha256,"MIX worker pin")
        for name,p in (("ffmpeg",self.ffmpeg),("ffprobe",self.ffprobe),("git",self.git)):
            with p.open("rb") as stream:actual=hashlib.file_digest(stream,"sha256").hexdigest()
            check(p.is_file() and os.access(p,os.X_OK) and actual==self.tool_sha256[name],"MIX tool unavailable or changed")
        check(Path(shutil.which("git") or "").resolve()==self.git,"git resolution differs")
        verify_checkout(self.v1,WRAPPER_PIN);verify_checkout(self.mixer,MIXER_PIN)
        if self.native_platform is not None:
            for folder in (self.v1,self.mixer):
                check(not subprocess.check_output([str(self.git),"-C",str(folder),"status",
                         "--porcelain","--untracked-files=all"],stderr=subprocess.DEVNULL,timeout=30),
                      "native MIX donor not clean")
        return MIX_CAP
    def execute(self,root,worker,paths,record,*,stop_requested):
        check(self.admit()==MIX_CAP and not stop_requested(),"MIX admission or authority")
        env=record["envelope"]
        # Recheck the effective processing paths just before native launch.
        check_mix_paths(root.path,root.path)
        home=private_child(root,"home");temp=private_child(root,"tmp")
        config={"plan":env["snapshot"],"plan_sha256":env["snapshot_sha256"],
                "sources":{k:str(v) for k,v in paths.items()},"root":str(worker.path),
                "v1":str(self.v1),"mixer":str(self.mixer),"ffmpeg":str(self.ffmpeg),"ffprobe":str(self.ffprobe)}
        write(root,"worker-config.json",config)
        child_env=native_env(home.path,temp.path)
        child_env["PATH"]=os.pathsep.join(dict.fromkeys(str(p.parent) for p in (self.ffmpeg,self.ffprobe,self.git)))
        if self.native_platform is not None:
            child_env.update(GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL=os.devnull,GIT_OPTIONAL_LOCKS="0",
                             GIT_CONFIG_COUNT="1",GIT_CONFIG_KEY_0="core.autocrlf",GIT_CONFIG_VALUE_0="false",
                             GIT_TERMINAL_PROMPT="0")
        for p in (self.ffmpeg,self.ffprobe,self.git):
            check(Path(shutil.which(p.name,path=child_env["PATH"]) or "").resolve()==p,"MIX private tool resolution")
        with root.open() as fd,exclusive(fd,"worker.log") as log:
            code=run_native([sys.executable,"-I","-B",*(["-X","utf8"] if self.native_platform is not None else []),
                             str(self.worker),str(root.path/"worker-config.json")],
                cwd=worker.path,env=child_env,log=log,
                timeout=((4*env["snapshot"]["sample_count"]+47999)//48000+300 if env["profile"]==SONG_MIX_PROFILE else self.timeout),
                stop_requested=stop_requested)
        if code!=0:raise MixFailedDrained("MIX worker failed with drained process tree")
        manifest=read(worker,"master-manifest.json")
        with worker.open() as fd,regular(fd,"master.wav") as inp:
            check(hash_stream(inp,limit=env["max_candidate_bytes"])==(manifest["master"]["sha256"],manifest["master"]["size_bytes"]),
                  "MIX returned bytes")
        check(verify_master(worker.path/"master.wav",manifest,env["snapshot"],env["snapshot_sha256"])==
              manifest["master"]["sha256"],"MIX manifest verification")
        return manifest

class MixSession:
    def __init__(self,state,client,consented,worker,*,preview_closed,clock=time.monotonic,cutoff=lambda:False):
        check(client.mix_enabled is True and client.frame_enabled is False and client.expected_scope==state.scope,
              "MIX dedicated peer required")
        self.state,self.client,self.consented,self.worker=state,client,tuple(dict(x) for x in consented),worker
        self.preview_closed,self.clock,self.cutoff=preview_closed,clock,cutoff
        self.phase="idle";self.ready=None
    def prepare(self,body,*,consent):
        check(self.phase=="idle" and consent is True and self.preview_closed() is True,"MIX local consent/phase")
        self.phase="stop"
        choice=mix_choice(body,self.state.scope)
        with installation_lock(self.state.install):
            self.state.ensure_idle_reservations()
            check(self.worker.admit()==MIX_CAP,"MIX worker unavailable")
            started=self.clock();self.client.hello()
            check(MIX_CAP in self.client.negotiated,"MIX capability unavailable")
        self.ready=choice;self.until=started+120;self.phase="ready"
        return dict(choice)
    def _stage(self,root,record,watch,registry):
        sources=record["envelope"]["sources"]
        context=tuple(self.state.scope[k] for k in ("environment","owner","project","device"))
        folder=private_child(root,"inputs")
        result={}
        with folder.open() as dst:
            for source in sources:
                check(not watch.should_stop(),"MIX staging authority lost")
                rid=source["representation_id"];b=registry.bindings[registry.key(context,source)]
                name=rid+".wav"
                with b.root.open() as src,regular(src,b.filename) as inp,exclusive(dst,name) as out:
                    check(hash_stream(inp,limit=source["size_bytes"],target=out,
                                      still_allowed=(lambda:not watch.should_stop() and not self.cutoff()) if record["envelope"]["profile"]==SONG_MIX_PROFILE else None)==
                          (source["sha256"],source["size_bytes"]),"MIX staged source changed")
                    out.flush();os.fsync(out.fileno())
                result[rid]=folder.path/name
            sync_dir(dst)
        return result
    def assign(self,body):
        check(self.phase=="ready" and self.clock()<self.until and
              type(body) is dict and set(body)==CORRELATION|{"ref","request_id"} and
              mix_choice({k:body[k] for k in CORRELATION},self.state.scope)==self.ready,"MIX assignment readiness")
        self.phase="stop"
        with installation_lock(self.state.install):
            check(self.preview_closed() is True,"preview must close before MIX")
            rows=self.client.discover();check(len(rows)==1,"one MIX assignment required")
            rec=record_for(self.state,rows[0]);ref=rec["ref"];env=rec["envelope"];plan=env["snapshot"]
            if env["profile"]==SONG_MIX_PROFILE:
                check(self.client.close_at-time.time()>(4*plan["sample_count"]+47999)//48000+300+120,"insufficient song MIX horizon")
            check(ref==body["ref"] and rec["request_id"]==body["request_id"] and
                  (plan["mix_revision_id"],env["snapshot_sha256"])==
                  (self.ready["mix_revision_id"],self.ready["mix_plan_sha256"]),"MIX assignment changed")
            choices={m["representation_id"]:m for m in self.consented}
            check(len(choices)==len(self.consented),"MIX consent ambiguity")
            for s in env["sources"]:
                check(s["representation_id"] in choices and all(s[k]==choices[s["representation_id"]][k]
                      for k in ("representation_id","revision","sha256","size_bytes","kind")),"unconsented MIX source")
            # Reserve once before any DSP or private copy. Same global folder
            # blocks simultaneous export and previous uncertain MIX.
            check(not os.path.lexists(self.state.mixes.path/ref["id"]),"MIX attempt already recorded")
            # Full profile guard before lease, reservation, journal or copy.
            check(self.state.workspace_layout==SHORT_LAYOUT,"MIX short layout required")
            try:
                check_mix_admission_paths(self.state.install.path,self.state.root.path,ref["id"])
            except Exception:
                print("MIX_LOCAL_PHASE=ADMISSION_PATHS; PRESERVE; NO_RETRY",flush=True)
                raise
            from montara_core.adapters.zucker_engine import check_windows_path_budget
            registry=self.state.registry(env["sources"])
            for source in registry.bindings.values():
                check_windows_path_budget(source.root.path/source.filename)
            parent=admit_short_workspace(self.state,rec)
            lease=Lease(self.client,rec);check(lease.refresh(),"MIX execution unauthorized")
            budget=sum(s["size_bytes"] for s in env["sources"])+1024**3+FREE_FLOOR
            if env["profile"]==SONG_MIX_PROFILE:
                budget+=8*(plan["sample_count"]*8+4096)
            reserve(self.state,rec,budget)
            root=private_child(self.state.mixes,ref["id"])
            write(root,"attempt.json",{**rec,"layout":SHORT_LAYOUT})
            phase="WORKSPACE"
            def resources():
                try:
                    resolved=self.state.mix_workspace(root)
                    return resolved.identity==scratch.identity and resource_guard(root,budget,resolved)
                except Exception:
                    return False
            try:
                scratch=self.state.create_mix_workspace(root,parent,rec)
                worker=private_child(scratch,"worker")
                location=str(uuid4())
                phase="STAGING"
                with Watch(lease,check_resources=resources) as watch:
                    paths=self._stage(scratch,rec,watch,registry)
                    check(not watch.should_stop() and resources(),"MIX resources or authority")
                    check_mix_paths(scratch.path,root.path)
                    write(root,"started.json",{"ref":ref,"location_id":location,"worker_identity":list(worker.identity)})
                    phase="WORKER"
                    manifest=self.worker.execute(scratch,worker,paths,rec,stop_requested=lambda:watch.should_stop() or self.cutoff())
                    phase="VERIFY"
                    check(resources(),"MIX workspace exceeded bounds")
                    write(root,"verified.json",{"manifest":manifest,"location_id":location,"worker_identity":list(worker.identity)})
                phase="RECEIPT"
                result=self._finish(rec,root)
            except Exception as exc:
                # One diagnostic record, no exception text/path/secret, no
                # change to the portable receipt or the existing stop contract.
                drained=phase=="WORKER" and isinstance(exc,(NativeStopped,NativeTimeoutDrained,MixFailedDrained))
                if drained:write(root,"stopped.json",{"reason":"supervisor-drained"})
                code=type(exc).__name__
                if code not in {"EnginePathBudgetError","ChannelError","ChannelRejected","ResponseLost",
                                "NativeStopped","NativeTimeoutDrained","MixFailedDrained","NativeStopUnconfirmed",
                                "OSError","FileNotFoundError","PermissionError","ValueError","LocalError"}:code="OTHER"
                print("MIX_LOCAL_PHASE="+phase+"; CODE="+code+"; PRESERVE; NO_RETRY",flush=True)
                try:write(root,"failure.json",{"phase":phase,"code":code,"supervisor_drained":drained})
                except Exception:print("MIX_DIAGNOSTIC_PERSIST=UNAVAILABLE",flush=True)
                raise
        self.phase="idle";self.ready=None
        return result
    def _finish(self,rec,root):
        ref=rec["ref"];env=rec["envelope"]
        verified=read(root,"verified.json");manifest=verified["manifest"]
        worker=self.state._verify_master(root,verified,manifest)
        verify_master(worker.path/"master.wav",manifest,env["snapshot"],env["snapshot_sha256"])
        status=self.client.status(ref)
        check(status["ref"]==ref and status["request_id"]==rec["request_id"],"MIX status identity")
        if status["state"]=="running":
            check(same_running(rec,status),"MIX envelope changed")
            lease=Lease(self.client,rec);check(lease.refresh(),"MIX commit unauthorized")
            self.client.commit(ref,lease.grant,rec["envelope_sha256"],manifest,verified["location_id"])
            status=self.client.status(ref)
        check(status["state"]=="succeeded" and status["ref"]==ref and status["request_id"]==rec["request_id"],
              "MIX not committed")
        receipt=self.client.read_receipt(ref,self.client.issue_receipt(ref,rec["request_id"]))
        b=exact_receipt(rec,verified,receipt)
        authority=self.client.read_mix_binding(b["mix_revision_id"])
        self.state.retain_master(rec,receipt,authority)
        write(root,"receipt.json",receipt)
        release(self.state,rec,"published")
        return {"scope":self.state.scope,"ref":ref,"status":"succeeded","binding":b,
                "receipt_sha256":hashlib.sha256(canonical_json(receipt).encode("utf-8")).hexdigest()}
    def recover(self,attempt,*,consent):
        """Explicit same-attempt recovery, no execution under any circumstance."""
        check(consent is True and self.preview_closed() is True,"MIX recovery consent")
        with installation_lock(self.state.install):
            root=self.state.mix_root(attempt);rec=self.state.mix_record(root)
            self.state.mix_workspace(root)
            check(rec==record_for(self.state,{"ref":rec["ref"],"request_id":rec["request_id"],
                 "envelope":rec["envelope"],"state":"running"}) and rec["ref"]["id"]==attempt,"MIX journal changed")
            self.client.hello()
            if (root.path/"verified.json").is_file():return self._finish(rec,root)
            status=self.client.status(rec["ref"])
            check(status["ref"]==rec["ref"] and status["request_id"]==rec["request_id"] and
                  status["state"] in TERMINAL and read(root,"stopped.json")=={"reason":"supervisor-drained"},
                  "MIX outcome uncertain; preserve")
            release(self.state,rec,"stopped")
            return None
