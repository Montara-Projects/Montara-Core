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
from integrated_client import MIX_CAP,LIMIT,validate_mix_envelope,binding
from local import regular,exclusive,hash_stream,mkdir_at,sync_dir
from lifecycle import (private,read,write,installation_lock,reserve,release,Lease,Watch,
                       same_running,FREE_FLOOR)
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
    validate_mix_envelope(env,scope,request)
    return {"ref":ref,"request_id":request,"envelope":env,"envelope_sha256":envelope_digest(env)}

def exact_receipt(record,verified,receipt):
    ref=record["ref"];env=record["envelope"];plan=env["snapshot"];master=verified["manifest"]["master"]
    b=binding(receipt["binding"])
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

def resource_guard(root,budget):
    try:
        if shutil.disk_usage(root.path).free<FREE_FLOOR:return False
        with root.open():pass
        total=0;entries=0
        for parent,dirs,files in os.walk(root.path,followlinks=False):
            for name in dirs+files:
                try:info=(Path(parent)/name).lstat()
                except FileNotFoundError:continue # worker's atomic temporary rename
                entries+=1
                if entries>8192 or stat.S_ISLNK(info.st_mode) or getattr(info,"st_file_attributes",0)&0x400:return False
                if stat.S_ISREG(info.st_mode):total+=info.st_size
                elif not stat.S_ISDIR(info.st_mode):return False
                if total>budget-FREE_FLOOR:return False
        return True
    except FileNotFoundError:
        # A concurrent worker rename may transiently remove an entry; do not
        # infer authority from an incomplete scan.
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
        for p in (self.worker,self.v1,self.mixer,self.ffmpeg,self.ffprobe,self.git):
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
                cwd=worker.path,env=child_env,log=log,timeout=self.timeout,stop_requested=stop_requested)
        if code!=0:raise MixFailedDrained("MIX worker failed with drained process tree")
        manifest=read(worker,"master-manifest.json")
        with worker.open() as fd,regular(fd,"master.wav") as inp:
            check(hash_stream(inp,limit=LIMIT)==(manifest["master"]["sha256"],manifest["master"]["size_bytes"]),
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
    def _stage(self,root,record,watch):
        sources=record["envelope"]["sources"]
        registry=self.state.registry(sources)
        context=tuple(self.state.scope[k] for k in ("environment","owner","project","device"))
        folder=private_child(root,"inputs")
        result={}
        with folder.open() as dst:
            for source in sources:
                check(not watch.should_stop(),"MIX staging authority lost")
                rid=source["representation_id"];b=registry.bindings[registry.key(context,source)]
                name=rid+".wav"
                with b.root.open() as src,regular(src,b.filename) as inp,exclusive(dst,name) as out:
                    check(hash_stream(inp,limit=source["size_bytes"],target=out)==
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
            lease=Lease(self.client,rec);check(lease.refresh(),"MIX execution unauthorized")
            budget=sum(s["size_bytes"] for s in env["sources"])+1024**3+FREE_FLOOR
            reserve(self.state,rec,budget)
            root=private_child(self.state.mixes,ref["id"])
            write(root,"attempt.json",rec)
            worker=private_child(root,"worker")
            location=str(uuid4())
            try:
                with Watch(lease,check_resources=lambda:resource_guard(root,budget)) as watch:
                    paths=self._stage(root,rec,watch)
                    check(not watch.should_stop() and resource_guard(root,budget),"MIX resources or authority")
                    write(root,"started.json",{"ref":ref,"location_id":location,"worker_identity":list(worker.identity)})
                    manifest=self.worker.execute(root,worker,paths,rec,stop_requested=lambda:watch.should_stop() or self.cutoff())
                    check(resource_guard(root,budget),"MIX workspace exceeded bounds")
                    write(root,"verified.json",{"manifest":manifest,"location_id":location,"worker_identity":list(worker.identity)})
            except (NativeStopped,NativeTimeoutDrained,MixFailedDrained):
                write(root,"stopped.json",{"reason":"supervisor-drained"})
                raise
            # Generic failure/unknown stop preserves reservation, no automatic DSP.
            result=self._finish(rec,root)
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
            root=self.state.mix_root(attempt);rec=read(root,"attempt.json")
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
