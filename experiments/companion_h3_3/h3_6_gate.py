"""Joint H3.6 metadata-only private mTLS gate.

Reuse Archi's real OIDC fixture and rootless Core server, the installed client
modules and Eugenia's cheap-process supervisor. No AV encode and no harness
ref/request_id/files settings. Explicit synthetic selection commands only.
"""
import hashlib
import json
import os
from pathlib import Path
import queue
import sqlite3
import subprocess
import sys
import threading
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

from client import LifecycleClient,ChannelError,ResponseLost
from pairing import PairingClient,persist_scope,load_scope
from lifecycle import State,Lease,installation_lock,run_once,private,read
from local import Root,exclusive,require
from montara_core.domain.execution import canonical_json,stage_semantics
from montara_core.adapters.native_engine_process import run_native,NativeStopped
from montara_core.adapters.zucker_engine import EngineStopped

PAYLOAD=b"synthetic transition marker; not an MP4"


def child_mode(args):
    command,root,cred,ca,port,*rest=args
    root,cred,ca=map(Path,(root,cred,ca))
    scope=load_scope(cred,cred/"device.crt")
    client=LifecycleClient("127.0.0.1",int(port),ca,cred/"device.crt",
                           cred/"device.key",scope,timeout=3)
    client.hello()
    state=State(root,scope)
    if command=="select":
        path,kind=rest
        with installation_lock(state.install):
            selection=str(uuid4())
            state.selection(selection,Path(path),kind,True)
            result=state.register(client,selection)
        print(json.dumps(result),flush=True)
        return
    if command=="destination":
        with installation_lock(state.install):
            state.destination(Path(rest[0]),True)
        print("DESTINATION=PASS",flush=True)
        return
    if command=="idle":
        before=dict(client.traffic)
        start=time.monotonic()
        require(not client.discover(),"unexpected assignment")
        print(json.dumps({"idle":"PASS","requests":client.traffic["requests_sent"]-before["requests_sent"],
             "metadata_tx":client.traffic["metadata_tx"]-before["metadata_tx"],
             "metadata_rx":client.traffic["metadata_rx"]-before["metadata_rx"],
             "latency_ms":round((time.monotonic()-start)*1000,3)}),flush=True)
        return
    def execute(spec,*,stop_requested):
        require(command in {"disconnect","cancel"},"unexpected repeat execution")
        engine=spec.workspace/"engine"
        engine.mkdir(mode=0o700)
        if command=="cancel":
            ready=engine/"descendant-ready"
            def observe():
                deadline=time.monotonic()+10
                while time.monotonic()<deadline:
                    if ready.exists():
                        print("CHILD_TREE=READY",flush=True)
                        return
                    time.sleep(.025)
            observer=threading.Thread(target=observe,daemon=True)
            observer.start()
            descendant="from pathlib import Path; import time; Path('descendant-ready').write_bytes(b'1'); time.sleep(8); Path('late-write').write_bytes(b'1')"
            parent="import subprocess,sys,time; subprocess.Popen([sys.executable,'-I','-c',"+repr(descendant)+"]); time.sleep(30)"
            try:
                with (engine/"child.log").open("xb") as log:
                    run_native([sys.executable,"-I","-c",parent],cwd=engine,env=dict(os.environ),
                               log=log,timeout=35,stop_requested=stop_requested)
            except NativeStopped:
                require(ready.exists() and not (engine/"late-write").exists(),"stop evidence absent")
                raise EngineStopped("synthetic tree drained") from None
            raise RuntimeError("cancelled tree returned normally")
        # One cheap supervised process writes a marker, never media. This is
        # deliberately NOT proof of Engine audiovisual quality.
        with (engine/"child.log").open("xb") as log:
            code=run_native([sys.executable,"-I","-c",
                 "from pathlib import Path; Path('candidate.mp4').write_bytes("+repr(PAYLOAD)+")"],
                 cwd=engine,env=dict(os.environ),log=log,timeout=10,
                 stop_requested=stop_requested)
        require(code==0,"cheap process failed")
        print("CHEAP_EXECUTION=1",flush=True)
        sem=stage_semantics()
        candidate={"sha256":hashlib.sha256(PAYLOAD).hexdigest(),"size_bytes":len(PAYLOAD),
                   "engine_version":sem["engine_version"],"engine_revision":sem["engine_revision"]}
        manifest={"schema":2,"job_id":spec.job_id,"task_id":spec.task_id,
                  "attempt_id":spec.attempt_id,"generation":spec.generation,
                  "recipe_revision_id":spec.recipe_revision_id,"snapshot_sha256":spec.snapshot_sha256,
                  "stage_semantics":sem,"candidate":candidate}
        with (engine/"candidate-manifest.json").open("x") as stream:
            stream.write(canonical_json(manifest))
        return type("Candidate",(),candidate)()
    commit=client.commit
    if command=="disconnect":
        def cut(*a,**kw):
            print("BEFORE_COMMIT=READY",flush=True)
            require(sys.stdin.readline().strip()=="continue","fixture synchronization")
            return commit(*a,**kw)
        client.commit=cut
    elif command=="ack":
        def lost(*a,**kw):
            return commit(*a,**kw,discard_response=True)
        client.commit=lost
    try:
        with installation_lock(state.install):
            if command=="cancel":
                # Accelerate only the heartbeat schedule in the fixture; the
                # real Core status, stop callback and native process are intact.
                with patch.object(Lease,"due",lambda _:True):
                    final=run_once(client,state,execute)
            else:
                final=run_once(client,state,execute)
    except EngineStopped:
        require(command=="cancel","unexpected stop")
        print("STOP_CONFIRMED=PASS",flush=True)
        return
    except ResponseLost:
        require(command=="ack","unexpected lost response")
        print("ACK_LOST=PASS",flush=True)
        return
    except ChannelError:
        require(command=="disconnect","unexpected network error")
        print("DISCONNECTED=PASS",flush=True)
        return
    if command=="settle-stop":
        require(final is None and not list(state.work.path.iterdir()),"terminal workspace retained")
        print("STOP_RECONCILED=PASS",flush=True)
        return
    require(command=="recover" and final is not None and final.read_bytes()==PAYLOAD,
            "unexpected local result")
    require(not list(state.work.path.iterdir()),"workspace not cleaned")
    print("RECOVERED=PASS",flush=True)


def safe_line(proc):
    q=queue.Queue(maxsize=1)
    threading.Thread(target=lambda:q.put(proc.stdout.readline()),daemon=True).start()
    try:
        line=q.get(timeout=40).strip()
    except queue.Empty:
        raise RuntimeError("child timed out") from None
    require(bool(line),"child exited before marker")
    return line


def test_gate():
    # Test fixture composition is real OIDC/HTTPS + rootless mTLS server in
    # another process. No patch to LocalMedia.read or Core catalog.
    import test_companion_lifecycle as authority
    class Gate(authority.LifecycleTests):
        def runTest(self):
            self.flow()

        def flow(self):
            base=self.root/"device-state"
            cred=self.root/"device-credential"
            sources=self.root/"device-originals"
            export=self.root/"device-export"
            for d in (base,cred,sources,export):
                d.mkdir(mode=0o700)
            for src,dst in zip(self.a[:2],(cred/"device.crt",cred/"device.key")):
                dst.write_bytes(src.read_bytes())
                dst.chmod(0o600)
            ca=self.ca
            # Explicit new pairing, not direct enrollment or seeded scope.
            pair=PairingClient("127.0.0.1",self.channel_port,ca,
                               cred/"device.crt",cred/"device.key")
            challenge=pair.start()
            preview=self.preview(challenge)
            require(preview["fingerprint"]==challenge["fingerprint"],"owner fingerprint mismatch")
            approval=self.approve(challenge)
            scope=pair.confirm(approval,expected_project=self.project_a,
                expected_origin=self.settings.public_origin,expected_environment="isolated")
            persist_scope(cred,scope,pair.fingerprint)
            require(not list(base.iterdir()),"device state preseeded")
            # The worker imports only installed client and Core modules.
            app_dirs=os.environ["H36_APP_DIRS"].split(os.pathsep)
            gate_path=Path(__file__).resolve()
            def command(mode,*args):
                return [sys.executable,"-I","-c",
                    "import runpy,sys;sys.path[:0]=sys.argv[1:3];del sys.argv[1:3];runpy.run_path(sys.argv.pop(1),run_name='__main__')",
                    *app_dirs,str(gate_path),"--child",mode,str(base),str(cred),str(ca),
                    str(self.channel_port),*map(str,args)]
            def call(mode,*args):
                done=subprocess.run(command(mode,*args),capture_output=True,text=True,timeout=45)
                if done.returncode:
                    # Only exception class, no local paths or raw credentials.
                    kind=done.stderr.splitlines()[-1].split(":",1)[0] if done.stderr else "child failure"
                    raise RuntimeError("device "+mode+" failed: "+kind[:100])
                return done.stdout.strip()
            idle=json.loads(call("idle"))
            require(idle["idle"]=="PASS" and idle["requests"]==1,"idle discovery")
            print("IDLE_HTTP="+json.dumps(idle),flush=True)
            ids=[]
            for filename,kind,data in (("camera.mp4","video",b"synthetic original video"),
                                       ("master.wav","audio",b"synthetic original audio")):
                src=sources/filename
                src.write_bytes(data)
                src.chmod(0o600)
                result=json.loads(call("select",src,kind))
                require(result["sha256"]==hashlib.sha256(data).hexdigest(),"registered digest")
                ids.append(result["representation_id"])
            require(call("destination",export)=="DESTINATION=PASS","destination consent")
            # Owner creates all references on Core; none are supplied to device.
            recipe=self.browser_post("save-recipe",{"project_id":self.project_a,
                "expected_revision":None,"master":ids[1],
                "shots":[{"representation_id":ids[0],"start_ms":0,"end_ms":1000}],"consent":True})
            job=self.browser_post("create-job",{"project_id":self.project_a,"key":"h36-gate",
                "recipe_id":recipe["id"],"consent":True})
            ref=self.browser_post("claim",{"job_id":job["id"],"consent":True})
            self.browser_post("assign",{"device_id":scope["device"],"ref":ref,
                "request_id":"owner-delivery","consent":True})
            # New interpreter: only identity/config and locally persisted selection.
            proc=subprocess.Popen(command("disconnect"),stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE,text=True)
            try:
                require(safe_line(proc)=="CHEAP_EXECUTION=1","execution marker missing")
                require(safe_line(proc)=="BEFORE_COMMIT=READY","commit marker missing")
                self.stop_channel()
                proc.stdin.write("continue\\n".replace("\\n","\n"))
                proc.stdin.flush()
                out,err=proc.communicate(timeout=20)
                require(proc.returncode==0 and out.strip()=="DISCONNECTED=PASS","real disconnect failed")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
            require(not list(export.glob("*.mp4")),"offline publication")
            # Controlled expiry in disposable test DB only. Never extend grant
            # or bypass Core authorization. Real clock boundary independently
            # tested in Archi's exact PR35.
            with sqlite3.connect(self.config.sqlite_path) as db:
                changed=db.execute("UPDATE companion_grants SET expires=? WHERE attempt_id=? AND operation='execute'",
                                   (int(time.time())-1,ref["id"])).rowcount
                require(changed>0,"grant absent")
            self.start_channel()
            require(call("ack")=="ACK_LOST=PASS","commit response loss")
            require(not list(export.glob("*.mp4")),"publication before receipt")
            require(call("recover")=="RECOVERED=PASS","restart receipt recovery")
            require(len(list(export.glob("*.mp4")))==1,"publication count")
            # A second cheap job supplies new evidence: actual stop while the
            # lifecycle observes a terminal Core state. No AV render or output.
            job2=self.browser_post("create-job",{"project_id":self.project_a,"key":"h36-stop",
                "recipe_id":recipe["id"],"consent":True})
            ref2=self.browser_post("claim",{"job_id":job2["id"],"consent":True})
            self.browser_post("assign",{"device_id":scope["device"],"ref":ref2,
                "request_id":"owner-stop","consent":True})
            stopped=subprocess.Popen(command("cancel"),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE,text=True)
            try:
                require(safe_line(stopped)=="CHILD_TREE=READY","child tree not started")
                # Trusted operator fixture acts under the actual owner ID.
                self.core.jobs.cancel(self.owner_a,ref2["job_id"],ref2["generation"],ref2["id"])
                out,_=stopped.communicate(timeout=20)
                require(stopped.returncode==0 and out.strip()=="STOP_CONFIRMED=PASS","native stop failed")
            finally:
                if stopped.poll() is None:
                    stopped.kill()
                    stopped.wait(timeout=5)
            require(call("settle-stop")=="STOP_RECONCILED=PASS","terminal cleanup failed")
            require(len(list(export.glob("*.mp4")))==1,"cancelled output published")
            require((sources/"camera.mp4").read_bytes()==b"synthetic original video" and
                    (sources/"master.wav").read_bytes()==b"synthetic original audio","original changed")
            with sqlite3.connect(self.config.sqlite_path) as db:
                require(db.execute("SELECT count(*) FROM companion_deliveries WHERE receipt IS NOT NULL").fetchone()==(1,),
                        "receipt count")
                require(db.execute("SELECT count(*) FROM lifecycle_originals").fetchone()==(2,),"original count")
                require(db.execute("SELECT count(*) FROM media_locations").fetchone()==(0,),"Core media location")
                require(db.execute("SELECT count(*) FROM artifact_publications").fetchone()==(0,),"Core artifact")
            require(not list(base.rglob("settings.json")),"seeded settings")
            print("H36_GATE=PASS; CHEAP_EXECUTIONS=1; STOPPED_CHEAP_TREES=1; AV_RENDERS=0; RESTART_EXECUTIONS=0; RECEIPTS=1; LOCAL_EXPORTS=1; ROOTLESS_CORE=PASS",flush=True)
    # Explicit test instance, do not rerun inherited authority tests.
    result=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([Gate("runTest")]))
    if not result.wasSuccessful():
        raise SystemExit(1)


if __name__=="__main__":
    if len(sys.argv)>1 and sys.argv[1]=="--child":
        child_mode(sys.argv[2:])
    else:
        test_gate()
