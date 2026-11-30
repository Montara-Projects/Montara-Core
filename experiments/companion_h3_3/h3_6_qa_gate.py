"""QA-H36-01 focused real two-link gate. No AV, no prior H3.6 gate rerun."""
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import threading
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

from client import LifecycleClient,ChannelRejected
from lifecycle import (State,Lease,binding_id,installation_lock,run_once,
                       reserve,read,retire_local,parked,finish)
from local import LocalError,require
from montara_core.adapters.native_engine_process import run_native,NativeStopped
from montara_core.adapters.zucker_engine import EngineStopped
from montara_core.domain.execution import canonical_json,stage_semantics

def local_retirement():
    # A new interpreter uses ONLY the local installation and exact binding.
    root,binding,attempt=sys.argv[2:]
    root=Path(root)
    from lifecycle import private
    with installation_lock(private(root)):
        scope=read(private(root/binding),"scope.json")
        require(binding_id(scope)==binding,"binding mismatch")
        result=retire_local(State(root,scope),attempt,consent=True)
    require(result=="confirmed-stop","stop not confirmed")
    print("LOCAL_RETIREMENT=PASS",flush=True)


def test_gate():
    import test_companion_lifecycle as authority
    class Gate(authority.LifecycleTests):
        def runTest(self):
            self.flow()

        def flow(self):
            root=self.root/"installation"
            root.mkdir(mode=0o700)
            original_hashes={}
            def pair_and_select(cert,project,cookie,context,label):
                scope=self.pair(cert,project=project,cookie=cookie,context=context)
                cred=self.root/("credential-"+label)
                sources=self.root/("sources-"+label)
                export=self.root/("export-"+label)
                for path in (cred,sources,export):
                    path.mkdir(mode=0o700)
                for src,dst in zip(cert[:2],(cred/"device.crt",cred/"device.key")):
                    dst.write_bytes(src.read_bytes())
                    dst.chmod(0o600)
                client=LifecycleClient("127.0.0.1",self.channel_port,self.ca,
                    cred/"device.crt",cred/"device.key",scope,timeout=3)
                client.hello()
                state=State(root,scope)
                ids=[]
                with installation_lock(state.install):
                    state.destination(export,True)
                    for filename,kind in (("camera.mp4","video"),("master.wav","audio")):
                        source=sources/filename
                        source.write_bytes((label+filename).encode())
                        source.chmod(0o600)
                        original_hashes[source]=hashlib.sha256(source.read_bytes()).hexdigest()
                        selection=str(uuid4())
                        state.selection(selection,source,kind,True)
                        ids.append(state.register(client,selection)["representation_id"])
                return scope,state,client,ids,export
            a,sa,ca,ia,ea=pair_and_select(self.a,self.project_a,self.cookie_a,self.context_a,"a")
            b,sb,cb,ib,eb=pair_and_select(self.b,self.project_b,self.cookie_b,self.context_b,"b")
            require(a["owner"]!=b["owner"] and a["project"]!=b["project"] and a["device"]!=b["device"],
                    "two real independent links required")
            def assign(scope,ids,cookie,context,label):
                def post(op,body):
                    return self.browser_post(op,body,cookie=cookie,context=context)
                recipe=post("save-recipe",{"project_id":scope["project"],"expected_revision":None,
                    "master":ids[1],"shots":[{"representation_id":ids[0],"start_ms":0,"end_ms":1000}],
                    "consent":True})
                job=post("create-job",{"project_id":scope["project"],"key":"qa-h36-"+label,
                    "recipe_id":recipe["id"],"consent":True})
                ref=post("claim",{"job_id":job["id"],"consent":True})
                post("assign",{"device_id":scope["device"],"ref":ref,"request_id":"qa-"+label,"consent":True})
                return ref
            ra=assign(a,ia,self.cookie_a,self.context_a,"a")
            previous=ea/"previous.mp4"
            previous.write_bytes(b"existing unrelated local output")
            ready=threading.Event()
            errors=[]
            calls=[]
            def execute_a(spec,*,stop_requested):
                calls.append("A")
                engine=spec.workspace/"engine"
                engine.mkdir(mode=0o700)
                marker=engine/"descendant-ready"
                def observe():
                    limit=time.monotonic()+8
                    while time.monotonic()<limit:
                        if marker.exists():
                            ready.set()
                            return
                        time.sleep(.025)
                watcher=threading.Thread(target=observe,daemon=True)
                watcher.start()
                descendant="from pathlib import Path; import time; Path('descendant-ready').write_bytes(b'ready'); time.sleep(8); Path('late-write').write_bytes(b'late')"
                parent="import subprocess,sys,time; subprocess.Popen([sys.executable,'-I','-c',"+repr(descendant)+"]); time.sleep(30)"
                try:
                    with (engine/"child.log").open("xb") as log:
                        run_native([sys.executable,"-I","-c",parent],cwd=engine,env=dict(os.environ),
                                   log=log,timeout=35,stop_requested=stop_requested)
                except NativeStopped:
                    require(marker.exists() and not (engine/"late-write").exists(),"drain proof missing")
                    raise EngineStopped("confirmed drain") from None
                raise RuntimeError("expected revoked stop")
            def worker():
                try:
                    with installation_lock(sa.install),patch.object(Lease,"due",lambda _:True):
                        run_once(ca,sa,execute_a)
                except Exception as exc:
                    errors.append(exc)
            thread=threading.Thread(target=worker,daemon=True)
            thread.start()
            require(ready.wait(12),"tree did not start")
            self.browser_post("revoke",{"device_id":a["device"],"consent":True})
            thread.join(20)
            require(not thread.is_alive() and len(errors)==1 and isinstance(errors[0],EngineStopped),
                    "revocation did not produce confirmed stop")
            ref=ra["id"]
            self.assertEqual(read(sa.attempts,ref+".stopped"),{"reason":"engine-drained"})
            # Revoked peer cannot even hello. Owner independently resolves remote
            # job so the existing global Core scheduler may assign B.
            with self.assertRaises(ChannelRejected):
                ca.hello()
            self.core.jobs.cancel(self.owner_a,ra["job_id"],ra["generation"],ref)
            rb=assign(b,ib,self.cookie_b,self.context_b,"b")
            rec=sb.attempt(cb.discover()[0])
            require(rec["ref"]==rb,"wrong B assignment")
            with installation_lock(sb.install), self.assertRaises(LocalError):
                reserve(sb,rec,1)
            # New interpreter: no cert/CA/host/port, no network to Core.
            paths=[str(Path(sys.modules[n].__file__).resolve().parent) for n in ("lifecycle","local")]
            cmd=[sys.executable,"-I","-B","-c",
                 "import runpy,sys;sys.path[:0]=sys.argv[1:3];del sys.argv[1:3];runpy.run_path(sys.argv.pop(1),run_name='__main__')",
                 *paths,str(Path(__file__).resolve()),"--retire",str(root),binding_id(a),ref]
            result=subprocess.run(cmd,capture_output=True,text=True,timeout=20)
            require(result.returncode==0 and result.stdout.strip()=="LOCAL_RETIREMENT=PASS",
                    "local retirement failed")
            sa=State(root,a)
            require(parked(sa,ref),"retirement missing")
            self.assertEqual(read(sa.reservations,ref+".released"),{"reason":"parked"})
            retained=sa.work.path/ref/"engine"/"descendant-ready"
            require(retained.read_bytes()==b"ready","stopped workspace lost")
            with installation_lock(sa.install),self.assertRaises(LocalError):
                finish(sa,ca,read(sa.attempts,ref+".json"))
            # B now uses its own valid peer and actual registered selection.
            # Cheap deterministic marker, explicitly NOT an AV render.
            payload=b"QA-H36-01 synthetic result"
            def execute_b(spec,*,stop_requested):
                calls.append("B")
                require(not stop_requested(),"B not authorized")
                engine=spec.workspace/"engine"
                engine.mkdir(mode=0o700)
                with (engine/"child.log").open("xb") as log:
                    code=run_native([sys.executable,"-I","-c",
                         "from pathlib import Path; Path('candidate.mp4').write_bytes("+repr(payload)+")"],
                         cwd=engine,env=dict(os.environ),log=log,timeout=10,stop_requested=stop_requested)
                require(code==0,"B cheap execution failed")
                sem=stage_semantics()
                candidate={"sha256":hashlib.sha256(payload).hexdigest(),"size_bytes":len(payload),
                    "engine_version":sem["engine_version"],"engine_revision":sem["engine_revision"]}
                manifest={"schema":2,"job_id":spec.job_id,"task_id":spec.task_id,
                    "attempt_id":spec.attempt_id,"generation":spec.generation,
                    "recipe_revision_id":spec.recipe_revision_id,"snapshot_sha256":spec.snapshot_sha256,
                    "stage_semantics":sem,"candidate":candidate}
                (engine/"candidate-manifest.json").write_text(canonical_json(manifest))
                return type("Candidate",(),candidate)()
            sb=State(root,b)
            with installation_lock(sb.install):
                final=run_once(cb,sb,execute_b)
            require(final.read_bytes()==payload and calls==["A","B"],"B progress or execution count")
            require(previous.read_bytes()==b"existing unrelated local output" and retained.read_bytes()==b"ready",
                    "A data changed")
            require(not (sa.work.path/ref/"engine"/"late-write").exists(),"late descendant write")
            require(len(list(ea.glob("*.mp4")))==1 and len(list(eb.glob("*.mp4")))==1,"publication count")
            require(all(hashlib.sha256(p.read_bytes()).hexdigest()==h for p,h in original_hashes.items()),
                    "original changed")
            with sqlite3.connect(self.config.sqlite_path) as db:
                require(db.execute("SELECT count(*) FROM companion_deliveries WHERE receipt IS NOT NULL").fetchone()==(1,),
                        "receipt count")
            print("QA_H36_01=PASS; REAL_LINKS=2; REVOKED_HELLO_DENIED=1; CONFIRMED_STOP=1; LOCAL_RESTART_RETIRE=1; B_PROGRESS=1; RECEIPTS=1; AV_RENDERS=0; REEXECUTIONS=0",flush=True)
    result=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([Gate("runTest")]))
    if not result.wasSuccessful():
        raise SystemExit(1)

if __name__=="__main__":
    if len(sys.argv)>1 and sys.argv[1]=="--retire":
        local_retirement()
    else:
        test_gate()
