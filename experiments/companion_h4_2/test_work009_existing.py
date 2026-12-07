"""Only WORK009 association/recovery delta: real custody, modeled transport.
No AV renderer/DSP or WAN, no physical installation, no previous gate replay.
"""
from pathlib import Path
import tempfile,sys,os,unittest,hashlib,importlib.util,json
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4
import test_work009_workspace as fixture
from lifecycle import (installation_lock,private,read,write,ensure_idle_reservations,pending_owner_intents)
from integrated_state import IntegratedState
from client import ChannelError,ChannelRejected,ResponseLost
from slice import FrameSlice
from mix_session import MixSession
from composition import IntegratedCeremony
from integrated_client import IntegratedClient

REPO=fixture.REPO
def fail(*a,**k):raise AssertionError("no executor, pairing or registration in reopen")
def uid():return str(uuid4())
def snap(root):
    return {p.relative_to(root).as_posix():None if p.is_dir() else hashlib.sha256(p.read_bytes()).hexdigest()
            for p in root.rglob("*")}
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

class Existing(unittest.TestCase):
    def setUp(self):
        # Reuse exact metadata/PCM fixture, not the earlier test methods.
        self.f=fixture.Test();self.f.setUp();self.addCleanup(self.f.doCleanups)
        self.state=self.f.state;self.scope=self.f.scope;self.ref=self.f.ref;self.request=self.f.request
        self.choice=self.f.choice;self.record=self.f.record
        self.export=fixture.mkdir(self.f.root/"export")
        self.state.destination(self.export,True)
        with installation_lock(self.state.install):pass # existing permanent lock
        rows=[]
        for i in range(2):
            path=self.f.root/(str(i)+".mp4");path.write_bytes(b"synthetic-camera"+bytes([i]));fixture.own(path)
            sel=uid();row=self.state.selection(sel,path,"video",True)
            result={"representation_id":uid(),"revision":1,"kind":"video","role":"original",
                    "sha256":row["sha256"],"size_bytes":row["size_bytes"],"location_id":uid()}
            self.state.register(SimpleNamespace(register_original=lambda *_:result),sel);rows.append(result)
        self.rows=rows+self.f.rows
        self.sources=[]
        for i,reg in enumerate(self.rows):
            self.sources.append((self.f.root/(str(i%2)+(".mp4" if i<2 else ".wav")),reg["kind"],reg["sha256"],reg["size_bytes"]))
        self.peer=fixture.Peer(self.state,self.record);self.worker=fixture.Worker()
    def slice(self,state=None):
        state=state or self.state
        peer=self.peer
        frame=SimpleNamespace(state=state,client=peer,admit_adapter=lambda:"export.stage-frame-v1",execute=fail)
        preview=SimpleNamespace(state=state,closed=True,last_authorized=None,close=lambda:None)
        mix=MixSession(state,peer,self.rows,self.worker,preview_closed=lambda:True)
        return FrameSlice("synthetic",frame,preview,export_consent=lambda:True,mix=mix,mix_consent=lambda:True,existing=True,managed=True)
    def reopen(self):return IntegratedState.open_existing(self.state.install.path,self.scope)
    def expected(self):
        return [{k:r[k] for k in ("kind","representation_id","revision","sha256","size_bytes")} for r in self.rows]
    def intent(self,sl,*,claim=True):
        sl.mix.prepare(self.choice,consent=True);sl.phase="mix-ready"
        body={"scope":self.scope,"operation":"mix","request_id":self.request,
              "revision":self.choice["mix_revision_id"],"digest":self.choice["mix_plan_sha256"]}
        for step,value in (("intent",None),("job",self.ref["job_id"]),("ref",self.ref)) if claim else (("intent",None),):
            packet={**body,"step":step,**({"value":value} if value is not None else {})}
            self.assertEqual(sl.record_owner(packet),packet)
    def test_exact_sources_and_no_writes(self):
        before=snap(self.state.install.path)
        with installation_lock(self.state.install):
            existing=self.reopen()
            self.assertEqual(existing.reopen_originals(self.sources,self.export),self.expected())
            with self.assertRaises((RuntimeError,OSError)):IntegratedState.open_existing(self.state.install.path,{**self.scope,"device":uid()})
            wrong=[*self.sources];wrong[0]=(wrong[1][0],*wrong[0][1:])
            with self.assertRaises(RuntimeError):existing.reopen_originals(wrong,self.export)
        self.assertEqual(before,snap(self.state.install.path))
        print("WORK009_EXISTING_4_EXACT_REFS=PASS WRONG_SCOPE_AND_SOURCE_DENIED NO_WRITES")
    def test_assign_ack_lost_without_local_execution(self):
        sl=self.slice();self.intent(sl)
        # Core reports assignment already made; no local attempt created.
        before=snap(self.state.install.path)
        fresh=self.slice(self.reopen())
        x=fresh.reopen_work()
        self.assertEqual(x,{"ref":self.ref,"request_id":self.request,"state":"running","journal":False})
        self.assertEqual(fresh.phase,"recovery")
        self.assertEqual(before,snap(self.state.install.path))
        self.assertEqual(self.worker.calls,0);self.assertEqual(self.peer.commits,0)
        self.assertRaises(RuntimeError,ensure_idle_reservations,self.state.install)
        self.assertRaises((RuntimeError,ValueError),fresh.dispatch,{"v":1,"channel":"synthetic","type":"prepare-mix","body":self.choice})
        print("WORK009_ASSIGN_ACK_LOST=PASS EXACT_DISCOVER_STATUS NO_EXECUTOR NO_NEW_JOB")
    def test_partial_create_fenced(self):
        sl=self.slice();self.intent(sl,claim=False)
        self.peer.discover=lambda:[]
        self.peer.status=fail
        before=snap(self.state.install.path)
        x=self.slice(self.reopen()).reopen_work()
        self.assertEqual(x,{"ref":None,"request_id":self.request,"state":"unknown","journal":False})
        self.assertEqual(before,snap(self.state.install.path))
        print("WORK009_CREATE_ACK_UNKNOWN=PASS PERSISTENT_FENCE")
    def test_verified_candidate_recovered_and_restored(self):
        sl=self.slice();self.intent(sl)
        body={**self.choice,"ref":self.ref,"request_id":self.request}
        with self.assertRaises(ResponseLost):
            sl.dispatch({"v":1,"channel":"synthetic","type":"mix-assignment","body":body})
        self.assertEqual(self.worker.calls,1);self.assertEqual(self.peer.commits,1)
        self.assertEqual(len(pending_owner_intents(self.state.root)),1)
        state=self.reopen();fresh=self.slice(state)
        self.assertIsNone(fresh.reopen_work())
        self.assertEqual(self.worker.calls,1);self.assertEqual(self.peer.commits,1)
        self.assertEqual(pending_owner_intents(state.root),[])
        before=snap(state.install.path)
        choice={**self.choice,"binding":self.peer.b}
        self.assertEqual(fresh.dispatch({"v":1,"channel":"synthetic","type":"restore-mix","body":choice})["body"],choice)
        self.assertEqual(fresh.dispatch({"v":1,"channel":"synthetic","type":"restore-master","body":{"scope":self.scope,"representation_id":self.peer.b["representation_id"]}})["body"],choice)
        self.assertEqual(before,snap(state.install.path))
        with self.assertRaises(RuntimeError):
            state.restore_mix(self.peer,{**choice,"mix_plan_sha256":"0"*64})
        print("WORK009_EXISTING_VERIFIED_RECOVERY=PASS SAME_ATTEMPT=PASS RESTORE_MASTER=PASS DSP=0")
    @unittest.skipUnless(os.name=="nt","managed Windows selector")
    def test_actual_managed_selector_downgrade(self):
        import native_fs
        selector=module("work009_selector",REPO/"release/companion-h3.10-wan/selector.py")
        root=fixture.mkdir(self.f.root/"managed")
        state=fixture.mkdir(root/"state");slots=fixture.mkdir(root/"slots")
        with installation_lock(private(state)):pass
        assoc=fixture.mkdir(state/("a"*64));mix=fixture.mkdir(assoc/"mix-attempts");attempt=fixture.mkdir(mix/uid())
        def put(p,data):
            p.write_bytes(data);fixture.own(p)
        put(attempt/"attempt.json",b'{"layout":"short-v1"}')
        def candidate(fmt,compat):
            raw=json.dumps({"format":fmt,"layout":"short-v1","compatibility":compat},sort_keys=True).encode()
            expected=hashlib.sha256(raw).hexdigest();slot=fixture.mkdir(slots/expected);put(slot/"manifest.json",raw)
            seal=json.dumps({"format":fmt,"manifest_sha256":expected}).encode();put(slot/"installed.json",seal)
            return expected,hashlib.sha256(seal).hexdigest()
        old=candidate(5,{})
        new=candidate(6,{"mix_workspace":"short-v1","owner_journal":"intent-v1"})
        before=snap(root)
        with installation_lock(private(state)):
            with self.assertRaises(Exception) as e:selector.managed_slot(root,*old,native_fs)
            self.assertIn("managed downgrade forbidden",str(e.exception))
            self.assertEqual(selector.managed_slot(root,*new,native_fs)["format"],6)
        self.assertEqual(snap(root),before)
        print("WORK009_ACTUAL_MANAGED_SELECTOR=PASS SLOT5_DENIED SLOT6_ADMITTED LOCK_REAL NO_WRITES")
if __name__=="__main__":unittest.main(verbosity=2)
