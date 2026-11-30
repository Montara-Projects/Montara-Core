"""H3.6 local transition tests; zero audiovisual encodes.

The fake Core is solely a unit-test double; real mTLS gate is separate.
"""
from pathlib import Path
import tempfile
import hashlib
import os
import unittest
from unittest.mock import patch,MagicMock
from uuid import uuid4

from lifecycle import (State,Lease,recover,run_once,execute_new,installation_lock,
                       poll_delay,reserve,release,read,write,budget_for,within_budget)
from local import Root,exclusive,LocalError,Publication
from client import LifecycleClient,ChannelError,ChannelRejected,LIFECYCLE,ALL_CAPS
from montara_core.domain.execution import (OutputProfile,Shot,snapshot_document,snapshot_digest,
    stage_semantics,canonical_json)
from montara_core.domain.companion import envelope_digest


def uid():
    return str(uuid4())


def mkdir(path):
    if os.name=="nt":
        from native_fs import make_private
        make_private(path)
    else:
        path.mkdir(mode=0o700)


def file(root,filename,data):
    with Root(root).open() as fd,exclusive(fd,filename) as out:
        out.write(data)
    return root/filename


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve()
        for p in ("state","source","export"):
            mkdir(self.root/p)
        self.source=file(self.root/"source","camera.mp4",b"fake camera")
        self.master=file(self.root/"source","master.wav",b"fake audio")
        self.scope={"owner":uid(),"project":uid(),"device":uid(),"environment":"isolated",
                    "origin":"https://lab.invalid"}
        self.state=State(self.root/"state",self.scope)
        self.client=MagicMock()
        self.state.destination(self.root/"export",True)
        self.ref={"job_id":uid(),"task_id":uid(),"id":uid(),"generation":1}
        self.scope_full={**self.scope,"job":self.ref["job_id"],"task":self.ref["task_id"],
            "attempt":self.ref["id"],"generation":1,"operation":"export"}
        self.sources=[]
        for path,kind in ((self.source,"video"),(self.master,"audio")):
            sel=uid()
            row=self.state.selection(sel,path,kind,True)
            result={"representation_id":uid(),"revision":1,"sha256":row["sha256"],
                "size_bytes":row["size_bytes"],"kind":kind,"role":"original","location_id":uid()}
            self.client.register_original.return_value=result
            self.state.register(self.client,sel)
            self.sources.append({k:result[k] for k in ("representation_id","revision","sha256","size_bytes","role")})
        a,m=[x["representation_id"] for x in self.sources]
        snap=snapshot_document(uid(),m,(Shot(a,0,100),),OutputProfile(),
            [{k:x[k] for k in ("representation_id","sha256","size_bytes")} for x in self.sources])
        self.env={"schema":1,"protocol":1,"capability":"export.stage-engineering-v0",
            "profile":"stage-engineering-v0","scope":self.scope_full,"request_id":"delivery",
            "snapshot":snap,"snapshot_sha256":snapshot_digest(snap),"sources":self.sources,
            "max_candidate_bytes":1024}
        self.assignment={"ref":self.ref,"request_id":"delivery","state":"running","envelope":self.env}
        self.client.discover.return_value=[self.assignment]
        self.client.status.return_value=self.assignment
        self.client.issue_execution.return_value=("a"*43,self.env)
        self.client.authorize_execution.return_value=self.env
        self.client.issue_receipt.return_value="b"*43
        self.renders=0

    def execute(self,spec,*,stop_requested):
        self.renders+=1
        self.assertFalse(stop_requested())
        self.assertEqual(len(spec.inputs),2)
        engine=spec.workspace/"engine"
        mkdir(engine)
        data=b"not an MP4; metadata-only unit test"
        file(engine,"candidate.mp4",data)
        sem=stage_semantics()
        candidate={"sha256":hashlib.sha256(data).hexdigest(),"size_bytes":len(data),
                   "engine_version":sem["engine_version"],"engine_revision":sem["engine_revision"]}
        manifest={"schema":2,"job_id":self.ref["job_id"],"task_id":self.ref["task_id"],
            "attempt_id":self.ref["id"],"generation":1,"recipe_revision_id":self.env["snapshot"]["recipe_revision_id"],
            "snapshot_sha256":self.env["snapshot_sha256"],"stage_semantics":sem,"candidate":candidate}
        file(engine,"candidate-manifest.json",canonical_json(manifest).encode())
        return type("Candidate",(),candidate)()

    def commit(self,ref,grant,digest,manifest,location):
        self.client.status.return_value={**self.assignment,"state":"succeeded","envelope":None}
        self.client.read_receipt.return_value={"schema":1,"receipt_id":ref["id"],"job_id":ref["job_id"],
            "task_id":ref["task_id"],"attempt_id":ref["id"],"generation":ref["generation"],
            "recipe_revision_id":manifest["recipe_revision_id"],"snapshot_sha256":manifest["snapshot_sha256"],
            "envelope_sha256":digest,"request_id":"delivery","sha256":manifest["candidate"]["sha256"],
            "size_bytes":manifest["candidate"]["size_bytes"],"stage_semantics":manifest["stage_semantics"],
            "location":{"kind":"local","id":location,"device":self.scope["device"]},
            "availability":"unverified_local"}
        raise ChannelError("lost response")

    def test_discovery_restart_after_commit_ack_loss(self):
        self.client.commit.side_effect=self.commit
        with installation_lock(self.state.install), self.assertRaises(ChannelError):
            run_once(self.client,self.state,self.execute)
        self.assertEqual(self.renders,1)
        self.assertFalse(list((self.root/"export").glob("*.mp4")))
        fresh=State(self.root/"state",self.scope)
        with installation_lock(fresh.install):
            final=run_once(self.client,fresh,self.execute)
        self.assertEqual(self.renders,1)
        self.assertTrue(final.is_file())
        self.assertFalse((fresh.work.path/self.ref["id"]).exists())
        self.assertEqual(self.client.commit.call_count,1)
        self.assertEqual(self.client.discover.call_count,1)
        self.assertTrue((fresh.reservations.path/(self.ref["id"]+".released")).exists())

    def test_before_commit_reconnect_same_attempt(self):
        self.client.commit.side_effect=ChannelError("offline")
        with installation_lock(self.state.install), self.assertRaises(ChannelError):
            run_once(self.client,self.state,self.execute)
        self.assertEqual(self.renders,1)
        self.client.commit.side_effect=self.commit
        with self.assertRaises(ChannelError):
            run_once(self.client,State(self.root/"state",self.scope),self.execute)
        result=run_once(self.client,State(self.root/"state",self.scope),self.execute)
        self.assertTrue(result.is_file())
        self.assertEqual(self.renders,1)
        self.assertEqual(self.client.commit.call_count,2)

    def test_terminal_or_new_generation_never_commits(self):
        self.client.commit.side_effect=ChannelError("offline")
        with self.assertRaises(ChannelError):
            run_once(self.client,self.state,self.execute)
        self.client.status.return_value={**self.assignment,"state":"superseded","envelope":None}
        with self.assertRaises(LocalError):
            run_once(self.client,State(self.root/"state",self.scope),self.execute)
        self.assertEqual(self.client.commit.call_count,1)
        self.assertEqual(self.renders,1)
        self.assertFalse(list((self.root/"export").glob("*.mp4")))

    def test_consent_scope_and_changed_source(self):
        with self.assertRaises(LocalError):
            self.state.selection(uid(),self.source,"video",False)
        other=State(self.root/"state",{**self.scope,"project":uid()})
        with self.assertRaises(LocalError):
            other.registry(self.sources)
        self.source.write_bytes(b"altered")
        with self.assertRaises(LocalError):
            self.state.registry(self.sources)
        self.assertEqual(self.renders,0)

    def test_no_rerender_after_ambiguous_start(self):
        def stop(*a,**kw):
            raise RuntimeError("child interrupted")
        with self.assertRaises(RuntimeError):
            run_once(self.client,self.state,stop)
        with self.assertRaises(LocalError):
            run_once(self.client,State(self.root/"state",self.scope),self.execute)
        self.assertEqual(self.renders,0)

    def test_offline_deadline_and_authority_denial(self):
        now=[0.0]
        lease=Lease(self.client,self.state.attempt(self.assignment),clock=lambda:now[0])
        self.assertTrue(lease.refresh())
        now[0]=30
        self.assertTrue(lease.due())
        self.client.status.side_effect=ChannelError("offline")
        self.assertFalse(lease.refresh())
        now[0]=59
        self.assertFalse(lease.stop())
        now[0]=60
        self.assertTrue(lease.stop())
        self.client.status.side_effect=None
        self.assertFalse(lease.refresh()) # late positive cannot resurrect stopped lease
        self.assertTrue(lease.denied)
        other=Lease(self.client,self.state.attempt(self.assignment),clock=lambda:now[0])
        self.assertTrue(other.refresh())
        self.client.status.side_effect=ChannelRejected(403)
        self.assertFalse(other.refresh())
        self.assertTrue(other.denied)

    def test_reserve_denied_and_other_scope_blocked(self):
        record=self.state.attempt(self.assignment)
        with patch("lifecycle.shutil.disk_usage",return_value=type("D",(),{"free":0})()):
            with self.assertRaises(LocalError):
                reserve(self.state,record,1)
        reserve(self.state,record,1)
        other=State(self.root/"state",{**self.scope,"project":uid()})
        with self.assertRaises(LocalError):
            reserve(other,{**record,"ref":{**self.ref,"id":uid()}},1)
        release(self.state,record,"stopped")
        self.assertTrue((self.state.reservations.path/(self.ref["id"]+".released")).exists())

    def test_budget_policy_and_floor(self):
        budget=budget_for(self.env)
        self.assertGreaterEqual(budget,512*1024*1024+128*1024*1024)
        with patch("lifecycle.shutil.disk_usage",return_value=type("D",(),{"free":0})()):
            self.assertFalse(within_budget(self.state,self.ref["id"],budget))

    def test_stop_after_manifest_preserves_candidate(self):
        from montara_core.adapters import zucker_engine
        class ConfirmedStop(RuntimeError):
            pass
        def stop_after(spec,*,stop_requested):
            self.execute(spec,stop_requested=stop_requested)
            raise ConfirmedStop("confirmed tree drained after seal")
        with patch.object(zucker_engine,"EngineStopped",ConfirmedStop,create=True):
            with self.assertRaises(ConfirmedStop):
                run_once(self.client,self.state,stop_after)
        self.assertTrue((self.state.attempts.path/(self.ref["id"]+".verified")).exists())
        self.assertEqual(self.renders,1)
        self.client.commit.side_effect=self.commit
        with self.assertRaises(ChannelError):
            run_once(self.client,State(self.root/"state",self.scope),self.execute)
        self.assertTrue(run_once(self.client,State(self.root/"state",self.scope),self.execute).is_file())
        self.assertEqual(self.renders,1)

    def test_idle_jitter(self):
        self.assertEqual(poll_delay(0,lambda a,b:a),5)
        self.assertEqual(poll_delay(0,lambda a,b:b),15)
        self.assertLessEqual(poll_delay(100,lambda a,b:b),60)

    def test_lifecycle_wire_opt_in(self):
        import ssl
        from client import TLSMetadataTransport
        key=file(self.root/"source","device.key",b"test")
        ctx=MagicMock(check_hostname=True,verify_mode=ssl.CERT_REQUIRED)
        with patch("client.ssl.create_default_context",return_value=ctx):
            client=LifecycleClient("127.0.0.1",443,key,key,key,self.scope)
        with patch.object(TLSMetadataTransport,"_exchange",return_value={
                "protocol":1,"scope":self.scope,"capabilities":list(ALL_CAPS+(LIFECYCLE,))}) as x:
            client.hello()
            self.assertIn("issued_at",x.call_args.args[1])
            self.assertIn(LIFECYCLE,client.negotiated)
        with patch.object(TLSMetadataTransport,"_exchange",return_value={"assignments":[self.assignment]}) as x:
            self.assertEqual(client.discover(),[self.assignment])
            self.assertEqual(set(x.call_args.args[1]["capabilities"]),{"export.stage-engineering-v0","relink.sha256.v1",LIFECYCLE})
        with patch.object(TLSMetadataTransport,"_exchange",return_value={"assignments":[self.assignment,self.assignment]}):
            with self.assertRaises(ChannelError):
                client.discover()
