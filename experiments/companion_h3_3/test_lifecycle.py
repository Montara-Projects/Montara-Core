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
                       poll_delay,reserve,release,read,write,budget_for,within_budget,retire_local,parked,finish,
                       SHORT_LAYOUT,LAYOUT_FENCE,workspace_path,staged_record,preflight_workspace,clean_workspace)
from local import Root,exclusive,LocalError,Publication,Registry,hash_stream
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
        # This suite executes a fake adapter and fake Core, not the physical
        # Engine. Keep the agreed path guard mock local to these consumer
        # unit tests even when PR42 is integrated. Real guard boundaries and
        # actual short-layout consumer are covered by the focal joint gate.
        from montara_core.adapters import zucker_engine
        for name in ("check_workspace_path_budget","check_windows_path_budget"):
            guard=patch.object(zucker_engine,name,create=True)
            guard.start()
            self.addCleanup(guard.stop)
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
        self.assertFalse(stop_requested())
        self.renders+=1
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

    def test_stop_at_verified_return_preserves_candidate(self):
        # Engine contract returns the verified candidate even at the stop edge;
        # publication remains fenced by the local sticky authorization state.
        with patch.object(Lease,"stop",lambda lease:self.renders>0):
            with self.assertRaises(LocalError):
                run_once(self.client,self.state,self.execute)
        self.assertTrue((self.state.attempts.path/(self.ref["id"]+".verified")).exists())
        self.assertEqual(self.renders,1)
        self.client.commit.side_effect=self.commit
        with self.assertRaises(ChannelError):
            run_once(self.client,State(self.root/"state",self.scope),self.execute)
        self.assertTrue(run_once(self.client,State(self.root/"state",self.scope),self.execute).is_file())
        self.assertEqual(self.renders,1)


    def other_reserve(self):
        other=State(self.root/"state",{**self.scope,"project":uid(),"device":uid()})
        reserve(other,{"ref":{**self.ref,"id":uid()}},1)
        return other

    def test_qa_h36_01_staging_no_workspace(self):
        with patch.object(Registry,"stage",side_effect=OSError("injected before mkdir")):
            with installation_lock(self.state.install), self.assertRaises(OSError):
                run_once(self.client,self.state,self.execute)
        fresh=State(self.root/"state",self.scope)
        self.assertTrue(parked(fresh,self.ref["id"]))
        self.assertEqual(read(fresh.reservations,self.ref["id"]+".released"),{"reason":"parked"})
        self.assertFalse(list(fresh.work.path.iterdir()))
        with installation_lock(fresh.install), self.assertRaises(LocalError):
            run_once(self.client,fresh,self.execute)
        with installation_lock(fresh.install):
            self.other_reserve()
        self.assertEqual(self.renders,0)
        self.client.commit.assert_not_called()

    def test_qa_h36_01_staging_partial_owned_cleanup(self):
        def fail_copy(stream,*,limit,target=None,still_allowed=None):
            if target is not None:
                target.write(b"partial")
                raise OSError("injected ENOSPC")
            return hash_stream(stream,limit=limit,target=target,still_allowed=still_allowed)
        with patch("local.hash_stream",side_effect=fail_copy):
            with installation_lock(self.state.install), self.assertRaises(OSError):
                run_once(self.client,self.state,self.execute)
        fresh=State(self.root/"state",self.scope)
        self.assertTrue((fresh.attempts.path/(self.ref["id"]+".staged")).exists())
        self.assertFalse((fresh.work.path/self.ref["id"]).exists())
        self.assertTrue(parked(fresh,self.ref["id"]))
        self.assertEqual(self.source.read_bytes(),b"fake camera")
        self.assertEqual(self.master.read_bytes(),b"fake audio")
        with installation_lock(fresh.install):
            self.other_reserve()
        self.assertEqual(self.renders,0)

    def test_qa_h36_01_staging_foreign_path_preserved(self):
        workspace=self.state.work.path/self.ref["id"]
        mkdir(workspace)
        sentinel=file(workspace,"foreign",b"do not touch")
        with installation_lock(self.state.install), self.assertRaises(FileExistsError):
            run_once(self.client,self.state,self.execute)
        self.assertFalse((self.state.attempts.path/(self.ref["id"]+".staged")).exists())
        self.assertTrue(parked(self.state,self.ref["id"]))
        self.assertEqual(sentinel.read_bytes(),b"do not touch")
        with installation_lock(self.state.install):
            self.other_reserve()
        self.assertEqual(self.renders,0)

    def test_qa_h36_01_restart_pre_engine_partial_retained_on_cleanup_error(self):
        rec=self.state.attempt(self.assignment)
        ref=self.ref["id"]
        write(self.state.attempts,ref+".pre-engine",{"attempt":ref})
        reserve(self.state,rec,budget_for(self.env))
        write(self.state.attempts,ref+".started",{"ref":self.ref,"location_id":uid()})
        workspace=self.state.work.path/ref
        mkdir(workspace)
        partial=file(workspace,"partial",b"retained")
        write(self.state.attempts,ref+".staged",{"identity":list(Root(workspace).identity)})
        fresh=State(self.root/"state",self.scope)
        with installation_lock(fresh.install), patch("lifecycle.clean_workspace",side_effect=OSError("denied")):
            with self.assertRaises(LocalError):
                run_once(self.client,fresh,self.execute)
        self.assertEqual(partial.read_bytes(),b"retained")
        self.assertEqual(read(fresh.attempts,ref+".parked")["future_bytes"],0)
        with installation_lock(fresh.install):
            self.other_reserve()
        self.assertEqual(self.renders,0)

    def test_qa_h36_01_uncertain_engine_blocks_even_with_consent(self):
        def uncertain(*args,**kwargs):
            raise RuntimeError("unconfirmed stop")
        with installation_lock(self.state.install), self.assertRaises(RuntimeError):
            run_once(self.client,self.state,uncertain)
        fresh=State(self.root/"state",self.scope)
        with installation_lock(fresh.install):
            with self.assertRaises(LocalError):
                retire_local(fresh,self.ref["id"],consent=True)
            with self.assertRaises(LocalError):
                self.other_reserve()
        self.assertFalse(parked(fresh,self.ref["id"]))
        self.assertTrue((fresh.work.path/self.ref["id"]).is_dir())
        self.client.commit.assert_not_called()

    def test_qa_h36_01_verified_retained_and_no_recovery_after_retirement(self):
        self.client.commit.side_effect=ChannelError("offline")
        with installation_lock(self.state.install), self.assertRaises(ChannelError):
            run_once(self.client,self.state,self.execute)
        fresh=State(self.root/"state",self.scope)
        ref=self.ref["id"]
        candidate=fresh.work.path/ref/"engine"/"candidate.mp4"
        journal=self.root/"export"/(ref+".json")
        before=(candidate.read_bytes(),journal.read_bytes())
        self.client.reset_mock()
        with installation_lock(fresh.install):
            with self.assertRaises(LocalError):
                retire_local(fresh,ref,consent=False)
            self.assertEqual(retire_local(fresh,ref,consent=True),"verified-return")
            self.assertEqual(retire_local(fresh,ref,consent=True),"verified-return")
            rec=read(fresh.attempts,ref+".json")
            with self.assertRaises(LocalError):
                finish(fresh,self.client,rec)
            with self.assertRaises(LocalError):
                recover(self.client,fresh,rec)
            self.other_reserve()
        self.assertEqual((candidate.read_bytes(),journal.read_bytes()),before)
        self.assertEqual(self.renders,1)
        self.assertEqual(self.client.mock_calls,[])
        self.assertFalse(list((self.root/"export").glob("*.mp4")))

    def test_qa_h36_01_legacy_confirmed_stop_without_certificate(self):
        from montara_core.adapters import zucker_engine
        class ConfirmedStop(RuntimeError):
            pass
        def stop(*args,**kwargs):
            raise ConfirmedStop("drained")
        with patch.object(zucker_engine,"EngineStopped",ConfirmedStop,create=True):
            with installation_lock(self.state.install), self.assertRaises(ConfirmedStop):
                run_once(self.client,self.state,stop)
        ref=self.ref["id"]
        # Prior H3.6 journals lacked explicit pre-engine/engine-started markers.
        for suffix in (".pre-engine",".engine-started"):
            (self.state.attempts.path/(ref+suffix)).unlink()
        fresh=State(self.root/"state",self.scope)
        with installation_lock(fresh.install):
            with self.assertRaises(LocalError):
                self.other_reserve()
            self.assertEqual(retire_local(fresh,ref,consent=True),"confirmed-stop")
            self.other_reserve()
        self.assertTrue((fresh.work.path/ref).is_dir())
        self.assertEqual(self.renders,0)

    def test_work004_timeout_drained_reconcile_requires_terminal_identity(self):
        from montara_core.adapters import zucker_engine
        # Independently test the consumer on the preceding Engine version.
        class TimeoutDrained(zucker_engine.EngineStopped):
            pass
        def expire(*args,**kwargs):
            raise TimeoutDrained("confirmed renderer timeout")
        with patch.object(zucker_engine,"EngineTimeoutDrained",TimeoutDrained,create=True):
            with installation_lock(self.state.install), self.assertRaises(TimeoutDrained):
                run_once(self.client,self.state,expire)
        ref=self.ref["id"]
        fresh=State(self.root/"state",self.scope)
        self.assertEqual(read(fresh.attempts,ref+".stopped"),{"reason":"engine-timeout-drained"})
        self.assertTrue((fresh.work.path/ref).is_dir())
        with installation_lock(fresh.install):
            with self.assertRaises(LocalError):
                run_once(self.client,fresh,self.execute)
            with self.assertRaises(LocalError):
                self.other_reserve()
            self.client.status.return_value={**self.assignment,"state":"cancelled",
                                             "request_id":"other","envelope":None}
            with self.assertRaises(LocalError):
                run_once(self.client,fresh,self.execute)
            with self.assertRaises(LocalError):
                self.other_reserve()
            self.client.status.return_value={**self.assignment,"state":"cancelled","envelope":None}
            self.client.discover.return_value=[]
            self.assertIsNone(run_once(self.client,fresh,self.execute))
            self.other_reserve()
        self.assertEqual(read(fresh.reservations,ref+".released"),{"reason":"stopped"})
        self.assertFalse((fresh.work.path/ref).exists())
        self.assertEqual(self.renders,0)
        self.assertFalse(list((self.root/"export").glob("*.mp4")))
        self.assertEqual(self.source.read_bytes(),b"fake camera")
        self.assertEqual(self.master.read_bytes(),b"fake audio")
        self.client.commit.assert_not_called()

    def test_work004_timeout_drained_retire_preserves_bytes(self):
        from montara_core.adapters import zucker_engine
        class TimeoutDrained(zucker_engine.EngineStopped):
            pass
        def expire(spec,**kwargs):
            file(spec.workspace,"retained",b"unpublished scratch")
            raise TimeoutDrained("confirmed renderer timeout")
        with patch.object(zucker_engine,"EngineTimeoutDrained",TimeoutDrained,create=True):
            with installation_lock(self.state.install), self.assertRaises(TimeoutDrained):
                run_once(self.client,self.state,expire)
        ref=self.ref["id"]
        fresh=State(self.root/"state",self.scope)
        self.client.reset_mock()
        with installation_lock(fresh.install):
            with self.assertRaises(LocalError):
                retire_local(fresh,ref,consent=False)
            self.assertEqual(retire_local(fresh,ref,consent=True),"confirmed-stop")
            self.assertEqual(retire_local(fresh,ref,consent=True),"confirmed-stop")
            self.other_reserve()
            with self.assertRaises(LocalError):
                finish(fresh,self.client,read(fresh.attempts,ref+".json"))
        self.assertTrue(parked(fresh,ref))
        self.assertEqual(read(fresh.attempts,ref+".stopped"),{"reason":"engine-timeout-drained"})
        self.assertEqual((fresh.work.path/ref/"retained").read_bytes(),b"unpublished scratch")
        self.assertEqual(self.client.mock_calls,[])
        self.assertEqual(self.renders,0)

    def test_work004_uncertain_and_generic_timeout_never_prove_stop(self):
        from montara_core.adapters import zucker_engine
        from subprocess import TimeoutExpired
        for error in (zucker_engine.EngineStopUnconfirmed("uncertain"),
                      zucker_engine.EngineExecutionError("Engine timeout"),
                      TimeoutExpired(["synthetic"],1)):
            with self.subTest(error=type(error).__name__):
                # Each exception uses a fresh installation and attempt.
                case=Tests()
                case.setUp()
                try:
                    def expire(*args,**kwargs):
                        raise error
                    with installation_lock(case.state.install), self.assertRaises(type(error)):
                        run_once(case.client,case.state,expire)
                    ref=case.ref["id"]
                    fresh=State(case.root/"state",case.scope)
                    case.client.status.return_value={**case.assignment,"state":"cancelled","envelope":None}
                    with installation_lock(fresh.install):
                        with self.assertRaises(LocalError):
                            run_once(case.client,fresh,case.execute)
                        with self.assertRaises(LocalError):
                            retire_local(fresh,ref,consent=True)
                        with self.assertRaises(LocalError):
                            case.other_reserve()
                    self.assertFalse((fresh.attempts.path/(ref+".stopped")).exists())
                    self.assertFalse((fresh.reservations.path/(ref+".released")).exists())
                    self.assertTrue((fresh.work.path/ref).exists())
                    self.assertEqual(case.renders,0)
                    case.client.commit.assert_not_called()
                finally:
                    self.assertTrue(case.doCleanups())

    def test_work004_unknown_stop_reason_fails_closed(self):
        def fail(*args,**kwargs):
            raise RuntimeError("unconfirmed")
        with installation_lock(self.state.install), self.assertRaises(RuntimeError):
            run_once(self.client,self.state,fail)
        ref=self.ref["id"]
        write(self.state.attempts,ref+".stopped",{"reason":"timeout"})
        self.client.status.return_value={**self.assignment,"state":"cancelled","envelope":None}
        with installation_lock(self.state.install):
            with self.assertRaises(LocalError):
                run_once(self.client,self.state,self.execute)
            with self.assertRaises(LocalError):
                retire_local(self.state,ref,consent=True)
            with self.assertRaises(LocalError):
                self.other_reserve()
        self.assertTrue((self.state.work.path/ref).exists())
        self.assertFalse((self.state.reservations.path/(ref+".released")).exists())
        self.client.commit.assert_not_called()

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

    def short_state(self):
        return State(self.root/"state",self.scope,workspace_layout=SHORT_LAYOUT)

    def short_guards(self):
        # Independent Companion PR consumes the agreed Engine interface.
        # Combined gate uses the real guard; these are consumer unit tests.
        from contextlib import ExitStack
        from montara_core.adapters import zucker_engine
        stack=ExitStack()
        stack.enter_context(patch.object(zucker_engine,"check_workspace_path_budget",create=True))
        stack.enter_context(patch.object(zucker_engine,"check_windows_path_budget",create=True))
        return stack

    def test_h38_short_workspace_recovery_and_cleanup_replay(self):
        state=self.short_state()
        ref=self.ref["id"]
        self.client.commit.side_effect=self.commit
        with self.short_guards(),installation_lock(state.install),self.assertRaises(ChannelError):
            run_once(self.client,state,self.execute)
        expected=state.install.path/"w"/ref
        self.assertEqual(workspace_path(state,ref),expected)
        self.assertFalse((state.work.path/ref).exists())
        row=read(state.attempts,ref+".staged")
        self.assertEqual(row["scope"],self.scope_full)
        self.assertEqual(row["ref"],self.ref)
        self.assertEqual(row["request_id"],"delivery")
        self.assertEqual(row["envelope_sha256"],envelope_digest(self.env))
        self.assertEqual(read(state.install,LAYOUT_FENCE),{"layout":SHORT_LAYOUT})
        with self.assertRaises(LocalError):
            self.other_reserve()
        # Simulate interruption after publication+cleanup, before release.
        with patch("lifecycle.release",side_effect=RuntimeError("crash")),installation_lock(state.install):
            with self.assertRaises(RuntimeError):
                run_once(self.client,state,self.execute)
        self.assertFalse(expected.exists())
        self.assertEqual(read(state.attempts,ref+".cleanup"),row)
        self.assertEqual(workspace_path(state,ref,allow_cleaned=True),expected)
        fresh=self.short_state()
        with installation_lock(fresh.install):
            final=run_once(self.client,fresh,self.execute)
            self.other_reserve()
        self.assertEqual(self.renders,1)
        self.assertEqual(self.client.commit.call_count,1)
        self.assertEqual(final.read_bytes(),b"not an MP4; metadata-only unit test")
        self.assertEqual(self.source.read_bytes(),b"fake camera")
        self.assertEqual(self.master.read_bytes(),b"fake audio")

    def test_h38_legacy_never_resolves_by_short_directory_existence(self):
        # An already started legacy journal remains legacy even when a short
        # directory of the same name exists and the new managed client runs.
        self.client.commit.side_effect=self.commit
        with self.short_guards(),installation_lock(self.state.install),self.assertRaises(ChannelError):
            run_once(self.client,self.state,self.execute)
        ref=self.ref["id"]
        mkdir(self.state.install.path/"w")
        foreign=self.state.install.path/"w"/ref
        mkdir(foreign)
        kept=file(foreign,"foreign",b"do not touch")
        fresh=self.short_state()
        self.assertEqual(workspace_path(fresh,ref),self.state.work.path/ref)
        with installation_lock(fresh.install):
            final=run_once(self.client,fresh,self.execute)
        self.assertTrue(final.exists())
        self.assertEqual(kept.read_bytes(),b"do not touch")
        self.assertEqual(self.renders,1)

    def test_h38_collision_and_path_guard_precede_reservation(self):
        state=self.short_state()
        ref=self.ref["id"]
        mkdir(state.install.path/"w")
        foreign=state.install.path/"w"/ref
        mkdir(foreign)
        kept=file(foreign,"foreign",b"do not touch")
        with self.short_guards(),installation_lock(state.install),self.assertRaises(LocalError):
            run_once(self.client,state,self.execute)
        self.assertFalse((state.reservations.path/(ref+".json")).exists())
        self.assertFalse((state.attempts.path/(ref+".engine-started")).exists())
        self.assertEqual(kept.read_bytes(),b"do not touch")
        from montara_core.adapters import zucker_engine
        with self.short_guards(),patch.object(zucker_engine,"check_workspace_path_budget",side_effect=ValueError("budget")):
            with installation_lock(state.install),self.assertRaises(ValueError):
                run_once(self.client,state,self.execute)
        self.assertFalse((state.reservations.path/(ref+".json")).exists())
        self.assertEqual(self.renders,0)

    def test_h38_wrong_identity_keeps_reservation_and_foreign_workspace(self):
        state=self.short_state()
        ref=self.ref["id"]
        with self.short_guards(),installation_lock(state.install),self.assertRaises(RuntimeError):
            run_once(self.client,state,lambda *a,**k: (_ for _ in ()).throw(RuntimeError("uncertain")))
        work=workspace_path(state,ref)
        moved=work.with_name("retained")
        work.rename(moved)
        mkdir(work)
        kept=file(work,"foreign",b"untouched")
        self.assertFalse(within_budget(state,ref,budget_for(self.env)))
        with self.assertRaises(LocalError):
            workspace_path(state,ref)
        with self.assertRaises(LocalError):
            retire_local(state,ref,consent=True)
        with self.assertRaises(LocalError):
            self.other_reserve()
        self.assertEqual(kept.read_bytes(),b"untouched")
        self.assertTrue(moved.is_dir())

    def test_h38_failed_drained_requires_terminal_and_preserves_other_scope(self):
        from montara_core.adapters import zucker_engine
        class FailedDrained(zucker_engine.EngineStopped):
            pass
        state=self.short_state()
        ref=self.ref["id"]
        def fail(spec,**kw):
            file(spec.workspace,"retained",b"failed scratch")
            raise FailedDrained("nonzero")
        with self.short_guards(),patch.object(zucker_engine,"EngineFailedDrained",FailedDrained,create=True):
            with installation_lock(state.install),self.assertRaises(FailedDrained):
                run_once(self.client,state,fail)
        self.assertEqual(read(state.attempts,ref+".stopped"),{"reason":"engine-failed-drained"})
        with installation_lock(state.install),self.assertRaises(LocalError):
            run_once(self.client,state,self.execute)
        self.client.status.return_value={**self.assignment,"state":"cancelled","envelope":None}
        self.client.discover.return_value=[]
        with installation_lock(state.install):
            self.assertIsNone(run_once(self.client,state,self.execute))
            self.other_reserve()
        self.assertFalse((state.install.path/"w"/ref).exists())
        self.assertEqual(read(state.reservations,ref+".released"),{"reason":"stopped"})
        self.assertEqual(self.renders,0)

    def test_h38_heartbeat_before_staged_does_not_scan(self):
        state=self.short_state()
        ref=self.ref["id"]
        mkdir(state.install.path/"w")
        proposed=state.install.path/"w"/ref
        record=state.attempt(self.assignment)
        with patch("lifecycle.os.walk") as walk:
            self.assertTrue(within_budget(state,ref,budget_for(self.env),pending=proposed))
            walk.assert_not_called()
        self.assertFalse((state.attempts.path/(ref+".staged")).exists())
        self.assertEqual(self.renders,0)

    def test_h38_wrong_journal_scope_never_falls_back(self):
        state=self.short_state()
        ref=self.ref["id"]
        with installation_lock(state.install),self.assertRaises(RuntimeError):
            run_once(self.client,state,lambda *a,**k: (_ for _ in ()).throw(RuntimeError("uncertain")))
        work=workspace_path(state,ref)
        row=read(state.attempts,ref+".staged")
        # Fault injection in an isolated unit fixture, not a maintenance action.
        marker=state.attempts.path/(ref+".staged")
        marker.write_bytes(canonical_json({**row,"scope":{**row["scope"],"project":uid()}}).encode())
        with self.assertRaises(LocalError):
            workspace_path(state,ref)
        self.assertFalse(within_budget(state,ref,budget_for(self.env)))
        with self.assertRaises(LocalError):
            self.other_reserve()
        self.assertTrue(work.is_dir())

    @unittest.skipUnless(os.name=="posix","POSIX runner links")
    def test_qa_h38_01_linux_runner_links_not_followed_or_counted(self):
        # Real local files + exact donor-link layout; no Engine/AV invocation.
        # Cover both journal layouts without changing the execution contract.
        from lifecycle import FREE_FLOOR
        import stat
        from types import SimpleNamespace
        for layout in ("legacy",SHORT_LAYOUT):
            with self.subTest(layout=layout):
                scope={**self.scope,"project":uid(),"device":uid()}
                state=State(self.root/"state",scope,workspace_layout=layout)
                ref={**self.ref,"id":uid()}
                full={**scope,"job":ref["job_id"],"task":ref["task_id"],
                      "attempt":ref["id"],"generation":ref["generation"],"operation":"export"}
                env={**self.env,"scope":full}
                record=state.attempt({"ref":ref,"request_id":"delivery","state":"running","envelope":env})
                attempt=ref["id"]
                if layout==SHORT_LAYOUT:
                    parent=state.install.path/"w"
                    if not parent.exists():
                        mkdir(parent)
                    write(state.install,LAYOUT_FENCE,{"layout":SHORT_LAYOUT})
                    write(state.attempts,attempt+".pre-engine",{"attempt":attempt,"layout":SHORT_LAYOUT})
                else:
                    parent=state.work.path
                    write(state.attempts,attempt+".pre-engine",{"attempt":attempt})
                work=parent/attempt
                mkdir(work)
                row={"identity":list(Root(work).identity)}
                if layout==SHORT_LAYOUT:
                    row.update(layout=SHORT_LAYOUT,ref=ref,scope=full,request_id=record["request_id"],
                               envelope_sha256=record["envelope_sha256"])
                write(state.attempts,attempt+".staged",row)
                engine=work/"engine"
                mkdir(engine)
                runner=engine/"runner"
                mkdir(runner)
                own=file(runner,"local_video.py",b"1234")
                donors=self.root/("donors-"+attempt)
                mkdir(donors)
                for name in ("engine","brand"):
                    target=donors/name
                    mkdir(target)
                    file(target,"large.bin",b"x"*64)
                    (runner/name).symlink_to(target,target_is_directory=True)
                # A file symlink also must not count its target or follow it.
                (runner/"file-link").symlink_to(donors/"engine/large.bin")
                # Dangling links remain untraversed directory entries.
                (runner/"dangling").symlink_to(donors/"missing")
                budget=FREE_FLOOR+4
                original_lstat=Path.lstat
                seen=[]
                def audited_lstat(path,*args,**kwargs):
                    seen.append(path)
                    self.assertFalse(path.is_relative_to(donors),"external destination inspected")
                    for link in ("engine","brand","file-link","dangling"):
                        linked=runner/link
                        self.assertFalse(path!=linked and path.is_relative_to(linked),
                                         "symlink destination traversed")
                    return original_lstat(path,*args,**kwargs)
                with patch("lifecycle.shutil.disk_usage",return_value=SimpleNamespace(free=budget)), \
                     patch.object(Path,"lstat",audited_lstat):
                    self.assertTrue(within_budget(state,attempt,budget))
                self.assertIn(runner/"engine",seen)
                self.assertIn(runner/"brand",seen)
                self.assertFalse(within_budget(state,attempt,budget-1))
                own.write_bytes(b"12345")
                self.assertFalse(within_budget(state,attempt,budget))
                own.write_bytes(b"1234")
                # Preserve the unconditional reparse rejection, even if a
                # test double supplies Windows file attributes on POSIX.
                def reparse_lstat(path,*args,**kwargs):
                    if path==runner/"engine":
                        return SimpleNamespace(st_mode=stat.S_IFLNK,st_file_attributes=0x400)
                    return original_lstat(path,*args,**kwargs)
                with patch.object(Path,"lstat",reparse_lstat):
                    self.assertFalse(within_budget(state,attempt,budget))
                self.assertEqual((donors/"engine/large.bin").read_bytes(),b"x"*64)
                self.assertEqual((donors/"brand/large.bin").read_bytes(),b"x"*64)
        self.assertEqual(self.renders,0)
