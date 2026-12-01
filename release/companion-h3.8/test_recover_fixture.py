"""Focal synthetic retirement gate; no physical boot, render or host recovery."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

import recover_fixture as recovery
import test_companion_lifecycle as authority
import lifecycle
from lifecycle import State,write,read,reserve,installation_lock,retire_local
from local import LocalError


def observation(record,when,observed,kind=0):
    return {"general":{"record":record,"utc":when},
            "boot":{"record":record+1,"utc":when,"type":kind},
            "uptime_epoch":when,"observed_utc":observed}


class BootTests(unittest.TestCase):
    def test_prior_full_boot_and_prepared_restart(self):
        plan={"boot":observation(10,100,150),"last_evidence_utc":120}
        with self.assertRaises(RuntimeError):
            recovery.boot_after(plan,plan["boot"])
        with self.assertRaises(RuntimeError):
            recovery.boot_after(plan,observation(20,200,230,1))
        with self.assertRaises(RuntimeError):
            recovery.boot_after(plan,{**observation(20,200,230),"uptime_epoch":-200})
        self.assertEqual(recovery.boot_after(plan,observation(20,200,230)),"prepared-full-restart")
        prior={"boot":observation(20,200,230),"last_evidence_utc":120}
        self.assertEqual(recovery.boot_after(prior,prior["boot"]),"prior-full-boot")


class FixtureGate(authority.LifecycleTests):
    def fixture(self):
        a=self.pair()
        b=self.pair(self.b,project=self.project_b,cookie=self.cookie_b,context=self.context_b)
        cam=self.register("video")
        master=self.register("audio")
        recipe=self.browser_post("save-recipe",{"project_id":self.project_a,"expected_revision":None,
            "master":master["representation_id"],"shots":[{"representation_id":cam["representation_id"],
            "start_ms":0,"end_ms":1000}],"consent":True})
        req="h38-"+uuid4().hex
        job=self.browser_post("create-job",{"project_id":self.project_a,"key":req,"recipe_id":recipe["id"],"consent":True})
        ref=self.browser_post("claim",{"job_id":job["id"],"consent":True})
        self.browser_post("assign",{"device_id":a["device"],"ref":ref,"request_id":req,"consent":True})
        assignment=self.op("discover")["assignments"][0]
        self.assertEqual(assignment["ref"],ref)
        return a,b,assignment,(self.a[2],self.b[2])

    def offline(self):
        self.stop_channel()
        self.close_browser()
        # The frozen fixture registered both callbacks; don't call twice.
        self._cleanups=[x for x in self._cleanups if x[0] not in (self.stop_channel,self.close_browser)]

    def test_retirement_crashes_and_replay(self):
        a,b,assignment,certs=self.fixture()
        self.offline()
        base=self.root/"state"; base.mkdir(mode=0o700)
        run_path=self.root/"retirement"; run_path.mkdir(mode=0o700)
        from lifecycle import private
        run=private(run_path)
        state=State(base,a); other=State(base,b)
        record=state.attempt(assignment); ref=record["ref"]["id"]
        workspace=state.work.path/ref; workspace.mkdir(mode=0o700)
        scratch=workspace/"evidence"; scratch.write_bytes(b"synthetic retained bytes")
        write(state.attempts,ref+".pre-engine",{"attempt":ref})
        write(state.attempts,ref+".started",{"ref":record["ref"],"location_id":str(uuid4())})
        write(state.attempts,ref+".staged",{"identity":list(private(workspace).identity)})
        write(state.attempts,ref+".engine-started",{"attempt":ref})
        names=("A","B")
        evidence={"scratch":recovery.file_info(scratch)}
        db=self.config.sqlite_path
        view=recovery.ro_database(db,a,b,record,certs,names=names)
        plan={"boot":observation(10,100,150),"last_evidence_utc":120,
            "initial_status":"running","evidence_sha256":recovery.digest(evidence),
            "db_identity":view["physical"]["identity"],"db_sha256":view["physical"]["sha256"],
            "db_logical_sha256":view["logical_sha256"]}
        new_boot=observation(20,200,230)
        args=(state,run,db,a,b,record,certs,plan,new_boot,evidence)
        recheck=lambda:{"scratch":recovery.file_info(scratch)}
        other_record={"ref":{**record["ref"],"id":str(uuid4())}}
        def blocked():
            with self.assertRaises(LocalError):
                reserve(other,other_record,1)
        with installation_lock(state.install):
            reserve(state,record,1)
            blocked()
            with self.assertRaises(RuntimeError):
                recovery.settle(*args[:-2],plan["boot"],evidence,recheck=recheck,names=names)
            self.assertIsNone(recovery.optional(state.attempts,ref+".fixture-retirement"))
            with self.assertRaises(RuntimeError):
                recovery.ro_database(db,a,b,{**record,"request_id":"wrong"},certs,names=names)
            with self.assertRaises(RuntimeError):
                recovery.ro_database(db,a,b,record,("0"*64,certs[1]),names=names)
            with self.assertRaisesRegex(RuntimeError,"evidence changed"):
                recovery.settle(*args,recheck=lambda:{},names=names)
            self.assertEqual(recovery.ro_database(db,a,b,record,certs,names=names)["status"],"cancelled")
            self.assertIsNone(recovery.optional(state.attempts,ref+".parked"))
            blocked()
            original_write=lifecycle.write
            def crash_before_park(root,name,value):
                if name==ref+".parked":
                    raise RuntimeError("injected crash before park")
                return original_write(root,name,value)
            with patch.object(lifecycle,"write",side_effect=crash_before_park):
                with self.assertRaisesRegex(RuntimeError,"injected crash"):
                    recovery.settle(*args,recheck=recheck,names=names)
            self.assertEqual(recovery.ro_database(db,a,b,record,certs,names=names)["status"],"cancelled")
            self.assertIsNotNone(recovery.optional(state.attempts,ref+".fixture-retirement"))
            blocked()
            with patch.object(lifecycle,"release",side_effect=RuntimeError("injected crash before release")):
                with self.assertRaisesRegex(RuntimeError,"injected crash"):
                    recovery.settle(*args,recheck=recheck,names=names)
            self.assertEqual(read(state.attempts,ref+".parked")["outcome"],recovery.OUTCOME)
            self.assertIsNone(recovery.optional(state.reservations,ref+".released"))
            with self.assertRaises(LocalError):
                retire_local(state,ref,consent=True)
            blocked()
            complete=recovery.settle(*args,recheck=recheck,names=names)
            self.assertEqual(recovery.verify_complete(state,run,db,a,b,record,certs,plan,evidence,names=names),complete)
            self.assertEqual(recovery.settle(*args,recheck=recheck,names=names),complete)
            self.assertEqual(recovery.file_info(scratch),evidence["scratch"])
            self.assertFalse((state.attempts.path/(ref+".stopped")).exists())
            self.assertFalse((state.attempts.path/(ref+".verified")).exists())
            reserve(other,other_record,1)
        print("FIXTURE_CANCEL_PARK_RELEASE=PASS; CRASH_BEFORE_PARK=PASS; CRASH_BEFORE_RELEASE=PASS; "
              "BOOT_NEGATIVE=PASS; EVIDENCE_RECHECK=PASS; REPLAY=PASS; B_RESERVATION=PASS; EVIDENCE=PASS; AV_RENDERS=0",flush=True)

    def test_succeeded_rejected(self):
        a,b,assignment,certs=self.fixture()
        from client import LifecycleClient
        client=LifecycleClient("127.0.0.1",self.channel_port,self.ca,*self.a[:2],a)
        client.hello()
        ref=assignment["ref"]; env=assignment["envelope"]; req=assignment["request_id"]
        grant,_=client.issue_execution(ref,req)
        from montara_core.domain.companion import envelope_digest
        client.commit(ref,grant,envelope_digest(env),self.manifest(ref,env),str(uuid4()))
        self.offline()
        record={"ref":ref,"request_id":req,"envelope":env,"envelope_sha256":envelope_digest(env)}
        with self.assertRaises(RuntimeError):
            recovery.ro_database(self.config.sqlite_path,a,b,record,certs,names=("A","B"))
        print("SUCCEEDED_RECEIPT_REJECTED=PASS; AV_RENDERS=0",flush=True)


def load_tests(loader,tests,pattern):
    # No inherited historical lifecycle suite.
    return unittest.TestSuite([BootTests("test_prior_full_boot_and_prepared_restart"),
        FixtureGate("test_retirement_crashes_and_replay"),FixtureGate("test_succeeded_rejected")])
