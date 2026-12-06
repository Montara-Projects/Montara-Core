"""H4.2 isolated Core: actual SQLite, HTTP, identity/assignment/receipt services.
No repeat of prior AV or TLS gates. IdP and previously authenticated device
fingerprints are synthetic; new media plan actual frame accuracy is separate.
"""
from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

import test_h41_editable_recipe as fixture
from montara_core.api.authenticated import create_authenticated_server
from montara_core.application.identity import AuthenticationService, OIDCSettings
from montara_core.bootstrap.config import Config
from montara_core.bootstrap.core import build_core
from montara_core.domain.companion import FRAME_CAPABILITY, FRAME_PROFILE, envelope_digest
from montara_core.domain.execution import FrameShot, Shot, OutputProfile, canonical_json, snapshot_document, snapshot_digest, stage_semantics
from montara_core.domain.channel import ChannelDenied, ChannelReplay
from montara_core.domain.jobs import AttemptRef, TransitionError

A,B = fixture.A,fixture.B
CAPS = fixture.CAPS
FRAME_CAPS = sorted(CAPS+[FRAME_CAPABILITY])
ORIGIN,ENV,ISSUER=fixture.ORIGIN,fixture.ENV,fixture.ISSUER


class FrameRecipeTests(unittest.TestCase):
    # Reuse setup helpers, not earlier test cases.
    close=fixture.EditableRecipeTests.close
    login=fixture.EditableRecipeTests.login
    http=fixture.EditableRecipeTests.http
    post=fixture.EditableRecipeTests.post
    pair=fixture.EditableRecipeTests.pair
    register=fixture.EditableRecipeTests.register
    job=fixture.EditableRecipeTests.job

    def build(self, frame=True):
        return build_core(self.config,enable_companion=True,enable_channel=True,
            pairing_environment=ENV,enable_lifecycle=True,enable_frame_recipes=frame)

    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root=Path(tmp.name)
        settings=OIDCSettings(ISSUER,ISSUER+"/auth",ISSUER+"/token",ISSUER+"/jwks",
            "synthetic-client",root/"unused",ORIGIN)
        self.config=Config(sqlite_path=root/"core.db",oidc=settings)
        self.core=self.build()
        self.auth=AuthenticationService(self.core.identity,fixture.SyntheticProvider())
        self.browser=create_authenticated_server(0,ORIGIN,self.core,self.auth)
        thread=threading.Thread(target=self.browser.serve_forever,daemon=True)
        thread.start()
        self.addCleanup(self.close,thread)
        self.a,self.b=self.login("a"),self.login("b")
        self.project=self.core.projects.create_project(self.a[1],"frame").id
        self.foreign=self.core.projects.create_project(self.b[1],"foreign").id
        self.scope=self.pair(A,self.a,self.project)
        self.other=self.pair(B,self.b,self.foreign)
        self.media=[self.register(A,kind,i) for i,kind in enumerate(("video","video","audio"))]
        self.foreign_camera=self.register(B,"video",3)["representation_id"]

    def device(self,cert,op,*,frame=False,core=None,nonce=None,**body):
        core=self.core if core is None else core
        caps=FRAME_CAPS if frame else CAPS
        return core.channel.dispatch(cert,op,{"nonce":nonce or str(uuid4()),"protocol":1,
            "capabilities":caps,"issued_at":int(time.time()),**body})

    def hello(self,frame=True,*,cert=A,core=None,nonce=None):
        core=self.core if core is None else core
        caps=FRAME_CAPS if frame else CAPS
        return core.channel.dispatch(cert,"hello",{"nonce":nonce or str(uuid4()),
            "protocol_min":1,"protocol_max":1,"capabilities":caps,"issued_at":int(time.time())})

    def legacy(self,expected=None,status=200):
        return self.post("save-recipe",{"project_id":self.project,"expected_revision":expected,
            "master":self.media[2]["representation_id"],"shots":[{"representation_id":self.media[0]["representation_id"],
            "start_ms":0,"end_ms":1000}],"consent":True},status=status)

    def frame_shots(self):
        a,b,_=(m["representation_id"] for m in self.media)
        return [{"representation_id":a,"song_start_frame":0,"source_start_frame":5,"frame_count":61},
                {"representation_id":b,"song_start_frame":61,"source_start_frame":9,"frame_count":1},
                {"representation_id":a,"song_start_frame":62,"source_start_frame":70,"frame_count":58}]

    def save_frame(self,expected,shots=None,status=200):
        return self.post("save-frame-recipe",{"project_id":self.project,"expected_revision":expected,
            "master":self.media[2]["representation_id"],"shots":self.frame_shots() if shots is None else shots,
            "consent":True},status=status)

    def claim(self,recipe,key):
        job=self.job(recipe,key)
        return self.post("claim",{"job_id":job["id"],"consent":True})

    def assign(self,ref,key,status=200):
        return self.post("assign",{"device_id":self.scope["device"],"ref":ref,"request_id":key,
            "consent":True},status=status)

    def manifest(self,ref,env):
        return {"schema":2,"job_id":ref["job_id"],"task_id":ref["task_id"],"attempt_id":ref["id"],
            "generation":ref["generation"],"recipe_revision_id":env["snapshot"]["recipe_revision_id"],
            "snapshot_sha256":env["snapshot_sha256"],"candidate":{"sha256":sha256(b"metadata-only").hexdigest(),
            "size_bytes":13,"engine_version":env["snapshot"]["stage_semantics"]["engine_version"],
            "engine_revision":env["snapshot"]["stage_semantics"]["engine_revision"]},
            "stage_semantics":env["snapshot"]["stage_semantics"]}

    def test_exact_persisted_r2_and_legacy_snapshot_bytes(self):
        first=self.legacy()
        old_job=self.job(first,"old-frozen")
        with sqlite3.connect(self.config.sqlite_path) as db:
            prior=db.execute("SELECT shots_json,profile_json FROM recipe_revisions WHERE id=?",(first["id"],)).fetchone()
            old_snap=db.execute("SELECT document FROM export_snapshots WHERE task_id=?",(old_job["task_id"],)).fetchone()[0]
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0],9)
        self.assertNotIn("schema",first)
        second=self.save_frame(first["id"])
        self.assertEqual(second["schema"],2)
        self.assertEqual((second["revision"],second["parent_id"]),(2,first["id"]))
        self.assertEqual(self.http("/api/recipes/"+first["id"]),first)
        self.assertEqual(self.http("/api/recipes/"+second["id"]),second)
        self.assertEqual(self.http("/api/projects/"+self.project+"/recipe"),second)
        self.http("/api/recipes/"+second["id"],who=self.b,status=404)
        self.save_frame(first["id"],status=409)
        self.legacy(second["id"],status=409)
        self.job(first,"new-old",status=409)
        self.assertEqual(self.job(first,"old-frozen"),old_job)
        reopened=self.build()
        self.assertEqual(json.loads(json.dumps(asdict(reopened.media.get_recipe(self.a[1],second["id"])))),second)
        with sqlite3.connect(self.config.sqlite_path) as db:
            self.assertEqual(db.execute("SELECT shots_json,profile_json FROM recipe_revisions WHERE id=?",(first["id"],)).fetchone(),prior)
            self.assertEqual(db.execute("SELECT document FROM export_snapshots WHERE task_id=?",(old_job["task_id"],)).fetchone()[0],old_snap)
            payload=json.loads(db.execute("SELECT shots_json FROM recipe_revisions WHERE id=?",(second["id"],)).fetchone()[0])
            self.assertEqual(payload,{"schema":2,"shots":second["shots"]})
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0],9)
        # Exact old job remains executable with legacy caps after new revision.
        ref=self.post("claim",{"job_id":old_job["id"],"consent":True})
        self.assign(ref,"old-frozen")
        env=self.device(A,"discover")["assignments"][0]["envelope"]
        self.assertEqual(canonical_json(env["snapshot"]),old_snap)
        self.assertEqual(env["snapshot"]["schema"],1)
        self.assertEqual(env["snapshot"]["stage_semantics"],stage_semantics())
        print("FRAME_R2_REOPEN=PASS SCHEMA1_BYTES=UNCHANGED LEGACY_JOB=PASS",flush=True)

    def test_reject_frame_gaps_types_foreign_and_opt_out(self):
        first=self.legacy()
        for change in ({"song_start_frame":62},{"source_start_frame":-1},{"frame_count":0},
                       {"frame_count":True},{"frame_count":1.5},{"source_start_frame":1800},
                       {"playback_speed":1},{"start_ms":2033}):
            s=self.frame_shots()
            s[1].update(change)
            self.save_frame(first["id"],s,status=400)
        s=self.frame_shots()
        s[1]["representation_id"]=self.foreign_camera
        self.save_frame(first["id"],s,status=404)
        self.assertEqual(self.http("/api/projects/"+self.project+"/recipe"),first)
        disabled=self.build(False)
        self.assertNotIn(FRAME_CAPABILITY,self.hello(core=disabled)["capabilities"])
        with self.assertRaises(ValueError):
            disabled.media.save_recipe(self.a[1],self.project,first["id"],self.media[2]["representation_id"],
                tuple(FrameShot(**s) for s in self.frame_shots()))
        print("FRAME_BAD_TYPES_GAPS_FOREIGN_DISABLED=DENIED",flush=True)

    def test_readiness_and_per_request_caps_then_exact_receipt(self):
        first=self.legacy()
        second=self.save_frame(first["id"])
        ref=self.claim(second,"frame-current")
        self.assign(ref,"frame-current",403)
        self.hello(cert=B)
        self.assign(ref,"frame-current",403)
        n=str(uuid4())
        self.assertIn(FRAME_CAPABILITY,self.hello(nonce=n)["capabilities"])
        with self.assertRaises(ChannelReplay):
            self.hello(nonce=n)
        self.hello(False)
        self.assign(ref,"frame-current",403)
        self.hello()
        with patch("montara_core.adapters.sqlite_channel.time.monotonic",return_value=time.monotonic()+121):
            self.assign(ref,"frame-current",403)
        self.hello()
        restarted=self.build()
        # Capability readiness is NOT restored from persisted DB state.
        with self.assertRaises(ChannelDenied):
            restarted.pairing.browser_request(self.auth.session(self.a[0]),"assign",
                {"device_id":self.scope["device"],"ref":ref,"request_id":"frame-current","consent":True})
        self.assign(ref,"frame-current")
        with self.assertRaises(ChannelDenied):
            self.device(A,"discover")
        with self.assertRaises(ChannelDenied):
            self.device(A,"status",ref=ref)
        with self.assertRaises(ChannelDenied):
            self.device(A,"issue-execution",ref=ref,request_id="frame-current")
        rows=self.device(A,"discover",frame=True)["assignments"]
        self.assertEqual(len(rows),1)
        env=rows[0]["envelope"]
        self.assertEqual(env["capability"],FRAME_CAPABILITY)
        self.assertEqual(env["profile"],FRAME_PROFILE)
        snap=env["snapshot"]
        self.assertEqual(snap["schema"],2)
        self.assertEqual(snap["recipe_revision_id"],second["id"])
        self.assertEqual(snap["shots"],self.frame_shots())
        self.assertEqual(snap["stage_semantics"],stage_semantics(2))
        self.assertEqual(env["snapshot_sha256"],snapshot_digest(snap))
        self.assertEqual(self.device(B,"discover",frame=True)["assignments"],[])
        grant=self.device(A,"issue-execution",frame=True,ref=ref,request_id="frame-current")
        self.assertEqual(grant["envelope"],env)
        digest=envelope_digest(env)
        with self.assertRaises(ChannelDenied):
            self.device(A,"authorize-execution",ref=ref,grant=grant["grant"],envelope_sha256=digest)
        self.assertEqual(self.device(A,"authorize-execution",frame=True,ref=ref,grant=grant["grant"],envelope_sha256=digest),env)
        manifest=self.manifest(ref,env)
        location=str(uuid4())
        with self.assertRaises(ChannelDenied):
            self.device(A,"commit",ref=ref,grant=grant["grant"],envelope_sha256=digest,
                candidate_manifest=manifest,location_id=location)
        # Metadata-only synthetic commit, no audiovisual candidate exists.
        receipt=self.device(A,"commit",frame=True,ref=ref,grant=grant["grant"],envelope_sha256=digest,
            candidate_manifest=manifest,location_id=location)
        self.assertEqual(receipt["schema"],1)
        self.assertEqual(receipt["snapshot_sha256"],env["snapshot_sha256"])
        self.assertEqual(receipt["stage_semantics"],stage_semantics(2))
        with self.assertRaises(ChannelDenied):
            self.device(A,"issue-receipt",ref=ref,request_id="frame-current")
        read=self.device(A,"issue-receipt",frame=True,ref=ref,request_id="frame-current")["grant"]
        with self.assertRaises(ChannelDenied):
            self.device(A,"read-receipt",ref=ref,grant=read)
        self.assertEqual(self.device(A,"read-receipt",frame=True,ref=ref,grant=read),receipt)
        self.assertEqual(self.device(A,"discover",frame=True)["assignments"],[])
        self.post("revoke",{"device_id":self.scope["device"],"consent":True})
        with self.assertRaises(ChannelDenied):
            self.device(A,"read-receipt",frame=True,ref=ref,grant=read)
        print("FRAME_CAP_FRESH=PASS OLD_CLIENT_DENIED=PASS RECEIPT_EXACT=PASS REVOKED=DENIED AV=0",flush=True)

    def test_snapshot_tampering_refused_before_assign(self):
        second=self.save_frame(None)
        ref=self.claim(second,"frame-tamper")
        self.hello()
        # Deliberate corruption of an isolated fixture DB only.
        with sqlite3.connect(self.config.sqlite_path) as db:
            raw=db.execute("SELECT document FROM export_snapshots WHERE task_id=?",(ref["task_id"],)).fetchone()[0]
            doc=json.loads(raw)
            doc["shots"][1]["source_start_frame"]+=1
            db.execute("UPDATE export_snapshots SET document=? WHERE task_id=?",(canonical_json(doc),ref["task_id"]))
        self.assign(ref,"frame-tamper",409)
        with sqlite3.connect(self.config.sqlite_path) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM channel_assignments").fetchone()[0],0)
        print("FRAME_TAMPER=DENIED",flush=True)


if __name__=="__main__":
    unittest.main(verbosity=2)
