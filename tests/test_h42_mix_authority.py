"""Only new MIX authority, using real Core/SQLite/owner HTTP.
IdP and TLS-authenticated fingerprint boundary are fixture doubles;
the declared WAV/MP4 metadata is not media. No previous gate or DSP rerun.
"""
from dataclasses import asdict
from hashlib import sha256
import copy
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
from montara_core.application.ports import StorageError
from montara_core.bootstrap.config import Config
from montara_core.bootstrap.core import build_core
from montara_core.domain.channel import ChannelDenied, ChannelReplay
from montara_core.domain.companion import FRAME_CAPABILITY,envelope_digest
from montara_core.domain.execution import canonical_json,snapshot_digest
from montara_core.domain.jobs import AttemptRef,TransitionError
from montara_core.domain.mix import MIX_CAPABILITY,MIX_PROFILE
from montara_core.domain.projects import InvalidValue

A,B=fixture.A,fixture.B
CAPS=fixture.CAPS
MIX_CAPS=sorted(CAPS+[MIX_CAPABILITY])
FRAME_CAPS=sorted(CAPS+[FRAME_CAPABILITY])
BOTH=sorted(MIX_CAPS+[FRAME_CAPABILITY])
ORIGIN,ISSUER=fixture.ORIGIN,fixture.ISSUER
ENV="h42-lab"


class MixAuthorityTests(unittest.TestCase):
    close=fixture.EditableRecipeTests.close
    login=fixture.EditableRecipeTests.login
    http=fixture.EditableRecipeTests.http
    post=fixture.EditableRecipeTests.post
    pair=fixture.EditableRecipeTests.pair
    register=fixture.EditableRecipeTests.register

    def build(self,config=None,*,mix=True,issuer=None):
        return build_core(self.config if config is None else config,enable_companion=True,enable_channel=True,
            pairing_environment=ENV,enable_lifecycle=True,enable_frame_recipes=True,enable_mix=mix,
            certificate_issuer=issuer)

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
        self.project=self.core.projects.create_project(self.a[1],"mix").id
        self.foreign=self.core.projects.create_project(self.b[1],"foreign").id
        self.scope=self.pair(A,self.a,self.project)
        self.other=self.pair(B,self.b,self.foreign)
        self.media=[self.register(A,kind,i) for i,kind in enumerate(("video","video","audio","audio"))]
        self.foreign_track=self.register(B,"audio",5)["representation_id"]

    def device(self,cert,op,*,caps=MIX_CAPS,core=None,nonce=None,**body):
        core=self.core if core is None else core
        return core.channel.dispatch(cert,op,{"nonce":nonce or str(uuid4()),"protocol":1,
            "capabilities":caps,"issued_at":int(time.time()),**body})

    def hello(self,*,caps=MIX_CAPS,cert=A,core=None,nonce=None):
        core=self.core if core is None else core
        return core.channel.dispatch(cert,"hello",{"nonce":nonce or str(uuid4()),"protocol_min":1,
            "protocol_max":1,"capabilities":caps,"issued_at":int(time.time())})

    def body(self,parent=None,mute=False):
        return {"project_id":self.project,"expected_revision":parent,"device_id":self.scope["device"],
            "song_start_sample":4800,"sample_count":288000,
            "tracks":[{"representation_id":self.media[3]["representation_id"],"role":"keys","offset_samples":-48,
                       "fader_db":-3.5,"mute":mute},
                      {"representation_id":self.media[2]["representation_id"],"role":"bass","offset_samples":96,
                       "fader_db":1.0,"mute":False}],"consent":True}

    def save(self,parent=None,mute=False,status=200,body=None):
        return self.post("save-mix-recipe",self.body(parent,mute) if body is None else body,status=status)

    def get(self,revision,*,who=None,status=200):
        return self.post("get-mix-recipe",{"project_id":self.project,"mix_revision_id":revision,"consent":True},who=who,status=status)

    def create(self,r,key,status=200):
        return self.post("create-mix-job",{"project_id":self.project,"key":key,"mix_revision_id":r["id"],"consent":True},status=status)

    def claim(self,job):
        return self.post("claim",{"job_id":job["id"],"consent":True})

    def assign(self,ref,key,status=200):
        return self.post("assign",{"device_id":self.scope["device"],"ref":ref,"request_id":key,"consent":True},status=status)

    def start(self,r,key):
        self.hello()
        job=self.create(r,key)
        self.assertEqual(self.create(r,key),job)
        ref=self.claim(job)
        self.assign(ref,key)
        env=self.device(A,"discover")["assignments"][0]["envelope"]
        self.assertEqual(env["scope"]["operation"],"mix")
        self.assertEqual(env["snapshot"],r["plan"])
        self.assertEqual(env["snapshot_sha256"],r["mix_plan_sha256"])
        self.assertEqual(env["capability"],MIX_CAPABILITY)
        self.assertEqual(env["profile"],MIX_PROFILE)
        self.assertEqual([x["representation_id"] for x in env["sources"]],sorted(m["representation_id"] for m in self.media[2:]))
        self.assertTrue(all(x["role"]=="original" and x["kind"]=="audio" for x in env["sources"]))
        grant=self.device(A,"issue-execution",ref=ref,request_id=key)
        self.assertEqual(grant["envelope"],env)
        self.assertEqual(self.device(A,"authorize-execution",ref=ref,grant=grant["grant"],envelope_sha256=envelope_digest(env)),env)
        return job,ref,env,grant["grant"]

    def manifest(self,r,*,floating=False):
        plan=r["plan"]
        width=4 if floating else 3
        return {"schema":1,"profile":plan["profile"],"mix_revision_id":r["id"],"mix_plan_sha256":r["mix_plan_sha256"],
            "mixer_revision":plan["mixer_revision"],"wrapper_revision":plan["wrapper_revision"],
            "master":{"sha256":sha256(("METADATA ONLY"+r["id"]).encode()).hexdigest(),"size_bytes":plan["sample_count"]*2*width+44,
                      "sample_rate":48000,"channels":2,"frames":plan["sample_count"],"sample_width":width,
                      "codec":"pcm_f32le" if floating else "pcm_s24le"},
            "meter":{"integrated_lufs":-15.0,"true_peak_dbfs":-3.2,"target_lufs":-15.0,"ceiling_dbfs":-1.0},
            "applied_controls_sha256":"e"*64}

    def finish(self,r,key,*,floating=False):
        job,ref,env,grant=self.start(r,key)
        manifest=self.manifest(r,floating=floating)
        loc=str(uuid4())
        body={"ref":ref,"grant":grant,"envelope_sha256":envelope_digest(env),"candidate_manifest":manifest,"location_id":loc}
        with self.assertRaises(ChannelDenied):
            self.device(A,"commit",caps=FRAME_CAPS,**body)
        for change in ({"mix_plan_sha256":"0"*64},{"mix_revision_id":str(uuid4())},{"wrapper_revision":"1"*40}):
            with self.assertRaises(InvalidValue):
                self.device(A,"commit",**{**body,"candidate_manifest":{**manifest,**change}})
        altered=copy.deepcopy(manifest)
        altered["master"]["frames"]-=1
        with self.assertRaises(InvalidValue):
            self.device(A,"commit",**{**body,"candidate_manifest":altered})
        self.assertIsNone(self.get(r["id"])["binding"])
        receipt=self.device(A,"commit",**body)
        self.assertEqual(self.device(A,"commit",**body),receipt)
        with self.assertRaises(TransitionError):
            self.device(A,"commit",**{**body,"location_id":str(uuid4())})
        with self.assertRaises(TransitionError):
            self.device(A,"authorize-execution",ref=ref,grant=grant,envelope_sha256=envelope_digest(env))
        token=self.device(A,"issue-receipt",ref=ref,request_id=key)["grant"]
        self.assertEqual(self.device(A,"read-receipt",ref=ref,grant=token),receipt)
        self.assertEqual(receipt["envelope_sha256"],envelope_digest(env))
        self.assertEqual(receipt["binding"],self.get(r["id"])["binding"])
        self.assertEqual(self.device(A,"read-mix-binding",mix_revision_id=r["id"]),
            {"scope":self.scope,"binding":receipt["binding"],"manifest":manifest})
        self.assertEqual(self.device(A,"discover")["assignments"],[])
        return receipt,manifest

    def frames(self,master,parent=None,*,count=180,status=200):
        shots=[{"representation_id":self.media[0]["representation_id"],"song_start_frame":0,"source_start_frame":5,"frame_count":61},
               {"representation_id":self.media[1]["representation_id"],"song_start_frame":61,"source_start_frame":9,"frame_count":count-61}]
        return self.post("save-frame-recipe",{"project_id":self.project,"expected_revision":parent,"master":master,"shots":shots,"consent":True},status=status)

    def test_mix_revision_commit_then_derived_preview_and_export(self):
        r1=self.save()
        self.assertEqual(r1["mix_plan_sha256"],snapshot_digest(r1["plan"]))
        self.assertIsNone(r1["binding"])
        self.frames(self.media[2]["representation_id"],status=409)
        receipt1,m1=self.finish(r1,"mix-one")
        b1=receipt1["binding"]
        v1=self.frames(b1["representation_id"])
        p1=self.device(A,"read-preview",recipe_revision_id=v1["id"])
        r2=self.save(r1["id"],True)
        self.assertEqual((r2["revision"],r2["parent_id"]),(2,r1["id"]))
        self.assertEqual(self.get(r1["id"])["binding"],b1)
        self.save(r1["id"],status=409)
        self.frames(b1["representation_id"],v1["id"],status=409)
        receipt2,m2=self.finish(r2,"mix-two",floating=True)
        b2=receipt2["binding"]
        self.assertNotEqual(b1["representation_id"],b2["representation_id"])
        self.frames(b2["representation_id"],v1["id"],count=181,status=400)
        v2=self.frames(b2["representation_id"],v1["id"])
        p2=self.device(A,"read-preview",recipe_revision_id=v2["id"])
        self.assertEqual(self.device(A,"read-preview",recipe_revision_id=v1["id"]),p1)
        self.assertEqual(self.http("/api/recipes/"+v1["id"]),v1)
        self.assertEqual(p2["snapshot_sha256"],snapshot_digest(p2["snapshot"]))
        derived=[s for s in p2["sources"] if s["role"]=="derived-master"]
        self.assertEqual(len(derived),1)
        self.assertEqual(derived[0]["mix_binding"],b2)
        self.assertEqual(derived[0]["catalog_location_ids"],[receipt2["location"]["id"]])
        self.assertEqual(self.device(A,"read-mix-binding",core=self.build(),mix_revision_id=r2["id"])["binding"],b2)
        self.get(r2["id"],who=self.b,status=404)
        with self.assertRaises(ChannelDenied):
            self.device(B,"read-mix-binding",mix_revision_id=r2["id"])
        with self.assertRaises(ChannelDenied):
            self.device(B,"read-preview",recipe_revision_id=v2["id"])
        self.hello(caps=FRAME_CAPS)
        job=self.post("create-job",{"project_id":self.project,"key":"export-exact","recipe_id":v2["id"],"consent":True})
        ref=self.claim(job)
        self.assign(ref,"export-exact",403)
        self.hello(caps=BOTH)
        self.assign(ref,"export-exact")
        for caps in (FRAME_CAPS,MIX_CAPS,CAPS):
            with self.assertRaises(ChannelDenied):
                self.device(A,"discover",caps=caps)
        env=self.device(A,"discover",caps=BOTH)["assignments"][0]["envelope"]
        self.assertEqual(env["scope"]["operation"],"export")
        self.assertEqual(env["snapshot"],p2["snapshot"])
        self.assertEqual(env["sources"],p2["sources"])
        self.assertEqual(env["snapshot_sha256"],p2["snapshot_sha256"])
        with sqlite3.connect(self.config.sqlite_path) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0],11)
            self.assertEqual(db.execute("SELECT count(*) FROM mix_revisions").fetchone()[0],2)
            self.assertEqual(db.execute("SELECT count(*) FROM mix_tasks WHERE representation_id IS NOT NULL").fetchone()[0],2)
            self.assertEqual(db.execute("SELECT count(*) FROM lifecycle_originals WHERE representation_id IN (?,?)",(b1["representation_id"],b2["representation_id"])).fetchone()[0],0)
            self.assertEqual(db.execute("SELECT count(*) FROM jobs WHERE state='running'").fetchone()[0],1)
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(),[])
        print("MIX_R1_R2_BINDING_RECEIPT=PASS PREVIEW_EXPORT_SAME_MASTER=PASS FLOAT_DECLARED=PASS AV=0",flush=True)

    def test_wrong_owner_plan_capability_cancel_and_no_reexecution(self):
        for mut in ("foreign","duplicate","extra","offset","gain","bool","window"):
            body=self.body()
            if mut=="foreign":body["tracks"][0]["representation_id"]=self.foreign_track
            elif mut=="duplicate":body["tracks"][0]["representation_id"]=body["tracks"][1]["representation_id"]
            elif mut=="extra":body["tracks"][0]["sha256"]="a"*64
            elif mut=="offset":body["tracks"][0]["offset_samples"]=1
            elif mut=="gain":body["tracks"][0]["fader_db"]=100
            elif mut=="bool":body["tracks"][0]["fader_db"]=True
            elif mut=="window":body["sample_count"]=288001
            self.save(body=body,status=403 if mut=="foreign" else 400)
        self.assertIsNone(self.get(None))
        r=self.save()
        self.create(r,"mix-cancel",403)
        self.hello(cert=B)
        self.create(r,"mix-cancel",403)
        self.hello()
        restarted=self.build()
        with self.assertRaises(ChannelDenied):
            restarted.pairing.browser_request(self.auth.session(self.a[0]),"create-mix-job",
                {"project_id":self.project,"key":"mix-cancel","mix_revision_id":r["id"],"consent":True})
        self.hello(caps=CAPS)
        self.create(r,"mix-cancel",403)
        self.hello()
        job=self.create(r,"mix-cancel")
        self.save(r["id"],status=409)
        self.create(r,"duplicate",409)
        ref=self.claim(job)
        self.assign(ref,"wrong-key",403)
        self.assign(ref,"mix-cancel")
        env=self.device(A,"discover")["assignments"][0]["envelope"]
        grant=self.device(A,"issue-execution",ref=ref,request_id="mix-cancel")["grant"]
        self.core.jobs.cancel(self.a[1],job["id"],ref["generation"],ref["id"])
        with self.assertRaises(TransitionError):
            self.device(A,"commit",ref=ref,grant=grant,envelope_sha256=envelope_digest(env),
                        candidate_manifest=self.manifest(r),location_id=str(uuid4()))
        with self.assertRaises(ChannelDenied):
            self.device(A,"read-mix-binding",mix_revision_id=r["id"])
        self.assertIsNone(self.get(r["id"])["binding"])
        self.assertEqual(self.device(A,"status",ref=ref)["state"],"cancelled")
        with self.assertRaises(ChannelDenied):
            self.device(A,"status",caps=CAPS,ref=ref)
        self.post("revoke",{"device_id":self.scope["device"],"consent":True})
        with self.assertRaises(ChannelDenied):
            self.device(A,"status",ref=ref)
        self.save(r["id"],status=403)
        print("MIX_WRONG_PLAN_CAP_SCOPE_CANCEL_REVOKE=DENIED NO_DERIVATION=PASS",flush=True)

    def test_fresh_schema_isolated_no_migration_or_downgrade(self):
        with self.assertRaises(StorageError):
            self.build(mix=False)
        old=Config(sqlite_path=self.config.sqlite_path.parent/"old.db",oidc=self.config.oidc)
        self.build(old,mix=False)
        with sqlite3.connect(old.sqlite_path) as db:
            before=db.execute("SELECT sql FROM sqlite_schema ORDER BY name").fetchall()
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0],9)
        with self.assertRaises(StorageError):
            self.build(old,mix=True)
        with sqlite3.connect(old.sqlite_path) as db:
            self.assertEqual(db.execute("SELECT sql FROM sqlite_schema ORDER BY name").fetchall(),before)
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0],9)
        class IssuerShape:
            def inspect(self,*args):raise AssertionError("not issued")
            def issue(self,*args):raise AssertionError("not issued")
        new=Config(sqlite_path=self.config.sqlite_path.parent/"new.db",oidc=self.config.oidc)
        self.build(new,issuer=IssuerShape())
        self.build(new,issuer=IssuerShape())
        with sqlite3.connect(new.sqlite_path) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0],12)
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(),[])
        with self.assertRaises(StorageError):
            self.build(new)
        print("MIX_FRESH_SCHEMA11_12=PASS LEGACY_NO_MIGRATION=PASS",flush=True)


if __name__=="__main__":
    unittest.main(verbosity=2)
