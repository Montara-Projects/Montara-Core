"""#110: metadata-only contract tests, no media processing/packaging/TLS claims."""
import copy
from hashlib import sha256
from pathlib import Path
import secrets
import sqlite3
import tempfile
import time
import unittest
from uuid import uuid4

from montara_core.application.identity import OIDCSettings, Session
from montara_core.application.network_admission import NetworkAdmission
from montara_core.bootstrap.config import Config
from montara_core.bootstrap.core import build_core
from montara_core.domain.channel import CAPABILITIES,LIFECYCLE,ChannelDenied
from montara_core.domain.companion import (
    FRAME_CAPABILITY, FRAME_PROFILE, MAX_CANDIDATE_BYTES, SONG_CAPABILITY,
    SONG_FRAME_PROFILE, SONG_MAX_CANDIDATE_BYTES, envelope_digest)
from montara_core.domain.mix import MIX_CAPABILITY,MIX_PROFILE,MAX_MIX_BYTES,SONG_PROFILE,SONG_MAX_MIX_BYTES,window
from montara_core.domain.projects import InvalidValue
from montara_core.domain.jobs import TransitionError
from montara_core.adapters.sqlite_publication import SQLitePublicationStore

ORIGIN="https://owner.test"
ENV="h43-physical"
ISSUER="https://issuer.test"
LEGACY=sorted(CAPABILITIES|{LIFECYCLE,MIX_CAPABILITY,FRAME_CAPABILITY})
SONG=sorted(set(LEGACY)|{SONG_CAPABILITY})
MIB=1024**2
GIB=1024**3


class FixtureIssuer:
    """Trusted port double: tests requested expiry and registry, not X.509."""
    def __init__(self):
        self.leaves={}
        self.requests=[]
    def inspect(self,csr):
        return sha256(csr.encode("ascii")).hexdigest()
    def issue(self,csr,*,now,expires_at):
        self.requests.append(expires_at-now)
        fp=sha256(("leaf"+csr).encode("ascii")).hexdigest()
        pem="fixture "+fp
        self.leaves[pem]=(fp,now-60,expires_at)
        return {"certificate":pem,"certificate_sha256":fp,"spki_sha256":self.inspect(csr),"expires_at":expires_at}


class Transport:
    """IPC boundary double. No claim of kernel enforcement."""
    def __init__(self):
        self.events=[]
    def call(self,op,event,*,deadline):
        self.events.append((op,copy.deepcopy(event)))


class FullSongTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root=Path(tmp.name)
        self.path=root/"core.db"
        settings=OIDCSettings(ISSUER,ISSUER+"/auth",ISSUER+"/token",ISSUER+"/jwks",
            "fixture",root/"unused",ORIGIN)
        self.config=Config(sqlite_path=self.path,oidc=settings)
        self.issuer=FixtureIssuer()
        self.core=self.build()
        self.owner=self.core.identity.resolve_identity(ISSUER,"owner")
        self.session=Session(self.owner,time.monotonic()+3600,secrets.token_urlsafe(32))
        self.project=self.core.projects.create_project(self.owner,"fixture").id
        self.cert,self.scope,self.approved=self.link()
        self.other=self.core.identity.resolve_identity(ISSUER,"other")
        self.other_session=Session(self.other,time.monotonic()+3600,secrets.token_urlsafe(32))
        self.foreign=self.core.projects.create_project(self.other,"other").id

    def build(self,scopes=(),ttl=86400):
        return build_core(self.config,enable_companion=True,enable_channel=True,
            enable_lifecycle=True,enable_frame_recipes=True,enable_mix=True,
            certificate_issuer=self.issuer,pairing_environment=ENV,
            song_scopes=scopes,credential_ttl=ttl)

    def post(self,operation,body):
        return self.core.pairing.browser_request(self.session,operation,body)

    def link(self,rotate=None):
        inv=self.post("invite",{"project_id":self.project,"rotate_device_id":rotate,"consent":True})
        csr="fixture-csr-"+str(uuid4())
        confirmation=secrets.token_urlsafe(32)
        approved=self.post("invite-approve",{"invitation":inv["invitation"],"csr":csr,
            "csr_sha256":sha256(csr.encode()).hexdigest(),
            "confirmation_sha256":sha256(confirmation.encode()).hexdigest(),"consent":True})
        fp=approved["certificate_sha256"]
        result=self.core.channel.dispatch(fp,"pair-confirm",{"nonce":str(uuid4()),
            "code":inv["invitation"],"confirmation":confirmation})
        self.assertEqual(result["scope"],inv["scope"])
        return fp,inv["scope"],approved

    def message(self,op,caps=SONG,**body):
        return {"nonce":str(uuid4()),"issued_at":int(time.time()),"capabilities":caps,
                **({"protocol_min":1,"protocol_max":1} if op=="hello" else {"protocol":1}),**body}
    def device(self,op,caps=SONG,**body):
        return self.core.channel.dispatch(self.cert,op,self.message(op,caps,**body))

    def original(self,kind,size,caps=SONG,selection=None):
        return self.device("register-original",caps,selection_id=selection or str(uuid4()),
            kind=kind,role="original",sha256="a"*64,size_bytes=size,consent=True)

    def promote(self,historical):
        self.core=self.build(((self.owner,self.project,self.scope["device"],historical),),604800)

    def save_mix(self,tracks,parent=None,*,song=True):
        return self.post("save-mix-recipe",{"project_id":self.project,"expected_revision":parent,
            "device_id":self.scope["device"],"song_start_sample":1 if song else 0,
            "sample_count":37440000 if song else 288000,
            "tracks":[{"representation_id":t["representation_id"],"role":r,
                       "offset_samples":1 if song else 0,"fader_db":0,"mute":False}
                      for t,r in zip(tracks,("bass","keys"))],"consent":True})

    def start(self,revision,*,mix,caps):
        key="h42-"+str(uuid4())
        self.device("hello",caps)
        job=self.post("create-mix-job" if mix else "create-job",
            {"project_id":self.project,"key":key,
             ("mix_revision_id" if mix else "recipe_id"):revision["id"],"consent":True})
        ref=self.post("claim",{"job_id":job["id"],"consent":True})
        self.post("assign",{"device_id":self.scope["device"],"ref":ref,"request_id":key,"consent":True})
        grant=self.device("issue-execution",caps,ref=ref,request_id=key)
        env=grant["envelope"]
        self.assertEqual(self.device("authorize-execution",caps,ref=ref,grant=grant["grant"],
            envelope_sha256=envelope_digest(env)),env)
        return ref,key,grant

    def finish_mix(self,revision,caps):
        ref,key,grant=self.start(revision,mix=True,caps=caps)
        p=revision["plan"]
        manifest={"schema":1,"profile":p["profile"],"mix_revision_id":revision["id"],
            "mix_plan_sha256":revision["mix_plan_sha256"],"mixer_revision":p["mixer_revision"],
            "wrapper_revision":p["wrapper_revision"],"master":{"sha256":"b"*64,
            "size_bytes":p["sample_count"]*8+44,"sample_rate":48000,"channels":2,
            "frames":p["sample_count"],"sample_width":4,"codec":"pcm_f32le"},
            "meter":{"integrated_lufs":-15,"true_peak_dbfs":-2,"target_lufs":-15,"ceiling_dbfs":-1},
            "applied_controls_sha256":"c"*64}
        receipt=self.device("commit",caps,ref=ref,grant=grant["grant"],
            envelope_sha256=envelope_digest(grant["envelope"]),candidate_manifest=manifest,location_id=str(uuid4()))
        return ref,key,grant["envelope"],receipt

    def read_receipt(self,ref,key,caps):
        grant=self.device("issue-receipt",caps,ref=ref,request_id=key)["grant"]
        return self.device("read-receipt",caps,ref=ref,grant=grant)

    def test_full_song_preserves_legacy_and_limits(self):
        self.assertEqual(self.issuer.requests,[86400])
        historical=[self.original(k,1000,LEGACY) for k in ("video","video","audio","audio")]
        old=self.save_mix(historical[2:],song=False)
        old_ref,old_key,old_env,old_receipt=self.finish_mix(old,LEGACY)
        self.assertEqual(old_env["max_candidate_bytes"],MAX_MIX_BYTES)
        self.promote(4000)
        self.assertEqual(self.read_receipt(old_ref,old_key,LEGACY),old_receipt)
        self.assertEqual(self.post("get-mix-recipe",{"project_id":self.project,"mix_revision_id":old["id"],"consent":True})["plan"],old["plan"])
        self.assertEqual(self.device("hello")["capabilities"],SONG)
        sel=str(uuid4())
        video=self.original("video",2*GIB,selection=sel)
        self.assertEqual(self.original("video",2*GIB,selection=sel),video)
        with self.assertRaises(TransitionError):
            self.original("video",2*GIB+1,selection=sel)
        second=self.original("video",2*GIB)
        third_id=str(uuid4())
        third=self.original("audio",240*MIB,selection=third_id)
        # Model lost ACK for the third selected original: exact replay, no extra slot.
        self.assertEqual(self.original("audio",240*MIB,selection=third_id),third)
        own=[video,second,third,self.original("audio",240*MIB)]
        with self.assertRaises(TransitionError):
            self.original("audio",1)
        with self.assertRaises(InvalidValue):
            self.original("audio",2**32)
        new=self.save_mix(own[2:],old["id"])
        self.assertEqual(new["plan"]["profile"],SONG_PROFILE)
        self.assertEqual(new["plan"]["sample_count"],37440000)
        with self.assertRaises(InvalidValue):
            window(1,37440000)
        self.device("hello",LEGACY)
        with self.assertRaises(ChannelDenied):
            self.post("create-mix-job",{"project_id":self.project,"key":"denied","mix_revision_id":new["id"],"consent":True})
        ref,key,env,receipt=self.finish_mix(new,SONG)
        self.assertEqual(env["max_candidate_bytes"],SONG_MAX_MIX_BYTES)
        self.assertEqual(env["profile"],SONG_PROFILE)
        with self.assertRaises(ChannelDenied):
            self.read_receipt(ref,key,LEGACY)
        master=receipt["binding"]["representation_id"]
        # A long source endpoint beyond song length is legal; exact frames and
        # physical coverage remain Companion/Engine responsibilities.
        shots=[{"representation_id":own[i%2]["representation_id"],"song_start_frame":i*100,
                "source_start_frame":30000+i*100,"frame_count":100} for i in range(234)]
        body={"project_id":self.project,"expected_revision":None,"master":master,"shots":shots,"consent":True}
        recipe=self.post("save-frame-recipe",body)
        self.assertEqual(len(recipe["shots"]),234)
        oversized=[{"representation_id":own[i%2]["representation_id"],"song_start_frame":i*23,
                    "source_start_frame":30000+i*23,"frame_count":23 if i<999 else 423} for i in range(1000)]
        with self.assertRaises(InvalidValue):
            self.post("save-frame-recipe",{**body,"expected_revision":recipe["id"],"shots":oversized})
        self.assertEqual(self.core.media.get_latest_recipe(self.owner,self.project).id,recipe["id"])
        preview=self.device("read-preview",recipe_revision_id=recipe["id"])
        self.assertEqual(preview["snapshot"]["master_representation_id"],master)
        with self.assertRaises(ChannelDenied):
            self.device("read-preview",LEGACY,recipe_revision_id=recipe["id"])
        ref2,key2,grant=self.start(recipe,mix=False,caps=SONG)
        export=grant["envelope"]
        self.assertEqual(export["profile"],SONG_FRAME_PROFILE)
        self.assertEqual(export["max_candidate_bytes"],SONG_MAX_CANDIDATE_BYTES)
        self.assertEqual(export["snapshot"],preview["snapshot"])
        sem=export["snapshot"]["stage_semantics"]
        from montara_core.domain.jobs import AttemptRef
        def manifest(size):
            return SQLitePublicationStore._expected_metadata(AttemptRef(**ref2),export["snapshot"],"d"*64,size,sem["engine_version"],sem["engine_revision"])
        args={"ref":ref2,"grant":grant["grant"],"envelope_sha256":envelope_digest(export),"location_id":str(uuid4())}
        with self.assertRaises(TransitionError):
            self.device("commit",candidate_manifest=manifest(2*GIB+1),**args)
        final=self.device("commit",candidate_manifest=manifest(GIB),**args)
        self.assertEqual(final["size_bytes"],GIB)
        self.assertEqual(self.read_receipt(ref2,key2,SONG),final)
        self.assertEqual(self.read_receipt(old_ref,old_key,LEGACY),old_receipt)

    def test_seven_day_exact_same_device(self):
        self.promote(0)
        old=self.cert
        self.cert,scope,approved=self.link(self.scope["device"])
        self.assertEqual(scope,self.scope)
        self.assertEqual(self.issuer.requests,[86400,604800])
        self.assertEqual(self.device("hello")["scope"],scope)
        with self.assertRaises(ChannelDenied):
            self.core.channel.dispatch(old,"hello",self.message("hello"))

    def test_near_expiry_denies_heavy_job_before_enqueue(self):
        self.promote(0)
        now=int(time.time())
        profile={"schema":1,"window_id":str(uuid4()),"ingress":"exclusive-vpc-v1",
            "plans":[{"owner":self.owner,"project":self.project,"association_id":str(uuid4()),
                      "mode":"existing","device_id":self.scope["device"]}]}
        net=NetworkAdmission(self.core,profile,close_at=None,ca_until=now+100000,server_until=now+300,
            transport=Transport(),inspect_leaf=self.issuer.leaves.__getitem__,service_mode="persistent-v1")
        c=net.context(self.session,{"project_id":self.project});c.pop("challenge_until")
        self.assertLessEqual(net.admit(self.session,{**c,"consent":True},"8.8.8.8")["session_until"],now+300)
        net.dispatch(self.cert,"hello",self.message("hello"))
        own=[self.original("audio",1000),self.original("audio",1000)]
        revision=self.save_mix(own)
        with self.assertRaises(ChannelDenied):
            net.persistent_browser(self.session,"create-mix-job",{"project_id":self.project,"key":"too-late","mix_revision_id":revision["id"],"consent":True})
        with sqlite3.connect(self.path) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM jobs").fetchone()[0],0)

    def test_persistent_session_one_shot_idle_replacement_and_restart(self):
        self.promote(0)
        transport=Transport()
        now=int(time.time())
        def make():
            profile={"schema":1,"window_id":str(uuid4()),"ingress":"exclusive-vpc-v1",
                "plans":[{"owner":self.owner,"project":self.project,"association_id":str(uuid4()),
                          "mode":"existing","device_id":self.scope["device"]}]}
            return NetworkAdmission(self.core,profile,close_at=None,ca_until=now+100000,
                server_until=now+50000,transport=transport,inspect_leaf=self.issuer.leaves.__getitem__,
                service_mode="persistent-v1",session_seconds=28800)
        net=make()
        def ticket():
            context=net.context(self.session,{"project_id":self.project})
            context.pop("challenge_until")
            return {**context,"consent":True}
        def admit(body):
            return net.admit(self.session,body,"8.8.8.8")
        with self.assertRaises(ChannelDenied):
            net.dispatch(self.cert,"hello",self.message("hello"))
        body=ticket()
        pending=admit(body)
        self.assertGreater(pending["session_until"],now+3600)
        self.assertLessEqual(pending["session_until"],now+28805)
        with self.assertRaises(ChannelDenied):
            admit(body)
        self.assertEqual(net.dispatch(self.cert,"hello",self.message("hello"))["scope"],self.scope)
        self.assertEqual(transport.events[-1][1]["session_until"],pending["session_until"])
        next_body=ticket()
        admit(next_body)
        self.assertEqual([x[0] for x in transport.events[-2:]],["retire","admit"])
        net.dispatch(self.cert,"hello",self.message("hello"))
        with self.assertRaises(ChannelDenied):
            net.persistent_browser(self.session,"invite",{"project_id":self.project,"rotate_device_id":self.scope["device"],"consent":True})
        # A queued work item blocks idle replacement; no retire event on denial.
        own=[self.original("audio",1000),self.original("audio",1000)]
        revision=self.save_mix(own)
        job=net.persistent_browser(self.session,"create-mix-job",{"project_id":self.project,"key":"pending","mix_revision_id":revision["id"],"consent":True})
        events=len(transport.events)
        with self.assertRaises(ChannelDenied):
            admit(ticket())
        self.assertEqual(len(transport.events),events)
        self.core.jobs.cancel(self.owner,job["id"],job["generation"])
        # New process-generation model: no old active lease or challenge.
        next_net=make()
        with self.assertRaises(ChannelDenied):
            next_net.dispatch(self.cert,"hello",self.message("hello"))
        with self.assertRaises(ChannelDenied):
            next_net.admit(self.session,next_body,"8.8.8.8")


    def test_expired_lease_pending_work_preserved(self):
        from dataclasses import replace
        self.promote(0)
        transport=Transport()
        now=int(time.time())
        profile={"schema":1,"window_id":str(uuid4()),"ingress":"exclusive-vpc-v1",
            "plans":[{"owner":self.owner,"project":self.project,"association_id":str(uuid4()),
                      "mode":"existing","device_id":self.scope["device"]}]}
        net=NetworkAdmission(self.core,profile,close_at=None,ca_until=now+100000,
            server_until=now+50000,transport=transport,inspect_leaf=self.issuer.leaves.__getitem__,
            service_mode="persistent-v1")
        def ticket():
            c=net.context(self.session,{"project_id":self.project})
            c.pop("challenge_until")
            return {**c,"consent":True}
        net.admit(self.session,ticket(),"8.8.8.8")
        net.dispatch(self.cert,"hello",self.message("hello"))
        own=[self.original("audio",1000),self.original("audio",1000)]
        revision=self.save_mix(own)
        key="expired-admission-work"
        job=net.persistent_browser(self.session,"create-mix-job",{"project_id":self.project,
            "key":key,"mix_revision_id":revision["id"],"consent":True})
        active=net._leases[self.cert]

        def snapshot():
            with sqlite3.connect(self.path) as db:
                rows={table:db.execute("SELECT * FROM "+table+" ORDER BY rowid").fetchall()
                      for table in ("jobs","attempts","channel_assignments","companion_grants")}
            caches=[dict(getattr(self.core.identity,name)) for name in
                    ("_frame_ready","_mix_ready","_song_ready")]
            return rows,caches

        def assert_denied(state):
            # Expire only this device's lease on both clocks in the model,
            # while the service, credential and fresh challenge remain valid.
            expired=replace(active,until=int(time.time())-1,mono_until=time.monotonic()-1)
            net._leases[self.cert]=expired
            self.assertFalse(net._valid(expired))
            before=snapshot()
            self.assertEqual(self.core.jobs.get_job(self.owner,job["id"]).state,state)
            events=copy.deepcopy(transport.events)
            with self.assertRaises(ChannelDenied):
                net.admit(self.session,ticket(),"8.8.8.8")
            self.assertEqual(transport.events,events)
            self.assertEqual(snapshot(),before)
            self.assertEqual(net._leases[self.cert],expired)
            self.assertFalse(net.stopped)

        with self.subTest(state="queued"):
            assert_denied("queued")
        # Independent running case, with a real persisted grant. Restore
        # only the test lease to arrange the second state; no product retry.
        net._leases[self.cert]=active
        ref=net.persistent_browser(self.session,"claim",{"job_id":job["id"],"consent":True})
        net.persistent_browser(self.session,"assign",{"device_id":self.scope["device"],
            "ref":ref,"request_id":key,"consent":True})
        net.dispatch(self.cert,"issue-execution",self.message("issue-execution",ref=ref,request_id=key))
        self.assertTrue(snapshot()[0]["companion_grants"])
        with self.subTest(state="running"):
            assert_denied("running")



    def test_same_epoch_7d_maintenance_composition(self):
        """New composition seam only: real SQLite, issuer/IPC port doubles."""
        from unittest.mock import patch
        old=self.cert
        epoch=str(uuid4())
        association=str(uuid4())
        device=self.scope["device"]
        original=self.scope.copy()
        # The maintenance launcher keeps the same scope/DB and selects 7d.
        self.promote(0)
        now=self.approved["expires_at"]+1
        transport=Transport()
        profile={"schema":1,"window_id":str(uuid4()),"ingress":"exclusive-vpc-v1",
            "plans":[{"owner":self.owner,"project":self.project,"association_id":association,
                      "mode":"renewal","device_id":device,"predecessor":old,"epoch_id":epoch}]}
        with patch("time.time",return_value=now):
            net=NetworkAdmission(self.core,profile,close_at=now+1800,
                ca_until=now+180*86400,transport=transport,
                inspect_leaf=self.issuer.leaves.__getitem__,service_mode="window-v1")
            # The predecessor may be expired; its identity, not its TLS
            # authority, is retained. Browser authority remains N1/session.
            self.session=Session(self.owner,time.monotonic()+3600,secrets.token_urlsafe(32))
            context=net.context(self.session,{"project_id":self.project})
            self.assertEqual(context["epoch_id"],epoch)
            self.assertEqual(context["predecessor"],old)
            inv=net.renewal_browser(self.session,"invite",{"project_id":self.project,
                "rotate_device_id":device,"consent":True})
            csr="same-epoch-fixture-"+str(uuid4())
            confirmation=secrets.token_urlsafe(32)
            approved=net.renewal_browser(self.session,"invite-approve",{"invitation":inv["invitation"],
                "csr":csr,"csr_sha256":sha256(csr.encode()).hexdigest(),
                "confirmation_sha256":sha256(confirmation.encode()).hexdigest(),"consent":True})
            self.assertEqual(approved["expires_at"],now+604800)
            self.assertEqual(self.issuer.requests,[86400,604800])
            self.assertEqual(approved["scope"],original)
            fp=approved["certificate_sha256"]
            self.assertNotEqual(fp,old)
            self.assertEqual(net.admit(self.session,{**context,"challenge":secrets.token_hex(32),
                "consent":True},"8.8.8.8"),{"schema":1,"status":"pending"})
            self.assertEqual(net.dispatch(fp,"pair-confirm",{"nonce":str(uuid4()),
                "code":inv["invitation"],"confirmation":confirmation})["scope"],original)
            self.assertEqual(net.dispatch(fp,"hello",self.message("hello"))["scope"],original)
            status=net.renewal_browser(self.session,"renewal-status",{"project_id":self.project})
            self.assertEqual(status,{"schema":1,"window_id":profile["window_id"],
                "epoch_id":epoch,"scope":original,"association_id":association,
                "previous_fingerprint":old,"certificate_sha256":fp,"expires_at":now+604800,
                "state":"confirmed","hello_verified":True})
            self.assertEqual([x[0] for x in transport.events],["admit","confirm"])
            self.assertNotIn("session_until",transport.events[0][1])
            self.assertNotIn("session_until",transport.events[1][1])
            with self.assertRaises(ChannelDenied):
                self.core.channel.dispatch(old,"hello",self.message("hello"))
            with self.assertRaises(ChannelDenied):
                net.dispatch(fp,"discover",self.message("discover"))
            with sqlite3.connect(self.path) as db:
                self.assertEqual(db.execute("SELECT id FROM channel_devices WHERE owner_id=?",
                    (self.owner,)).fetchall(),[(device,)])
                self.assertEqual(db.execute("SELECT count(*) FROM jobs").fetchone()[0],0)



if __name__=="__main__":
    unittest.main()
