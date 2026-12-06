"""Focal H4.2 local tests, real State/Registry/Rpc, no montage or DSP."""
import copy
import hashlib
import http.client
import importlib.util
import json
from pathlib import Path
import tempfile
import threading
import unittest
import wave
from uuid import UUID,uuid4
from unittest.mock import patch
from types import SimpleNamespace
import client as c
from client import LifecycleClient,FRAME_CAPABILITY,ALL_CAPS,LIFECYCLE
from local import Registry,validate_envelope,frame_snapshot,hash_stream
from lifecycle import State,SHORT_LAYOUT,read,exact_record,write,installation_lock,run_once
from frame_session import FrameSession
from preview import PreviewSession,preview_handler
from slice import FrameSlice
from mix_custody import stage_stems,candidate,verify_consumer_binding
from mix_pcm import plan_digest,MIXER_PIN,WRAPPER_PIN,PROFILE
from montara_core.domain.execution import (FrameShot,Shot,OutputProfile,snapshot_document,snapshot_digest,
    spec_document,EngineCandidate,stage_semantics)
from montara_core.domain.companion import envelope_digest

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location("accepted_rpc",ROOT/"release/companion-h4.1/bridge.py")
accepted=importlib.util.module_from_spec(spec);spec.loader.exec_module(accepted)
def uid(n):return str(UUID(int=n,version=4))
def wav(path,frames=144000,width=2,channels=2):
    with wave.open(str(path),"wb") as w:
        w.setparams((channels,width,48000,frames,"NONE","not compressed"))
        w.writeframes(b"\0"*(frames*width*channels))
def digest(path):return hashlib.sha256(path.read_bytes()).hexdigest()

class Clock:
    def __init__(self):self.t=0
    def __call__(self):return self.t

class Lab:
    def __init__(self,root):
        self.root=Path(root);self.scope={"owner":uid(1),"project":uid(2),"device":uid(3),
          "origin":"https://owner.example.test","environment":"lab-h42"}
        self.install=self.root/"state";self.install.mkdir(mode=0o700)
        self.originals=self.root/"originals";self.originals.mkdir(mode=0o700)
        self.export=self.root/"export";self.export.mkdir(mode=0o700)
        self.state=State(self.install,self.scope,workspace_layout=SHORT_LAYOUT,frame_enabled=True)
        self.state.destination(self.export,True)
        self.media=[];self.paths={}
        self.a=self.register(10,"video","camera-a.mp4",b"synthetic-camera-a")
        self.b=self.register(11,"video","camera-b.mp4",b"synthetic-camera-b")
        self.master=self.register(12,"audio","master.wav")
        self.r1=self.snapshot(uid(31),[FrameShot(self.a,0,0,90)])
        self.r2=self.snapshot(uid(32),[FrameShot(self.a,0,5,61),FrameShot(self.b,61,9,1),FrameShot(self.a,62,70,20)])
        self.choice={"scope":self.scope,"recipe_revision_id":uid(32),"snapshot_sha256":snapshot_digest(self.r2)}
        self.ref={"job_id":uid(20),"task_id":uid(21),"id":uid(22),"generation":1}
        self.request="h42-"+uid(23)
        self.body={**self.choice,"ref":self.ref,"request_id":self.request}
        self.env={"schema":1,"protocol":1,"capability":FRAME_CAPABILITY,"profile":"stage-frame-v1",
          "scope":{**self.scope,"job":uid(20),"task":uid(21),"attempt":uid(22),"generation":1,"operation":"export"},
          "request_id":self.request,"snapshot":self.r2,"snapshot_sha256":snapshot_digest(self.r2),
          "sources":[{**m,"role":"original","catalog_location_ids":[uid(50+i)]} for i,m in enumerate(self.media)],
          "max_candidate_bytes":64*1024**2}
        self.row={"state":"running","ref":self.ref,"request_id":self.request,"envelope":self.env}
    def register(self,n,kind,name,data=None):
        path=self.originals/name
        if data is None:wav(path)
        else:path.write_bytes(data)
        return self.register_path(n,kind,path)
    def register_path(self,n,kind,path):
        rid=uid(n);sel=uid(100+n);self.paths[rid]=path
        row=self.state.selection(sel,path,kind,True)
        meta={"representation_id":rid,"revision":1,"kind":kind,"sha256":row["sha256"],"size_bytes":row["size_bytes"]}
        reply={**meta,"role":"original","location_id":uid(200+n)}
        self.state.register(SimpleNamespace(register_original=lambda *_:reply),sel)
        self.media.append(meta);return rid
    def snapshot(self,r,shots):
        used={s.representation_id for s in shots}|{self.master}
        return snapshot_document(r,self.master,shots,OutputProfile(),
          [{k:m[k] for k in ("representation_id","sha256","size_bytes")} for m in self.media if m["representation_id"] in used])
    def peer(self,frame=False):
        with patch.object(c.TLSMetadataTransport,"__init__",lambda *_a,**_k:None):
            return LifecycleClient("127.0.0.1",1,None,None,None,self.scope,frame_enabled=frame)
    def preview_request(self):
        return {**self.choice,"snapshot":self.r2}

class Wire:
    def __init__(self,lab):
        self.lab=lab;self.calls=[];self.deny=False;self.grant_frame=True
        self.committed=False;self.receipt=None;self.fail_commit_ack=False
    def exchange(self,operation,payload,**kwargs):
        self.calls.append((operation,copy.deepcopy(payload)))
        if self.deny:raise c.ChannelRejected(403)
        if operation=="hello":
            got=[x for x in payload["capabilities"] if x!=FRAME_CAPABILITY or self.grant_frame]
            return {"protocol":1,"capabilities":got,"scope":self.lab.scope}
        if operation in ("discover","status"):
            row=copy.deepcopy(self.lab.row)
            if self.committed:row.update(state="succeeded",envelope=None)
            return {"assignments":[] if self.committed else [row]} if operation=="discover" else row
        if operation=="issue-execution":return {"grant":"a"*43,"envelope":copy.deepcopy(self.lab.env)}
        if operation=="authorize-execution":return copy.deepcopy(self.lab.env)
        if operation=="commit":
            m=payload["candidate_manifest"];ref=payload["ref"]
            self.receipt={"schema":1,"receipt_id":ref["id"],"job_id":ref["job_id"],"task_id":ref["task_id"],
              "attempt_id":ref["id"],"generation":ref["generation"],"recipe_revision_id":m["recipe_revision_id"],
              "snapshot_sha256":m["snapshot_sha256"],"envelope_sha256":payload["envelope_sha256"],
              "request_id":self.lab.request,"sha256":m["candidate"]["sha256"],"size_bytes":m["candidate"]["size_bytes"],
              "stage_semantics":m["stage_semantics"],"location":{"kind":"local","id":payload["location_id"],"device":self.lab.scope["device"]},
              "availability":"unverified_local"}
            self.committed=True
            if self.fail_commit_ack:raise c.ResponseLost("synthetic lost ACK")
            return self.receipt
        if operation=="issue-receipt":return {"grant":"b"*43}
        if operation=="read-receipt":return self.receipt
        raise AssertionError(operation)

class Test(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.lab=Lab(self.tmp.name);self.wire=Wire(self.lab)
        self.patch=patch.object(c.TLSMetadataTransport,"_exchange",lambda peer,op,payload,**kw:self.wire.exchange(op,payload,**kw))
        self.patch.start();self.addCleanup(self.patch.stop)
    def test_legacy_wire_and_no_fallback(self):
        old=self.lab.peer();old.hello()
        self.assertNotIn(FRAME_CAPABILITY,self.wire.calls[-1][1]["capabilities"])
        with self.assertRaises((ValueError,RuntimeError)):old.discover()
        self.assertNotIn(FRAME_CAPABILITY,self.wire.calls[-1][1]["capabilities"])
        with self.assertRaises(c.ChannelError):old.hello((*ALL_CAPS,LIFECYCLE,FRAME_CAPABILITY))
        new=self.lab.peer(True);self.wire.grant_frame=False
        with self.assertRaises(c.ChannelError):new.hello()
        self.assertFalse(new.negotiated)
        with self.assertRaises(c.ChannelError):new.discover()
    def test_schema1_unchanged(self):
        l=self.lab;doc=l.snapshot(uid(33),[Shot(l.a,0,100)])
        self.assertEqual(doc["schema"],1);self.assertEqual(doc["stage_semantics"],stage_semantics())
        self.assertEqual(doc["shots"],[{"representation_id":l.a,"start_ms":0,"end_ms":100}])
        env=copy.deepcopy(l.env);env.update(snapshot=doc,snapshot_sha256=snapshot_digest(doc),
              capability="export.stage-engineering-v0",profile="stage-engineering-v0")
        env["sources"]=[s for s in env["sources"] if s["representation_id"] in {l.a,l.master}]
        self.assertIs(validate_envelope(env,envelope_digest(env),env["scope"],l.request),env)
    def session(self,peer=None,adapter=None,clock=None,preview_closed=lambda:True):
        return FrameSession(self.lab.state,peer or self.lab.peer(True),self.lab.media,
             admit_adapter=adapter or (lambda:FRAME_CAPABILITY),execute=self.cheap,
             preview_closed=preview_closed,**({"clock":clock} if clock else {}))
    def cheap(self,spec,*,stop_requested):
        l=self.lab
        self.assertFalse(stop_requested())
        self.assertEqual(spec_document(spec),l.r2)
        self.assertEqual(spec.shots[1],FrameShot(l.b,61,9,1))
        self.assertEqual([x.path.read_bytes() for x in spec.inputs],[l.paths[x.representation_id].read_bytes() for x in spec.inputs])
        engine=spec.workspace/"engine";engine.mkdir(mode=0o700)
        final=engine/"candidate.mp4";final.write_bytes(b"NOT A VIDEO: new frame custody fixture")
        meta={"sha256":digest(final),"size_bytes":final.stat().st_size,"engine_version":stage_semantics(2)["engine_version"],
              "engine_revision":stage_semantics(2)["engine_revision"]}
        write(__import__("lifecycle").private(engine),"candidate-manifest.json",{
            "schema":2,"job_id":spec.job_id,"task_id":spec.task_id,"attempt_id":spec.attempt_id,"generation":spec.generation,
            "recipe_revision_id":spec.recipe_revision_id,"snapshot_sha256":spec.snapshot_sha256,
            "stage_semantics":stage_semantics(2),"candidate":meta})
        self.exec_count=getattr(self,"exec_count",0)+1
        return EngineCandidate(final,**meta)
    def test_frame61_through_real_lifecycle_and_receipt(self):
        l=self.lab;first=snapshot_digest(l.r1);s=self.session()
        self.assertEqual(s.prepare(l.choice,consent=True),l.choice)
        result=s.assign(l.body)
        self.assertEqual(result["status"],"succeeded")
        self.assertEqual(self.exec_count,1);self.assertEqual(snapshot_digest(l.r1),first)
        self.assertEqual(exact_record(l.state,l.ref["id"])["envelope"]["snapshot"],l.r2)
        self.assertEqual(read(l.state.reservations,l.ref["id"]+".released"),{"reason":"published"})
        self.assertEqual(len(list(l.export.glob("*.mp4"))),1)
        for op,p in self.wire.calls:
            if op!="hello":self.assertIn(FRAME_CAPABILITY,p["capabilities"])
        with self.assertRaises(c.ChannelError):s.assign(l.body)
        self.assertEqual(self.exec_count,1)
        print("H42_FRAME61_STATE_REGISTRY_RUN_ONCE_RECEIPT=PASS; ENGINE_STUB; RENDERS=0")
    def test_uncertain_commit_recovers_same_receipt_no_reexecution(self):
        l=self.lab;s=self.session();s.prepare(l.choice,consent=True);self.wire.fail_commit_ack=True
        with self.assertRaises(c.ResponseLost):s.assign(l.body)
        self.assertEqual(self.exec_count,1);self.assertFalse(list(l.export.glob("*.mp4")))
        # Explicit recovery via existing run_once, not a second owner assignment.
        peer=l.peer(True);peer.hello()
        with installation_lock(l.state.install):
            result=run_once(peer,l.state,lambda *_a,**_k:self.fail("must not reexecute"))
        self.assertEqual(result.read_bytes(),b"NOT A VIDEO: new frame custody fixture")
        self.assertEqual(self.exec_count,1)
        self.assertEqual(sum(op=="commit" for op,_ in self.wire.calls),1)
    def test_frame_rejects_bad_snapshot_source_or_unnegotiated(self):
        l=self.lab;s=self.session();s.prepare(l.choice,consent=True)
        variants=[]
        row=copy.deepcopy(l.row);row["envelope"]["snapshot"]["shots"][1]["song_start_frame"]=60;variants.append(row)
        row=copy.deepcopy(l.row);row["envelope"]["sources"][0]["revision"]=2;variants.append(row)
        row=copy.deepcopy(l.row);row["envelope"]["snapshot"]["shots"][1]["source_start_frame"]=True;variants.append(row)
        row=copy.deepcopy(l.row);row["envelope"]["profile"]="stage-engineering-v0";variants.append(row)
        for row in variants:
            with self.assertRaises((ValueError,RuntimeError)):s.validate_assignment(l.body,row)
        with self.assertRaises((ValueError,RuntimeError)):validate_envelope(l.env,envelope_digest(l.env),l.env["scope"],l.request)
        self.assertFalse(list(l.state.attempts.path.iterdir()))
    def test_readiness_consent_expiry_adapter_missing(self):
        l=self.lab;clock=Clock()
        s=self.session(adapter=lambda:None)
        with self.assertRaises(c.ChannelError):s.prepare(l.choice,consent=True)
        self.assertFalse(self.wire.calls)
        s=self.session(preview_closed=lambda:False)
        with self.assertRaises(c.ChannelError):s.prepare(l.choice,consent=True)
        self.assertFalse(self.wire.calls)
        s=self.session(clock=clock);s.prepare(l.choice,consent=True);clock.t=120
        with self.assertRaises(c.ChannelError):s.validate_assignment(l.body,l.row)
        self.assertFalse(list(l.state.attempts.path.iterdir()))
    def test_preview_bytes_bound_scope_and_revoke(self):
        l=self.lab;clock=Clock();p=PreviewSession(l.state,l.peer(),l.media,clock=clock)
        with self.assertRaises(c.ChannelError):p.open(l.preview_request(),consent=False)
        request=copy.deepcopy(l.preview_request());request["scope"]["project"]=uid(99)
        with self.assertRaises(c.ChannelError):p.open(request,consent=True)
        info=p.open(l.preview_request(),consent=True)
        rep=l.master;offset=0;data=b""
        import base64
        while offset<len(l.paths[rep].read_bytes()):
            chunk=p.chunk({"session":info["session"],"representation_id":rep,"offset":offset})
            part=base64.b64decode(chunk["bytes_b64"]);data+=part;offset+=len(part)
        self.assertEqual(data,l.paths[rep].read_bytes())
        self.assertTrue(all(FRAME_CAPABILITY not in payload["capabilities"] for op,payload in self.wire.calls if op=="hello"))
        self.wire.deny=True;clock.t=5
        with self.assertRaises(c.ChannelRejected):p.check_live({"session":info["session"]})
        self.assertTrue(p.closed);self.assertFalse(list(l.state.attempts.path.iterdir()))
        self.assertEqual(p.dispatch("preview-close",{"session":info["session"]}),("preview-closed",{}))
    def test_preview_bad_hash_and_deadline(self):
        l=self.lab;clock=Clock();p=PreviewSession(l.state,l.peer(),l.media,clock=clock)
        bad=copy.deepcopy(l.preview_request());bad["snapshot"]["inputs"][0]["sha256"]="f"*64
        bad["snapshot_sha256"]=snapshot_digest(bad["snapshot"])
        with self.assertRaises((ValueError,RuntimeError)):p.open(bad,consent=True)
        info=p.open(l.preview_request(),consent=True);clock.t=90
        with self.assertRaises(c.ChannelError):p.chunk({"session":info["session"],"representation_id":l.a,"offset":0})
        self.assertTrue(p.closed)
    def test_http_real_origin_hmac_and_local_only(self):
        l=self.lab;p=PreviewSession(l.state,l.peer(),l.media);s=self.session(preview_closed=lambda:p.closed)
        channel="a"*64;key=b"k"*32;dispatch=FrameSlice(channel,s,p,export_consent=lambda:True)
        rpc=accepted.Rpc(key,channel,dispatch.dispatch)
        server=accepted.ExclusiveHTTP(("127.0.0.1",0),preview_handler(accepted.handler(rpc,{})))
        thread=threading.Thread(target=server.serve_forever);thread.start()
        self.addCleanup(server.server_close);self.addCleanup(thread.join);self.addCleanup(server.shutdown)
        origin="http://127.0.0.1:"+str(server.server_port)
        def request(kind,body,seq,orig=origin,sig=None):
            raw=accepted.canonical(accepted.message(channel,kind,body))
            conn=http.client.HTTPConnection("127.0.0.1",server.server_port,timeout=5)
            conn.request("POST","/rpc",raw,{"Content-Type":"application/json","Origin":orig,
                "X-Montara-Seq":str(seq),"X-Montara-Mac":sig or accepted.mac(key,"request",seq,raw)})
            res=conn.getresponse();data=res.read();headers=dict(res.getheaders());code=res.status;conn.close()
            self.assertNotIn("Access-Control-Allow-Origin",headers)
            if code==200:self.assertEqual(headers["X-Montara-Mac"],accepted.mac(key,"response",seq,data))
            return code,data,headers
        body={"request":l.preview_request(),"consent":True}
        self.assertEqual(request("preview-open",body,1,"https://owner.example.test")[0],403)
        self.assertEqual(request("preview-open",body,1,sig="0"*64)[0],403)
        self.assertTrue(p.closed)
        code,raw,headers=request("preview-open",body,1);self.assertEqual(code,200)
        self.assertIn("media-src blob:",headers["Content-Security-Policy"])
        info=json.loads(raw)["body"]
        code,raw,_=request("preview-read",{"session":info["session"],"representation_id":l.a,"offset":0},2)
        self.assertEqual(code,200);self.assertNotIn(str(l.originals).encode(),raw)
        self.assertEqual(request("preview-read",{"session":info["session"],"representation_id":l.a,"offset":0},2)[0],403)
        self.assertEqual(request("preview-close",{"session":info["session"]},3)[0],200)
        conn=http.client.HTTPConnection("127.0.0.1",server.server_port)
        conn.request("GET","/master.wav");res=conn.getresponse();self.assertEqual(res.status,403);res.read();conn.close()
        self.assertTrue(p.closed)
        print("H42_PREVIEW_REAL_LOOPBACK_HMAC_SCOPE_NO_CORS_NO_GET=PASS")
    def test_mix_staging_candidate_bound_consumers_no_registration(self):
        l=self.lab;stem=l.register(13,"audio","stem.wav")
        tracks=[]
        for rep in sorted([l.master,stem]):
            m=next(x for x in l.media if x["representation_id"]==rep)
            tracks.append({**{k:m[k] for k in ("representation_id","sha256","size_bytes")},"offset_samples":0,
                "role":"bass" if rep==l.master else "keys","fader_db":0,"mute":False})
        plan={"schema":1,"profile":PROFILE,"mix_revision_id":uid(81),"mixer_revision":MIXER_PIN,
              "wrapper_revision":WRAPPER_PIN,"sample_rate":48000,"song_start_sample":0,"sample_count":144000,
              "tracks":tracks,"master_policy":"v1-automatic-no-reference-target-minus15"}
        request={"scope":l.scope,"plan":plan,"mix_plan_sha256":plan_digest(plan)}
        scratch=l.root/"mix-scratch";scratch.mkdir(mode=0o700)
        with self.assertRaises(c.ChannelError):stage_stems(l.state,request,l.media,scratch,local_consent=True)
        paths=stage_stems(l.state,request,l.media,scratch,local_consent=True,lab_only=True)
        self.assertEqual({rep:digest(p) for rep,p in paths.items()},{t["representation_id"]:t["sha256"] for t in tracks})
        with self.assertRaises(c.ChannelError):stage_stems(l.state,request,l.media,scratch,local_consent=True,lab_only=True)
        root=l.root/"worker";root.mkdir(mode=0o700);master=root/"master.wav";wav(master,width=3)
        info={"sha256":digest(master),"size_bytes":master.stat().st_size,"sample_rate":48000,"channels":2,
              "frames":144000,"sample_width":3,"codec":"pcm_s24le"}
        manifest={"schema":1,"profile":PROFILE,"mix_revision_id":uid(81),"mix_plan_sha256":plan_digest(plan),
             "mixer_revision":MIXER_PIN,"wrapper_revision":WRAPPER_PIN,"master":info,
             "meter":{"integrated_lufs":-15.0,"true_peak_dbfs":-7.0,"target_lufs":-15.0,"ceiling_dbfs":-1.0},
             "applied_controls_sha256":"a"*64}
        (root/"master-manifest.json").write_text(json.dumps(manifest))
        self.assertEqual(candidate(l.state,scratch,root,local_consent=True)["status"],"pending_core_derived_binding")
        binding={"representation_id":uid(82),"mix_revision_id":uid(81),"mix_plan_sha256":plan_digest(plan),
                 "sha256":info["sha256"],"size_bytes":info["size_bytes"]}
        snap={"master_representation_id":uid(82),"inputs":[{k:binding[k] for k in ("representation_id","sha256","size_bytes")}]}
        for _consumer in ("preview","export"):
            self.assertEqual(verify_consumer_binding(l.state,scratch,root,snap,binding,authorized_scope=l.scope,local_consent=True),master)
        with self.assertRaises((ValueError,RuntimeError)):
            verify_consumer_binding(l.state,scratch,root,snap,{**binding,"mix_revision_id":uid(99)},
                  authorized_scope=l.scope,local_consent=True)
        self.assertFalse(self.wire.calls)
        self.assertFalse(list(l.state.attempts.path.iterdir()))
        print("H42_MIX_STAGING_CANDIDATE_BOUND_MASTER=PASS; PCM_FIXTURE; NO_DSP_OR_CORE_REGISTRATION")

if __name__=="__main__":unittest.main()
