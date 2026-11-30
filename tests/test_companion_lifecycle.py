"""H3.6: installed Core, real OIDC and mTLS, no Engine/media roots."""
from dataclasses import asdict
from hashlib import sha256
import importlib.util
import json
import multiprocessing
from pathlib import Path
import sqlite3
import ssl
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

import test_companion_pairing as fixture
from montara_core.adapters.oidc import OIDCProvider
from montara_core.api.authenticated import create_authenticated_server
from montara_core.application.identity import AuthenticationService
from montara_core.application.ports import StorageError
from montara_core.bootstrap.channel import create_channel_server
from montara_core.bootstrap.config import Config
from montara_core.bootstrap.core import build_core
from montara_core.domain.channel import ChannelDenied, ChannelReplay, MAX_NONCES
from montara_core.domain.companion import envelope_digest
from montara_core.domain.execution import ENGINE_REVISION, ENGINE_VERSION
from montara_core.domain.jobs import AttemptRef, TransitionError

CAPS=fixture.CAPS+["lifecycle.v1"]
ENV=fixture.ENV


def serve(config,cert,key,ca,pipe,stop):
    core=build_core(config,enable_companion=True,enable_channel=True,pairing_environment=ENV,enable_lifecycle=True)
    server=create_channel_server(core,cert,key,ca)
    server.timeout=.2
    pipe.send(server.server_port)
    pipe.close()
    try:
        while not stop.is_set():
            server.handle_request()
    finally:
        server.server_close()


class LifecycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.PairingTests.setUpClass.__func__(cls)

    close_browser=fixture.PairingTests.close_browser
    stop_channel=fixture.PairingTests.stop_channel
    request_browser=fixture.PairingTests.request_browser
    login=fixture.PairingTests.login
    browser_post=fixture.PairingTests.browser_post
    channel_post=fixture.PairingTests.channel_post
    start=fixture.PairingTests.start
    preview=fixture.PairingTests.preview
    approval_body=fixture.PairingTests.approval_body
    approve=fixture.PairingTests.approve
    confirm=fixture.PairingTests.confirm
    hello=fixture.PairingTests.hello
    pair=fixture.PairingTests.pair

    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        secret=self.root/"secret"
        secret.write_text(self.idp.secret)
        secret.chmod(0o600)
        self.settings=self.idp.settings(secret)
        self.config=Config(sqlite_path=self.root/"core.db",oidc=self.settings)
        self.core=build_core(self.config,enable_companion=True,enable_channel=True,pairing_environment=ENV,enable_lifecycle=True)
        self.provider=OIDCProvider(self.settings,self.idp.secret,ssl_context=self.idp.context)
        self.auth=AuthenticationService(self.core.identity,self.provider,
            admitted={(self.idp.issuer,s) for s in ("owner-a","owner-b")})
        self.browser=create_authenticated_server(0,self.settings.public_origin,self.core,self.auth)
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(*self.server_cert[:2])
        self.browser.socket=tls.wrap_socket(self.browser.socket,server_side=True)
        self.browser_thread=threading.Thread(target=self.browser.serve_forever,daemon=True)
        self.browser_thread.start()
        self.addCleanup(self.close_browser)
        self.start_channel()
        self.addCleanup(self.stop_channel)
        self.cookie_a,self.owner_a,self.context_a=self.login("owner-a")
        self.cookie_b,self.owner_b,self.context_b=self.login("owner-b")
        self.project_a=self.core.projects.create_project(self.owner_a,"A").id
        self.project_b=self.core.projects.create_project(self.owner_b,"B").id

    def start_channel(self):
        ctx=multiprocessing.get_context("spawn")
        parent,child=ctx.Pipe(duplex=False)
        self.stop=ctx.Event()
        self.process=ctx.Process(target=serve,args=(self.config,*self.server_cert[:2],self.ca,child,self.stop))
        self.process.start()
        child.close()
        try:
            self.assertTrue(parent.poll(10),"Core startup")
            self.channel_port=parent.recv()
        finally:
            parent.close()

    def body(self,**kwargs):
        return {"nonce":str(uuid4()),"protocol":1,"capabilities":CAPS,"issued_at":int(time.time()),**kwargs}

    def op(self,operation,cert=None,status=200,**kwargs):
        return self.channel_post(operation,self.body(**kwargs),cert,status)

    def register(self,kind,selection=None,cert=None,**changes):
        return self.op("register-original",cert,selection_id=selection or str(uuid4()),kind=kind,
            role="original",sha256=sha256(kind.encode()).hexdigest(),size_bytes=len(kind),consent=True,**changes)

    def assignment(self,scope):
        selection=str(uuid4())
        cam=self.register("video",selection)
        self.assertEqual(self.register("video",selection),cam)
        master=self.register("audio")
        recipe_body={"project_id":self.project_a,"expected_revision":None,"master":master["representation_id"],
                     "shots":[{"representation_id":cam["representation_id"],"start_ms":0,"end_ms":1000}],"consent":True}
        self.browser_post("save-recipe",recipe_body,cookie=self.cookie_b,context=self.context_b,status=404)
        recipe=self.browser_post("save-recipe",recipe_body)
        job_body={"project_id":self.project_a,"key":"job","recipe_id":recipe["id"],"consent":True}
        job=self.browser_post("create-job",job_body)
        self.assertEqual(self.browser_post("create-job",job_body),job)
        claim={"job_id":job["id"],"consent":True}
        ref=self.browser_post("claim",claim)
        self.assertEqual(self.browser_post("claim",claim),ref)
        req="assigned-delivery"
        self.assertEqual(self.op("discover"),{"assignments":[]})
        self.browser_post("assign",{"device_id":scope["device"],"ref":ref,"request_id":req,"consent":True})
        return ref,req

    @staticmethod
    def manifest(ref,env):
        return {"schema":2,"job_id":ref["job_id"],"task_id":ref["task_id"],"attempt_id":ref["id"],
            "generation":ref["generation"],"recipe_revision_id":env["snapshot"]["recipe_revision_id"],
            "snapshot_sha256":env["snapshot_sha256"],"candidate":{"sha256":sha256(b"synthetic").hexdigest(),
            "size_bytes":9,"engine_version":ENGINE_VERSION,"engine_revision":ENGINE_REVISION},
            "stage_semantics":env["snapshot"]["stage_semantics"]}

    def test_discovery_registration_old_client_and_receipt(self):
        scope=self.pair()
        other=self.pair(self.b,project=self.project_b,cookie=self.cookie_b,context=self.context_b)
        self.assertEqual(self.op("discover"),{"assignments":[]})
        self.op("register-original",status=400,selection_id=str(uuid4()),kind="video",role="proxy",
                sha256="a"*64,size_bytes=1,consent=True)
        self.op("register-original",status=400,selection_id=str(uuid4()),kind="video",role="original",
                sha256="a"*64,size_bytes=1,consent=False)
        ref,req=self.assignment(scope)
        self.assertEqual(self.op("discover",self.b),{"assignments":[]})
        self.op("status",self.b,status=403,ref=ref)
        discovered=self.op("discover")["assignments"]
        self.assertEqual(len(discovered),1)
        item=discovered[0]
        self.assertEqual((item["ref"],item["request_id"],item["state"]),(ref,req,"running"))
        self.assertEqual(self.op("status",ref=ref),item)
        self.stop_channel()
        self.start_channel()
        self.assertEqual(self.op("discover")["assignments"],discovered)
        # Frozen, exact H3.5 client source; no new lifecycle fields in v1.
        old_path=Path(__file__).parent/"fixtures"/"h3_5_channel_client.py"
        spec=importlib.util.spec_from_file_location("frozen_h3_5",old_path)
        old=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(old)
        client=old.ChannelClient("127.0.0.1",self.channel_port,self.ca,*self.a[:2],scope)
        hello=client.hello()
        self.assertEqual(hello,{"protocol":1,"capabilities":sorted(fixture.CAPS),"scope":scope})
        grant,env=client.issue_execution(ref,req)
        self.assertEqual(env,item["envelope"])
        self.assertEqual(client.authorize_execution(ref,grant,envelope_digest(env)),env)
        location=str(uuid4())
        manifest=self.manifest(ref,env)
        # Commit headers received, body intentionally not read.
        with self.assertRaises(old.ResponseLost):
            client.commit(ref,grant,envelope_digest(env),manifest,location,discard_response=True)
        self.assertEqual(self.op("status",ref=ref),{"ref":ref,"request_id":req,"state":"succeeded","envelope":None})
        self.assertEqual(self.op("discover"),{"assignments":[]})
        read=client.issue_receipt(ref,req)
        receipt=client.read_receipt(ref,read)
        fresh=self.op("issue-receipt",ref=ref,request_id=req)["grant"]
        self.assertEqual(self.op("read-receipt",ref=ref,grant=fresh),receipt)
        self.assertEqual(receipt["availability"],"unverified_local")
        with sqlite3.connect(self.config.sqlite_path) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM companion_deliveries WHERE receipt IS NOT NULL").fetchone(),(1,))
            self.assertEqual(db.execute("SELECT count(*) FROM media_locations").fetchone(),(0,))
            self.assertEqual(db.execute("SELECT count(*) FROM lifecycle_originals").fetchone(),(2,))
            self.assertEqual(db.execute("SELECT count(*) FROM artifact_publications").fetchone(),(0,))

    def test_clock_expiry_same_generation_and_fencing(self):
        scope=self.pair()
        ref,req=self.assignment(scope)
        self.stop_channel()
        # Real transport exercised above; deterministic domain clock here.
        self.start_channel()
        t=int(time.time())
        def call(operation,at,**kwargs):
            with patch("time.time",return_value=at):
                return self.core.channel.dispatch(self.a[2],operation,self.body(**kwargs))
        item=call("discover",t)["assignments"][0]
        first=call("issue-execution",t,ref=ref,request_id=req)
        env=first["envelope"]
        self.assertEqual(env,item["envelope"])
        body={"ref":ref,"grant":first["grant"],"envelope_sha256":envelope_digest(env),
              "candidate_manifest":self.manifest(ref,env),"location_id":str(uuid4())}
        with self.assertRaises(TransitionError):
            call("commit",t+120,**body)
        second=call("issue-execution",t+121,ref=ref,request_id=req)
        self.assertEqual(second["envelope"],env)
        with self.assertRaises(TransitionError):
            call("commit",t+121,**body)
        body["grant"]=second["grant"]
        self.core.jobs.fail(AttemptRef(**ref))
        self.assertEqual(call("status",t+122,ref=ref)["state"],"failed")
        self.core.jobs.retry(self.owner_a,AttemptRef(**ref))
        current=self.core.companion.claim(self.owner_a,ref["job_id"])
        self.core.channel.assign(self.owner_a,current,scope["device"],"new-delivery")
        self.assertEqual(call("status",t+123,ref=ref)["state"],"superseded")
        with self.assertRaises(TransitionError):
            call("commit",t+123,**body)
        next_item=call("discover",t+123)["assignments"][0]
        self.assertEqual(next_item["ref"]["generation"],ref["generation"]+1)
        self.assertEqual(next_item["envelope"]["snapshot"],env["snapshot"])
        with sqlite3.connect(self.config.sqlite_path) as db:
            expiry=db.execute("SELECT expires FROM channel_credentials WHERE fingerprint=?",(self.a[2],)).fetchone()[0]
        with self.assertRaises(ChannelDenied):
            call("discover",expiry)
        # Expired credential remains a retired identity after approved rotation,
        # not reactivated by a fresh grant. Real ceremony tested via mTLS elsewhere.
        with patch("time.time",return_value=expiry):
            started=self.core.channel.dispatch(self.rotated[2],"pair-start",{"nonce":str(uuid4())})
            session=self.auth.session(self.cookie_a.split("=",1)[1])
            self.core.pairing.browser_request(session,"pair-preview",{"code":started["code"]})
            approved=self.core.pairing.browser_request(session,"pair-approve",
                self.approval_body(started,rotate=scope["device"]))
            self.core.channel.dispatch(self.rotated[2],"pair-confirm",{"nonce":str(uuid4()),
                "code":started["code"],"confirmation":approved["confirmation"]})
            found=self.core.channel.dispatch(self.rotated[2],"discover",self.body())["assignments"][0]
            self.assertEqual(found,next_item)
            with self.assertRaises(ChannelDenied):
                self.core.channel.dispatch(self.a[2],"discover",self.body())

    def test_capacity_window_and_legacy_nonce_recovery(self):
        self.pair()
        t=int(time.time())
        cert=self.a[2]
        with sqlite3.connect(self.config.sqlite_path) as db:
            db.executemany("INSERT INTO lifecycle_nonces VALUES (?,?,?)",
                [(cert,str(uuid4()),t) for _ in range(MAX_NONCES)])
            db.executemany("INSERT INTO channel_nonces VALUES (?,?)",
                [(cert,str(uuid4())) for _ in range(MAX_NONCES)])
        with patch("time.time",return_value=t):
            with self.assertRaises(ChannelReplay):
                self.core.channel.dispatch(cert,"discover",self.body())
            with self.assertRaises(ChannelReplay):
                self.core.channel.dispatch(cert,"hello",{"nonce":str(uuid4()),"protocol_min":1,"protocol_max":1,"capabilities":fixture.CAPS})
        with patch("time.time",return_value=t+121):
            request=self.body()
            self.assertEqual(self.core.channel.dispatch(cert,"discover",request),{"assignments":[]})
            with self.assertRaises(ChannelReplay):
                self.core.channel.dispatch(cert,"discover",request)
            with self.assertRaises(ChannelReplay):
                self.core.channel.dispatch(cert,"discover",self.body(issued_at=t))
        with patch("time.time",return_value=t+120):
            with self.assertRaises(ChannelDenied):
                self.core.channel.dispatch(cert,"discover",self.body())
        with sqlite3.connect(self.config.sqlite_path) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM lifecycle_nonces").fetchone(),(1,))
            self.assertEqual(db.execute("SELECT count(*) FROM channel_nonces").fetchone(),(MAX_NONCES,))

    def test_pairing_capacity_collection_keeps_replay_history(self):
        t=int(time.time())
        nonce=str(uuid4())
        with sqlite3.connect(self.config.sqlite_path) as db:
            db.executemany("INSERT INTO pairing_requests(code_hash,fingerprint,start_nonce,expires) VALUES (?,?,?,?)",
                [(sha256(str(i).encode()).hexdigest(),self.a[2] if i==0 else sha256(("cert"+str(i)).encode()).hexdigest(),
                  nonce if i==0 else str(uuid4()),t+300) for i in range(4096)])
        with patch("time.time",return_value=t):
            with self.assertRaises(ChannelDenied):
                self.core.channel.dispatch(self.b[2],"pair-start",{"nonce":str(uuid4())})
        with patch("time.time",return_value=t+301):
            self.core.channel.dispatch(self.b[2],"pair-start",{"nonce":str(uuid4())})
            with self.assertRaises(ChannelReplay):
                self.core.channel.dispatch(self.a[2],"pair-start",{"nonce":nonce})
        with sqlite3.connect(self.config.sqlite_path) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM pairing_requests").fetchone(),(1,))
            self.assertEqual(db.execute("SELECT count(*) FROM pairing_nonce_history").fetchone(),(4096,))

    def test_schema_opt_in_and_no_downgrade(self):
        with self.assertRaises(StorageError):
            build_core(self.config,enable_companion=True,enable_channel=True,pairing_environment=ENV)
        self.pair()
        self.channel_post("discover",{"nonce":str(uuid4()),"protocol":1,"capabilities":CAPS},status=403)
        self.op("discover",status=403,capabilities=fixture.CAPS)
        with sqlite3.connect(self.config.sqlite_path) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(),(9,))
