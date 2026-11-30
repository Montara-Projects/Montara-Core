"""OIDC/PKCE/JWT + real mTLS pairing. Metadata-only, no Engine or real media."""
from dataclasses import asdict, replace
from hashlib import sha256
from http.client import HTTPSConnection
import json
import multiprocessing
from pathlib import Path
import secrets
import sqlite3
import ssl
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit
from uuid import uuid4

from montara_core.adapters.oidc import OIDCProvider
from montara_core.api.authenticated import create_authenticated_server, SESSION, LOGIN
from montara_core.application.identity import AuthenticationService
from montara_core.application.ports import StorageError
from montara_core.bootstrap.channel import create_channel_server
from montara_core.bootstrap.config import Config
from montara_core.bootstrap.core import build_core
from montara_core.domain.channel import ChannelDenied
from montara_core.domain.companion import envelope_digest
from montara_core.domain.execution import Shot, ENGINE_VERSION, ENGINE_REVISION
from test_companion_channel import CAPS, make_ca, make_cert
from test_oidc_http import TestIdP

ENV = "isolated"


def serve_pairing_channel(config,cert,key,ca,pipe,stop):
    # Separate process, no local media/workspace/artifact roots.
    core=build_core(config,enable_companion=True,enable_channel=True,pairing_environment=ENV)
    server=create_channel_server(core,cert,key,ca)
    server.timeout=.2
    pipe.send(server.server_port)
    pipe.close()
    try:
        while not stop.is_set():
            server.handle_request()
    finally:
        server.server_close()


class PairingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        root=Path(tmp.name)
        ca=make_ca(root,"pairing-ca")
        foreign=make_ca(root,"foreign-ca")
        cls.ca=ca[2]
        cls.server_cert=make_cert(root,"server",ca,server=True)
        cls.a=make_cert(root,"device-a",ca)
        cls.b=make_cert(root,"device-b",ca)
        cls.rotated=make_cert(root,"rotated",ca)
        cls.second_rotation=make_cert(root,"second-rotation",ca)
        cls.foreign=make_cert(root,"foreign",foreign)
        cls.expired=make_cert(root,"expired",ca,expired=True)
        cls.idp=TestIdP(root)
        cls.idp.browser_enabled=True
        cls.addClassCleanup(cls.idp.close)

    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        media,work,artifacts=(self.root/n for n in ("media","work","artifacts"))
        for p in (media,work,artifacts):
            p.mkdir()
        secret=self.root/"secret"
        secret.write_text(self.idp.secret)
        secret.chmod(0o600)
        self.settings=self.idp.settings(secret)
        self.config=Config(sqlite_path=self.root/"core.db",media_root=media,workspace_root=work,
                           artifact_root=artifacts,oidc=self.settings)
        self.core=build_core(self.config,enable_companion=True,enable_channel=True,pairing_environment=ENV)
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
        self.assertNotEqual(self.owner_a,self.owner_b)
        self.project_a=self.core.projects.create_project(self.owner_a,"fixture A").id
        self.project_b=self.core.projects.create_project(self.owner_b,"fixture B").id

    def close_browser(self):
        self.browser.shutdown()
        self.browser.server_close()
        self.browser_thread.join(timeout=5)

    def start_channel(self):
        ctx=multiprocessing.get_context("spawn")
        parent,child=ctx.Pipe(duplex=False)
        self.stop=ctx.Event()
        config=replace(self.config,media_root=None,workspace_root=None,artifact_root=None)
        self.process=ctx.Process(target=serve_pairing_channel,
            args=(config,*self.server_cert[:2],self.ca,child,self.stop))
        self.process.start()
        child.close()
        try:
            self.assertTrue(parent.poll(10),"pairing Core startup")
            self.channel_port=parent.recv()
        finally:
            parent.close()

    def stop_channel(self):
        self.stop.set()
        self.process.join(8)
        if self.process.is_alive():
            self.process.terminate()
            self.process.join(5)
            self.fail("channel process did not stop")
        self.assertEqual(self.process.exitcode,0)

    def request_browser(self,method,path,*,cookie=None,body=None,origin=True):
        # TLS verifies the fixture endpoint IP; Host is the configured logical
        # editor origin, as in the existing trusted-proxy browser boundary.
        headers={"Host":urlsplit(self.settings.public_origin).netloc}
        if cookie:
            headers["Cookie"]=cookie
        if body is not None:
            headers["Content-Type"]="application/json"
            if origin:
                headers["Origin"]=self.settings.public_origin
        conn=HTTPSConnection("127.0.0.1",self.browser.server_port,
                             context=ssl.create_default_context(cafile=str(self.ca)),timeout=5)
        try:
            conn.request(method,path,body=json.dumps(body).encode() if body is not None else None,headers=headers)
            response=conn.getresponse()
            return response.status,response.headers,response.read()
        finally:
            conn.close()

    def login(self,subject,old_cookie=None):
        status,headers,_=self.request_browser("GET","/auth/login",cookie=old_cookie)
        self.assertEqual(status,303)
        pending=headers["Set-Cookie"].split(";",1)[0]
        authorize=urlsplit(headers["Location"])
        conn=HTTPSConnection(authorize.hostname,authorize.port,context=self.idp.context,timeout=5)
        try:
            conn.request("GET",authorize.path+"?"+authorize.query,headers={"Cookie":"fixture-subject="+subject})
            result=conn.getresponse()
            self.assertEqual(result.status,303)
            callback=urlsplit(result.headers["Location"])
            result.read()
        finally:
            conn.close()
        cookie=pending+("; "+old_cookie if old_cookie else "")
        status,headers,_=self.request_browser("GET",callback.path+"?"+callback.query,cookie=cookie)
        self.assertEqual(status,303)
        self.assertEqual(headers["Location"],"/api/me")
        session=next(c.split(";",1)[0] for c in headers.get_all("Set-Cookie") if c.startswith(SESSION+"="))
        status,_,raw=self.request_browser("GET","/api/me",cookie=session)
        self.assertEqual(status,200)
        info=json.loads(raw)
        return session,info["account_id"],info["session_context"]

    def browser_post(self,operation,body,cookie=None,context=None,status=200,origin=True):
        if cookie is None: cookie=self.cookie_a
        if context is None: context=self.context_a
        actual,headers,raw=self.request_browser("POST","/api/companion/"+operation,cookie=cookie,
             body={**body,"session_context":context},origin=origin)
        self.assertEqual(actual,status,operation)
        self.assertEqual(headers["Cache-Control"],"no-store")
        return json.loads(raw)

    def channel_post(self,operation,body,cert=None,status=200,headers=None):
        cert=self.a if cert is None else cert
        context=ssl.create_default_context(cafile=str(self.ca))
        if cert is not False:
            context.load_cert_chain(*cert[:2])
        conn=HTTPSConnection("127.0.0.1",self.channel_port,context=context,timeout=5)
        try:
            conn.request("POST","/companion/v1/"+operation,body=json.dumps(body).encode(),
                         headers={"Content-Type":"application/json",**(headers or {})})
            response=conn.getresponse()
            actual=response.status
            raw=response.read()
            self.assertEqual(actual,status,operation)
            return json.loads(raw)
        finally: conn.close()

    def start(self,cert=None,nonce=None,status=200):
        return self.channel_post("pair-start",{"nonce":nonce or str(uuid4())},cert,status)

    def preview(self,started,**kwargs):
        return self.browser_post("pair-preview",{"code":started["code"]},**kwargs)

    def approval_body(self,started,project=None,rotate=None,**changes):
        return {"code":started["code"],"fingerprint":started["fingerprint"],
                "project_id":project or self.project_a,"consent":True,"rotate_device_id":rotate,**changes}

    def approve(self,started,project=None,rotate=None,**kwargs):
        return self.browser_post("pair-approve",self.approval_body(started,project,rotate),**kwargs)

    def confirm(self,started,approved,cert=None,status=200,nonce=None):
        return self.channel_post("pair-confirm",{"nonce":nonce or str(uuid4()),"code":started["code"],
                                "confirmation":approved["confirmation"]},cert,status)

    def hello(self,cert=None,status=200):
        return self.channel_post("hello",{"nonce":str(uuid4()),"protocol_min":1,
               "protocol_max":2,"capabilities":CAPS},cert,status)

    def pair(self,cert=None,project=None,rotate=None,**kwargs):
        started=self.start(cert)
        self.preview(started,**kwargs)
        approved=self.approve(started,project,rotate,**kwargs)
        scope=self.confirm(started,approved,cert)["scope"]
        self.assertEqual(scope,approved["scope"])
        return scope

    def job(self):
        # Explicit trusted synthetic catalog provision only. Device channel
        # has no roots and cannot register or transmit media.
        folder=self.config.media_root/self.project_a
        folder.mkdir()
        (folder/"camera.mp4").write_bytes(b"synthetic metadata fixture")
        (folder/"master.wav").write_bytes(b"synthetic audio fixture")
        _,cam,_=self.core.media.register_original(self.owner_a,self.project_a,"video","camera.mp4")
        _,master,_=self.core.media.register_original(self.owner_a,self.project_a,"audio","master.wav")
        recipe=self.core.media.save_recipe(self.owner_a,self.project_a,None,master.id,(Shot(cam.id,0,1000),))
        job=self.core.companion.create_job(self.owner_a,self.project_a,"local-job",recipe.id)
        ref=self.core.companion.claim(self.owner_a,job.id)
        # Source bytes no longer needed by Core for portable metadata.
        for p in folder.iterdir():
            p.unlink()
        folder.rmdir()
        return ref

    def operation(self,ref,**kwargs):
        return {"nonce":str(uuid4()),"protocol":1,"capabilities":CAPS,"ref":asdict(ref),**kwargs}

    def test_two_owners_pair_assign_commit_rotate_reconcile_and_revoke(self):
        self.hello(status=403)
        start_nonce=str(uuid4())
        started=self.start(nonce=start_nonce)
        self.assertEqual(started["fingerprint"],self.a[2])
        self.start(nonce=start_nonce,status=409)
        self.preview(started)
        self.preview(started,cookie=self.cookie_b,context=self.context_b,status=403)
        self.approve(started,project=self.project_b,status=403)
        self.browser_post("pair-approve",self.approval_body(started,consent=False),status=403)
        self.browser_post("pair-approve",self.approval_body(started,fingerprint=self.b[2]),status=403)
        approved=self.approve(started)
        self.approve(started,status=403)
        with sqlite3.connect(self.config.sqlite_path) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM channel_devices").fetchone(),(0,))
        self.confirm(started,approved,self.b,status=403)
        self.confirm(started,{"confirmation":secrets.token_urlsafe(32)},status=403)
        self.confirm(started,approved,nonce=start_nonce,status=409)
        scope=self.confirm(started,approved)["scope"]
        self.assertEqual(scope,approved["scope"])
        self.assertEqual(scope["owner"],self.owner_a)
        self.assertEqual(scope["project"],self.project_a)
        self.assertEqual(scope["environment"],ENV)
        self.assertEqual(scope["origin"],self.settings.public_origin)
        self.confirm(started,approved,status=403)
        self.stop_channel()
        self.start_channel()
        self.assertEqual(self.hello()["scope"],scope)
        self.confirm(started,approved,status=403)
        b=self.pair(self.b,project=self.project_b,cookie=self.cookie_b,context=self.context_b)
        self.assertEqual(b["owner"],self.owner_b)
        self.assertNotEqual(b["device"],scope["device"])
        ref=self.job()
        req="delivery"
        assignment={"device_id":scope["device"],"ref":asdict(ref),"request_id":req,"consent":True}
        self.browser_post("assign",assignment,cookie=self.cookie_b,context=self.context_b,status=403)
        self.channel_post("issue-execution",self.operation(ref,request_id=req),status=403)
        self.browser_post("assign",assignment)
        self.channel_post("issue-execution",self.operation(ref,request_id=req),self.b,status=403)
        issued=self.channel_post("issue-execution",self.operation(ref,request_id=req))
        envelope=issued["envelope"]
        grant=issued["grant"]
        self.assertEqual(envelope["scope"]["device"],scope["device"])
        digest=envelope_digest(envelope)
        self.channel_post("authorize-execution",self.operation(ref,grant=grant,envelope_sha256=digest))
        manifest={"schema":2,"job_id":ref.job_id,"task_id":ref.task_id,"attempt_id":ref.id,
            "generation":ref.generation,"recipe_revision_id":envelope["snapshot"]["recipe_revision_id"],
            "snapshot_sha256":envelope["snapshot_sha256"],"candidate":{"sha256":sha256(b"synthetic").hexdigest(),
            "size_bytes":9,"engine_version":ENGINE_VERSION,"engine_revision":ENGINE_REVISION},
            "stage_semantics":envelope["snapshot"]["stage_semantics"]}
        body=self.operation(ref,grant=grant,envelope_sha256=digest,candidate_manifest=manifest,location_id=str(uuid4()))
        self.channel_post("commit",body,self.b,status=403)
        receipt=self.channel_post("commit",body)
        rotated=self.pair(self.rotated,rotate=scope["device"])
        self.assertEqual(rotated,scope)
        self.hello(status=403)
        self.channel_post("commit",{**body,"nonce":str(uuid4())},self.rotated,status=409)
        self.stop_channel()
        self.start_channel()
        read=self.channel_post("issue-receipt",self.operation(ref,request_id=req,capabilities=["receipt.v1"]),self.rotated)
        recovered=self.channel_post("read-receipt",self.operation(ref,grant=read["grant"],capabilities=["receipt.v1"]),self.rotated)
        self.assertEqual(receipt,recovered)
        self.browser_post("revoke",{"device_id":scope["device"],"consent":True},
                          cookie=self.cookie_b,context=self.context_b,status=403)
        self.browser_post("revoke",{"device_id":scope["device"],"consent":False},status=403)
        self.browser_post("revoke",{"device_id":scope["device"],"consent":True})
        self.hello(self.rotated,status=403)
        self.channel_post("read-receipt",self.operation(ref,grant=read["grant"]),self.rotated,status=403)
        with sqlite3.connect(self.config.sqlite_path) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM companion_deliveries WHERE receipt IS NOT NULL").fetchone(),(1,))
            self.assertEqual(db.execute("SELECT count(*) FROM artifact_publications").fetchone(),(0,))
            dump="\n".join(db.iterdump())
            for secret in (started["code"],approved["confirmation"],self.context_a,grant,read["grant"],self.cookie_a):
                self.assertNotIn(secret,dump)
        self.assertFalse(list(self.config.artifact_root.iterdir()))
        self.assertFalse(list(self.config.workspace_root.iterdir()))

    def test_stale_context_preview_and_login_expiry(self):
        started=self.start()
        self.preview(started)
        self.browser_post("pair-approve",self.approval_body(started),origin=False,status=401)
        self.browser_post("pair-approve",self.approval_body(started,actor=self.owner_a),status=400)
        # Same browser cookies rotate to B; stale A tab still submits its old context.
        cookie_b,owner_b,context_b=self.login("owner-b",self.cookie_a)
        self.assertEqual(owner_b,self.owner_b)
        self.approve(started,cookie=cookie_b,context=self.context_a,status=409)
        self.approve(started,cookie=cookie_b,context=context_b,status=403)
        self.approve(started,status=401)
        cookie_a,owner_a,context_a=self.login("owner-a",cookie_b)
        self.assertEqual(owner_a,self.owner_a)
        self.approve(started,cookie=cookie_a,context=context_a,status=403)
        self.preview(started,cookie=cookie_a,context=context_a,status=403)
        with patch("montara_core.application.identity.time.monotonic",return_value=time.monotonic()+3601):
            self.approve(started,cookie=cookie_a,context=context_a,status=401)
        with sqlite3.connect(self.config.sqlite_path) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM channel_devices").fetchone(),(0,))
            self.assertEqual(db.execute("SELECT count(*) FROM pairing_requests WHERE confirmation_hash IS NOT NULL").fetchone(),(0,))

    def test_expiry_replay_and_tls_proof(self):
        for cert in (False,self.foreign,self.expired):
            with self.assertRaises((ssl.SSLError,ConnectionError,OSError)):
                self.start(cert)
        with self.assertRaises(ssl.SSLError):
            self.start((self.a[0],self.b[1],self.a[2]))
        nonce=str(uuid4())
        started=self.start(nonce=nonce)
        self.preview(started)
        with sqlite3.connect(self.config.sqlite_path) as db:
            db.execute("UPDATE pairing_requests SET expires=?",(int(time.time())-1,))
        self.approve(started,status=403)
        self.start(nonce=nonce,status=409)
        fresh=self.start()
        self.preview(fresh)
        approved=self.approve(fresh)
        with sqlite3.connect(self.config.sqlite_path) as db:
            db.execute("UPDATE pairing_requests SET expires=?",(int(time.time())-1,))
        self.confirm(fresh,approved,status=403)
        self.hello(status=403)

    def test_rotation_race_and_revocation(self):
        scope=self.pair()
        first=self.start(self.rotated)
        second=self.start(self.second_rotation)
        self.preview(first)
        self.preview(second)
        a=self.approve(first,rotate=scope["device"])
        b=self.approve(second,rotate=scope["device"])
        self.assertEqual(self.confirm(first,a,self.rotated)["scope"],scope)
        self.confirm(second,b,self.second_rotation,status=403)
        self.hello(self.second_rotation,status=403)
        self.browser_post("revoke",{"device_id":scope["device"],"consent":True})
        self.confirm(second,b,self.second_rotation,status=403)
        self.hello(self.rotated,status=403)
        with self.assertRaises(ChannelDenied):
            self.core.channel.enroll(self.owner_a,self.project_a,str(uuid4()),self.settings.public_origin,
                ENV,self.second_rotation[2],int(time.time())+120,consent=True)

    def test_schema_isolation_and_no_h2_media_routes(self):
        with self.assertRaises(StorageError):
            build_core(self.config,enable_companion=True,enable_channel=True)
        with self.assertRaises(StorageError):
            build_core(self.config,enable_companion=True,enable_channel=True,pairing_environment="different")
        with sqlite3.connect(self.config.sqlite_path) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(),(8,))
        status,_,_=self.request_browser("POST",f"/api/projects/{self.project_a}/media",cookie=self.cookie_a,
             body={"kind":"video","locator":"secret.mp4","session_context":self.context_a})
        self.assertEqual(status,404)
        old=replace(self.config,sqlite_path=self.root/"old.db",oidc=None)
        legacy=build_core(old,enable_companion=True,enable_channel=True)
        actor=legacy.projects.provision_account().id
        project=legacy.projects.create_project(actor,"operator").id
        legacy.channel.enroll(actor,project,str(uuid4()),self.settings.public_origin,ENV,
                              self.a[2],int(time.time())+120,consent=True)
        with self.assertRaises(StorageError):
            build_core(replace(old,oidc=self.settings),enable_companion=True,enable_channel=True,
                       pairing_environment=ENV)
        with sqlite3.connect(old.sqlite_path) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(),(7,))
        clean=replace(old,sqlite_path=self.root/"clean.db")
        legacy=build_core(clean,enable_companion=True,enable_channel=True)
        upgraded=build_core(replace(clean,oidc=self.settings),enable_companion=True,enable_channel=True,
                            pairing_environment=ENV)
        self.assertIsNotNone(upgraded.pairing)
        with sqlite3.connect(clean.sqlite_path) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(),(8,))
