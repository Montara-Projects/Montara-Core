"""Real mTLS on loopback, distinct Core process; no Engine or media transport."""
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from http.client import HTTPSConnection
import ipaddress
import json
import multiprocessing
from pathlib import Path
import ssl
import sqlite3
import tempfile
import time
import unittest
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from montara_core.bootstrap.channel import create_channel_server
from montara_core.bootstrap.config import Config
from montara_core.bootstrap.core import build_core
from montara_core.domain.channel import ChannelDenied
from montara_core.domain.companion import CAPABILITY, envelope_digest
from montara_core.domain.execution import Shot, ENGINE_VERSION, ENGINE_REVISION
from montara_core.domain.projects import InvalidValue
from montara_core.application.ports import StorageError

CAPS=[CAPABILITY,"relink.sha256.v1","receipt.v1"]


def name(label):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,label)])


def make_ca(root,label):
    key=ec.generate_private_key(ec.SECP256R1())
    now=datetime.now(timezone.utc)
    cert=(x509.CertificateBuilder().subject_name(name(label)).issuer_name(name(label))
          .public_key(key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=2))
          .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
          .sign(key,hashes.SHA256()))
    path=root/(label+".pem")
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return key,cert,path


def make_cert(root,label,ca,*,server=False,expired=False):
    key=ec.generate_private_key(ec.SECP256R1())
    now=datetime.now(timezone.utc)
    builder=(x509.CertificateBuilder().subject_name(name(label)).issuer_name(ca[1].subject)
             .public_key(key.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(now-timedelta(days=2))
             .not_valid_after(now+timedelta(days=-1 if expired else 1))
             .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
             .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if server else
                                                    ExtendedKeyUsageOID.CLIENT_AUTH]),critical=False))
    if server:
        builder=builder.add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),critical=False)
    cert=builder.sign(ca[0],hashes.SHA256())
    certpath,keypath=root/(label+".crt"),root/(label+".key")
    certpath.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    keypath.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
    keypath.chmod(0o600)
    return certpath,keypath,cert.fingerprint(hashes.SHA256()).hex()


def serve(config,cert,key,ca,pipe,stop):
    core=build_core(config,enable_companion=True,enable_channel=True)
    server=create_channel_server(core,cert,key,ca)
    server.timeout=.2
    pipe.send(server.server_port)
    pipe.close()
    try:
        while not stop.is_set():
            server.handle_request()
    finally:
        server.server_close()


class ChannelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        root=Path(tmp.name)
        ca=make_ca(root,"lab-ca")
        foreign=make_ca(root,"foreign-ca")
        cls.ca=ca[2]
        cls.foreign_ca=foreign[2]
        cls.server=make_cert(root,"server",ca,server=True)
        cls.a=make_cert(root,"device-a",ca)
        cls.b=make_cert(root,"device-b",ca)
        cls.c=make_cert(root,"device-c",ca)
        cls.rotated=make_cert(root,"rotated",ca)
        cls.unregistered=make_cert(root,"unregistered",ca)
        cls.foreign=make_cert(root,"foreign",foreign)
        cls.expired=make_cert(root,"expired",ca,expired=True)

    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        media,work,artifacts=(self.root/n for n in ("media","work","artifacts"))
        for p in (media,work,artifacts): p.mkdir()
        self.config=Config(sqlite_path=self.root/"db",media_root=media,workspace_root=work,artifact_root=artifacts)
        self.core=build_core(self.config,enable_companion=True,enable_channel=True)
        self.owner=self.core.projects.provision_account().id
        self.other=self.core.projects.provision_account().id
        self.project=self.core.projects.create_project(self.owner,"A").id
        self.project_b=self.core.projects.create_project(self.other,"B").id
        folder=media/self.project
        folder.mkdir()
        (folder/"camera.mp4").write_bytes(b"synthetic camera")
        (folder/"master.wav").write_bytes(b"synthetic master")
        _,cam,_=self.core.media.register_original(self.owner,self.project,"video","camera.mp4")
        _,master,_=self.core.media.register_original(self.owner,self.project,"audio","master.wav")
        recipe=self.core.media.save_recipe(self.owner,self.project,None,master.id,(Shot(cam.id,0,1000),))
        job=self.core.companion.create_job(self.owner,self.project,"job",recipe.id)
        self.ref=self.core.companion.claim(self.owner,job.id)
        self.device,self.device_b,self.device_c=(str(uuid4()) for _ in range(3))
        self.origin="https://editor.invalid"
        self.env="isolated"
        self.req="delivery"
        self.location=str(uuid4())
        self.exp=int(time.time())+3600
        for actor,project,device,cert in ((self.owner,self.project,self.device,self.a),
                                         (self.other,self.project_b,self.device_b,self.b),
                                         (self.owner,self.project,self.device_c,self.c)):
            self.core.channel.enroll(actor,project,device,self.origin,self.env,cert[2],self.exp,consent=True)
        self.core.channel.assign(self.owner,self.ref,self.device,self.req)
        self.addCleanup(self.stop_server)
        self.start_server()

    def start_server(self):
        ctx=multiprocessing.get_context("fork")
        parent,child=ctx.Pipe(duplex=False)
        self.stop=ctx.Event()
        self.process=ctx.Process(target=serve,args=(self.config,*self.server[:2],self.ca,child,self.stop))
        self.process.start()
        child.close()
        try:
            self.assertTrue(parent.poll(8),"Core server startup")
            self.port=parent.recv()
        finally: parent.close()

    def stop_server(self):
        self.stop.set()
        self.process.join(8)
        if self.process.is_alive():
            self.process.terminate()
            self.process.join(5)
            self.fail("Core process did not stop")
        self.assertEqual(self.process.exitcode,0)

    def context(self,cert,ca=None):
        context=ssl.create_default_context(cafile=str(ca or self.ca))
        context.minimum_version=ssl.TLSVersion.TLSv1_2
        if cert is not None: context.load_cert_chain(*cert[:2])
        return context

    def post(self,op,body,cert=None,*,headers=None,raw=None,ca=None,host="127.0.0.1"):
        if cert is None: cert=self.a
        context=self.context(None if cert is False else cert,ca)
        conn=HTTPSConnection(host,self.port,context=context,timeout=5)
        try:
            conn.request("POST","/companion/v1/"+op,body=json.dumps(body).encode() if raw is None else raw,
                         headers={"Content-Type":"application/json",**(headers or {})})
            response=conn.getresponse()
            return response.status,json.loads(response.read())
        finally: conn.close()

    def hello(self,cert=None,**kwargs):
        return self.post("hello",{"nonce":str(uuid4()),"protocol_min":1,"protocol_max":2,"capabilities":CAPS+["future.v2"]},cert,**kwargs)

    def body(self,**kwargs):
        return {"nonce":str(uuid4()),"protocol":1,"capabilities":CAPS,"ref":asdict(self.ref),**kwargs}

    def issue(self,cert=None):
        status,result=self.post("issue-execution",self.body(request_id=self.req),cert)
        self.assertEqual(status,200,result)
        return result

    def manifest(self,env):
        return {"schema":2,"job_id":self.ref.job_id,"task_id":self.ref.task_id,"attempt_id":self.ref.id,
            "generation":self.ref.generation,"recipe_revision_id":env["snapshot"]["recipe_revision_id"],
            "snapshot_sha256":env["snapshot_sha256"],"candidate":{"sha256":sha256(b"fake").hexdigest(),
                "size_bytes":4,"engine_version":ENGINE_VERSION,"engine_revision":ENGINE_REVISION},
            "stage_semantics":env["snapshot"]["stage_semantics"]}

    def commit_body(self,issued):
        env=issued["envelope"]
        return self.body(grant=issued["grant"],envelope_sha256=envelope_digest(env),
                         candidate_manifest=self.manifest(env),location_id=self.location)

    def test_tls_peer_and_server_verification(self):
        status,result=self.hello()
        self.assertEqual(status,200)
        self.assertEqual(result["scope"]["owner"],self.owner)
        self.assertEqual(result["scope"]["device"],self.device)
        self.assertEqual(set(result["capabilities"]),set(CAPS))
        self.assertEqual(self.hello(self.b)[1]["scope"]["owner"],self.other)
        self.assertEqual(self.hello(self.unregistered)[0],403)
        for cert,kwargs in ((False,{}),(self.foreign,{}),(self.expired,{}),(self.a,{"ca":self.foreign_ca}),
                            (self.a,{"host":"localhost"})):
            with self.assertRaises((ssl.SSLError,ConnectionError,OSError)):
                self.hello(cert,**kwargs)

    def test_assignment_and_copied_grant(self):
        for cert in (self.b,self.c):
            self.assertEqual(self.post("issue-execution",self.body(request_id=self.req),cert)[0],403)
        self.assertEqual(self.post("issue-execution",self.body(request_id="wrong"))[0],403)
        issued=self.issue()
        for cert in (self.b,self.c):
            self.assertEqual(self.post("commit",self.commit_body(issued),cert)[0],403)
        self.assertEqual(self.post("authorize-execution",self.body(grant=issued["grant"],
            envelope_sha256=envelope_digest(issued["envelope"])))[0],200)
        with self.assertRaises(ChannelDenied):
            self.core.companion.issue_execution(self.owner,self.ref,self.device,self.origin,self.env,self.req,now=int(time.time()))
        self.assertEqual(self.post("commit",self.commit_body(issued))[0],200)

    def test_replay_rotation_restart_receipt(self):
        issued=self.issue()
        body=self.commit_body(issued)
        status,receipt=self.post("commit",body)
        self.assertEqual(status,200,receipt)
        self.assertEqual(self.post("commit",body)[0],409)
        self.stop_server()
        self.start_server()
        self.assertEqual(self.post("commit",body)[0],409)
        self.core.channel.rotate(self.owner,self.device,self.rotated[2],self.exp,consent=True)
        self.assertEqual(self.hello()[0],403)
        self.assertEqual(self.post("commit",self.commit_body(issued),self.rotated)[0],409)
        status,result=self.post("issue-receipt",self.body(request_id=self.req,capabilities=["receipt.v1"]),self.rotated)
        self.assertEqual(status,200,result)
        read=self.body(grant=result["grant"],capabilities=["receipt.v1"])
        self.assertEqual(self.post("read-receipt",read,self.rotated),(200,receipt))
        self.core.channel.revoke(self.owner,self.device)
        self.assertEqual(self.post("read-receipt",self.body(grant=result["grant"]),self.rotated)[0],403)
        with sqlite3.connect(self.config.sqlite_path) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM companion_deliveries WHERE receipt IS NOT NULL").fetchone(),(1,))
        self.assertNotIn(str(self.root),json.dumps(receipt))

    def test_transport_and_context_rejection(self):
        for header in ({"Host":"evil.invalid"},{"Origin":"https://editor.invalid"},{"Cookie":"session=secret"},
                       {"Authorization":"Bearer copied"},{"Forwarded":"host=evil"},{"Transfer-Encoding":"chunked"}):
            self.assertEqual(self.hello(headers=header)[0],403)
        for extra in ({"actor":self.owner},{"now":0},{"device_id":self.device},{"origin":self.origin},{"path":"/secret"}):
            self.assertEqual(self.post("issue-execution",self.body(request_id=self.req,**extra))[0],400)
        self.assertEqual(self.post("issue-execution",self.body(request_id=self.req,capabilities=["receipt.v1"]))[0],403)
        self.assertEqual(self.post("issue-execution",self.body(request_id=self.req,protocol=2))[0],400)
        self.assertEqual(self.post("hello",{},raw=b'{"nonce":"a","nonce":"b"}')[0],400)
        self.assertEqual(self.post("hello",{},raw=b"x"*65537)[0],413)
        self.assertEqual(self.post("issue-execution",self.body(request_id=self.req))[0],200)

    def test_consent_expiry_and_cancel(self):
        with self.assertRaises(InvalidValue):
            self.core.channel.enroll(self.owner,self.project,str(uuid4()),self.origin,self.env,self.unregistered[2],self.exp)
        with self.assertRaises(ChannelDenied):
            self.core.channel.enroll(self.other,self.project,str(uuid4()),self.origin,self.env,self.unregistered[2],self.exp,consent=True)
        issued=self.issue()
        self.core.jobs.cancel(self.owner,self.ref.job_id,self.ref.generation,self.ref.id)
        self.assertEqual(self.post("commit",self.commit_body(issued))[0],409)
        # Expire registry credential independently of the TLS certificate.
        with sqlite3.connect(self.config.sqlite_path) as db:
            db.execute("UPDATE channel_credentials SET expires=? WHERE fingerprint=?",(int(time.time())-1,self.a[2]))
        self.assertEqual(self.hello()[0],403)

    def test_expired_grant_and_revalidate_after_authentication(self):
        issued=self.issue()
        with sqlite3.connect(self.config.sqlite_path) as db:
            db.execute("UPDATE companion_grants SET expires=?",(int(time.time())-1,))
        self.assertEqual(self.post("commit",self.commit_body(issued))[0],409)
        issued=self.issue()
        # Simulate the narrow race: mTLS peer was authenticated and nonce
        # consumed, then the operator rotated before the domain transaction.
        store=self.core.channel._store
        peer=store.consume_channel_nonce(self.a[2],str(uuid4()))
        self.core.channel.rotate(self.owner,self.device,self.rotated[2],self.exp,consent=True)
        with self.assertRaises(ChannelDenied):
            store.commit_companion(self.owner,self.ref,self.device,self.origin,self.env,issued["grant"],
                envelope_digest(issued["envelope"]),self.manifest(issued["envelope"]),self.location,
                int(time.time()),peer=peer)
        peer=store.consume_channel_nonce(self.rotated[2],str(uuid4()))
        with self.assertRaises(ChannelDenied):
            store.issue_companion(self.owner,self.ref,self.device,"https://wrong.invalid",self.env,
                self.req,int(time.time()),120,"execute",peer=peer)
        current=self.issue(self.rotated)
        self.assertEqual(self.post("commit",self.commit_body(current),self.rotated)[0],200)

    def test_schema_isolation(self):
        with self.assertRaises(StorageError):
            build_core(self.config,enable_companion=True)
        with sqlite3.connect(self.config.sqlite_path) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(),(7,))
