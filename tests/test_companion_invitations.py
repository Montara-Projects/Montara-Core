"""H3.9b authority delta, real OIDC and mTLS with synthetic issuer fixture.

Production/laboratory signer implementation belongs to Efrain. This test-only
signer exercises the same trusted port with real CSR and leaf certificates.
"""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from http.client import HTTPSConnection
from urllib.parse import urlsplit
import json
from pathlib import Path
import secrets
import sqlite3
import ssl
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID
from montara_core.adapters.oidc import OIDCProvider
from montara_core.api.authenticated import create_authenticated_server
from montara_core.application.identity import AuthenticationService
from montara_core.application.ports import StorageError
from montara_core.bootstrap.channel import create_remote_channel_server
from montara_core.bootstrap.config import Config
from montara_core.bootstrap.core import build_core
from montara_core.domain.companion import envelope_digest
from test_companion_channel import make_ca, make_cert, name
import test_companion_remote_channel as transport
from test_companion_remote_channel import SERVICE, service_cert, FUNCTIONAL
from test_oidc_http import TestIdP
import test_companion_lifecycle as fixture


def spki(key):
    return sha256(key.public_bytes(serialization.Encoding.DER,
                                   serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()


class FixtureIssuer:
    def __init__(self,ca):
        self.ca=ca
        self.signatures=0

    def inspect(self,csr_pem):
        csr=x509.load_pem_x509_csr(csr_pem.encode("ascii"))
        key=csr.public_key()
        if (not csr.is_signature_valid or not isinstance(key,ec.EllipticCurvePublicKey)
                or not isinstance(key.curve,ec.SECP256R1)
                or not isinstance(csr.signature_hash_algorithm,hashes.SHA256)
                or len(csr.extensions)):
            raise ValueError("fixture CSR denied")
        return spki(key)

    def issue(self,csr_pem,*,now,expires_at):
        digest=self.inspect(csr_pem)
        csr=x509.load_pem_x509_csr(csr_pem.encode("ascii"))
        key,ca,_=self.ca
        begin=datetime.fromtimestamp(now,timezone.utc)
        end=datetime.fromtimestamp(expires_at,timezone.utc)
        if not ca.not_valid_before_utc<=begin<end<=ca.not_valid_after_utc:
            raise ValueError("fixture CA expiry")
        cert=(x509.CertificateBuilder().subject_name(name("fixture-client")).issuer_name(ca.subject)
              .public_key(csr.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(max(ca.not_valid_before_utc,begin-timedelta(seconds=30))).not_valid_after(end)
              .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
              .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),critical=False)
              .sign(key,hashes.SHA256()))
        self.signatures+=1
        return {"certificate":cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
                "certificate_sha256":cert.fingerprint(hashes.SHA256()).hex(),
                "spki_sha256":digest,"expires_at":expires_at}


class InvitationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        root=Path(temp.name)
        server_ca=make_ca(root,"invitation-server-ca")
        cls.ca=server_ca[2]
        cls.server_cert=make_cert(root,"browser",server_ca,server=True)
        cls.service_cert=service_cert(root,"service",server_ca)
        # Longer-lived synthetic client CA so expiry/renewal can be checked
        # using Core's controlled clock without waiting a day.
        key=ec.generate_private_key(ec.SECP256R1())
        now=datetime.now(timezone.utc)
        subject=name("invitation-client-ca")
        ca=(x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=4))
            .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
            .sign(key,hashes.SHA256()))
        capath=root/"client-ca.pem"
        capath.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
        cls.client_ca=(key,ca,capath)
        cls.a=make_cert(root,"legacy-a",cls.client_ca)
        cls.b=make_cert(root,"legacy-b",cls.client_ca)
        cls.idp=TestIdP(root)
        cls.idp.browser_enabled=True
        cls.addClassCleanup(cls.idp.close)

    close_browser=fixture.LifecycleTests.close_browser
    request_browser=fixture.LifecycleTests.request_browser
    login=fixture.LifecycleTests.login
    browser_post=fixture.LifecycleTests.browser_post
    serve=transport.RemoteChannelTests.serve
    stop_channel=transport.RemoteChannelTests.stop_channel
    context=transport.RemoteChannelTests.context
    post=transport.RemoteChannelTests.post
    channel_post=transport.RemoteChannelTests.channel_post
    hello_body=transport.RemoteChannelTests.hello_body
    hello=fixture.LifecycleTests.hello
    start=fixture.LifecycleTests.start
    preview=fixture.LifecycleTests.preview
    approval_body=fixture.LifecycleTests.approval_body
    approve=fixture.LifecycleTests.approve
    confirm=fixture.LifecycleTests.confirm
    pair=fixture.LifecycleTests.pair
    body=fixture.LifecycleTests.body
    op=fixture.LifecycleTests.op
    register=fixture.LifecycleTests.register
    assignment=fixture.LifecycleTests.assignment
    manifest=staticmethod(fixture.LifecycleTests.manifest)

    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        secret=self.root/"secret"
        secret.write_text(self.idp.secret)
        secret.chmod(0o600)
        self.settings=self.idp.settings(secret)
        self.config=Config(sqlite_path=self.root/"core.db",oidc=self.settings)
        self.issuer=FixtureIssuer(self.client_ca)
        self.core=self.build()
        provider=OIDCProvider(self.settings,self.idp.secret,ssl_context=self.idp.context)
        self.auth=AuthenticationService(self.core.identity,provider,
            admitted={(self.idp.issuer,s) for s in ("owner-a","owner-b")})
        self.browser=create_authenticated_server(0,self.settings.public_origin,self.core,self.auth)
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(*self.server_cert[:2])
        self.browser.socket=tls.wrap_socket(self.browser.socket,server_side=True)
        self.browser_thread=threading.Thread(target=self.browser.serve_forever,daemon=True)
        self.browser_thread.start()
        self.addCleanup(self.close_browser)
        self.servers=[]
        self.remote_server=self.serve(create_remote_channel_server(self.core,*self.service_cert,self.client_ca[2],
                    service_name=SERVICE,limits=FUNCTIONAL))
        self.addCleanup(self.stop_channel)
        self.cookie_a,self.owner_a,self.context_a=self.login("owner-a")
        self.cookie_b,self.owner_b,self.context_b=self.login("owner-b")
        self.project_a=self.core.projects.create_project(self.owner_a,"A").id
        self.project_b=self.core.projects.create_project(self.owner_b,"B").id

    def build(self):
        return build_core(self.config,enable_companion=True,enable_channel=True,
            pairing_environment=fixture.ENV,enable_lifecycle=True,certificate_issuer=self.issuer)

    def invite(self,project=None,rotate=None,**kwargs):
        return self.browser_post("invite",{"project_id":project or self.project_a,
            "rotate_device_id":rotate,"consent":True},**kwargs)

    def local_request(self,invite):
        key=ec.generate_private_key(ec.SECP256R1())
        csr=(x509.CertificateSigningRequestBuilder().subject_name(x509.Name([]))
             .sign(key,hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode("ascii"))
        secret=secrets.token_urlsafe(32)
        body={"invitation":invite["invitation"],"csr":csr,"csr_sha256":sha256(csr.encode("ascii")).hexdigest(),
              "confirmation_sha256":sha256(secret.encode("ascii")).hexdigest(),"consent":True}
        return body,key,secret

    def issue(self,request,**kwargs):
        return self.browser_post("invite-approve",request,**kwargs)

    def discard_approval(self,request):
        conn=HTTPSConnection("127.0.0.1",self.browser.server_port,
                             context=ssl.create_default_context(cafile=str(self.ca)),timeout=5)
        try:
            conn.request("POST","/api/companion/invite-approve",
                         json.dumps({**request,"session_context":self.context_a}).encode(),
                         {"Host":urlsplit(self.settings.public_origin).netloc,"Cookie":self.cookie_a,
                          "Origin":self.settings.public_origin,"Content-Type":"application/json"})
            response=conn.getresponse()
            self.assertEqual(response.status,200)
            # Do not read the response body. The browser must recover exactly.
        finally:
            conn.close()

    def discard_activation(self,invite,secret,cert):
        conn=transport.NamedConnection(self.remote_server.server_address,SERVICE,self.context(cert))
        try:
            body={"nonce":str(uuid4()),"code":invite["invitation"],"confirmation":secret}
            conn.request("POST","/companion/v1/pair-confirm",json.dumps(body).encode(),
                         {"Host":SERVICE,"Content-Type":"application/json"})
            response=conn.getresponse()
            self.assertEqual(response.status,200)
        finally:
            conn.close()

    def materialize(self,approved,key):
        folder=self.root/str(uuid4())
        folder.mkdir(mode=0o700)
        certfile,keyfile=folder/"device.crt",folder/"device.key"
        certfile.write_text(approved["certificate"],encoding="ascii")
        keyfile.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption()))
        keyfile.chmod(0o600)
        cert=x509.load_pem_x509_certificate(certfile.read_bytes())
        self.assertEqual(cert.fingerprint(hashes.SHA256()).hex(),approved["certificate_sha256"])
        self.assertEqual(spki(cert.public_key()),spki(key.public_key()))
        self.assertEqual(int(cert.not_valid_after_utc.timestamp()),approved["expires_at"])
        return certfile,keyfile,approved["certificate_sha256"]

    def activate(self,invite,secret,cert,status=200,nonce=None):
        return self.channel_post("pair-confirm",{"nonce":nonce or str(uuid4()),
            "code":invite["invitation"],"confirmation":secret},cert,status)

    def link(self,project=None,rotate=None,**kwargs):
        invite=self.invite(project,rotate,**kwargs)
        request,key,secret=self.local_request(invite)
        approved=self.issue(request,**kwargs)
        cert=self.materialize(approved,key)
        self.assertEqual(self.activate(invite,secret,cert)["scope"],invite["scope"])
        self.assertEqual(self.post("hello",self.hello_body(),cert)[1]["scope"],invite["scope"])
        return invite["scope"],cert,approved

    def test_owner_approval_csr_and_activation_recovery(self):
        self.invite(project=self.project_b,status=403)
        invite=self.invite()
        self.assertEqual(invite["scope"]["owner"],self.owner_a)
        request,key,secret=self.local_request(invite)
        self.issue(request,cookie=self.cookie_b,context=self.context_b,status=403)
        self.issue(request,context=self.context_b,status=409)
        self.issue({**request,"consent":False},status=403)
        self.issue({**request,"csr_sha256":"a"*64},status=400)
        bad="not a CSR"
        self.issue({**request,"csr":bad,"csr_sha256":sha256(bad.encode()).hexdigest()},status=400)
        self.assertEqual(self.issuer.signatures,0)
        self.discard_approval(request)
        approved=self.issue(request)
        self.assertEqual(approved["scope"],invite["scope"])
        self.assertEqual(self.issue(request),approved)
        self.assertEqual(self.issuer.signatures,1)
        self.issue({**request,"confirmation_sha256":"b"*64},status=403)
        cert=self.materialize(approved,key)
        with sqlite3.connect(self.config.sqlite_path) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM channel_devices").fetchone(),(0,))
        self.assertEqual(self.post("hello",self.hello_body(),cert)[0],403)
        self.start(cert,status=403)
        self.activate(invite,secret,self.a,status=403)
        self.activate(invite,secrets.token_urlsafe(32),cert,status=403)
        # Reopening Core between issue and confirmation must not lose state.
        reopened=self.build()
        self.assertEqual(reopened.pairing.browser_request(
            self.auth.session(self.cookie_a.split("=",1)[1]),"invite-approve",request),approved)
        # Drop the response body and reconcile by authenticated hello.
        self.discard_activation(invite,secret,cert)
        self.assertEqual(self.post("hello",self.hello_body(),cert)[1]["scope"],invite["scope"])
        self.activate(invite,secret,cert,status=403)
        self.issue(request,status=403)
        self.assertEqual(self.issuer.signatures,1)
        with sqlite3.connect(self.config.sqlite_path) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM channel_devices").fetchone(),(1,))
            self.assertEqual(db.execute("SELECT expires FROM channel_credentials WHERE fingerprint=?",(cert[2],)).fetchone(),
                             (approved["expires_at"],))
            dump="\n".join(db.iterdump())
            for value in (invite["invitation"],secret,self.context_a,request["csr"],self.cookie_a):
                self.assertNotIn(value,dump)
        # Old H3.5 ceremony still works for independently pre-provisioned certs.
        other=self.pair(self.b,project=self.project_b,cookie=self.cookie_b,context=self.context_b)
        self.assertEqual(other["owner"],self.owner_b)

    def test_renewal_fences_competing_credentials_and_keeps_attempt_receipt(self):
        scope,old,_=self.link()
        other,other_cert,_=self.link(self.project_b,cookie=self.cookie_b,context=self.context_b)
        self.a=old
        ref,req=self.assignment(scope)
        issued=self.op("issue-execution",ref=ref,request_id=req)
        env=issued["envelope"]
        digest=envelope_digest(env)
        self.op("authorize-execution",ref=ref,grant=issued["grant"],envelope_sha256=digest)
        first=self.invite(rotate=scope["device"])
        second=self.invite(rotate=scope["device"])
        request,key,secret=self.local_request(first)
        request2,key2,secret2=self.local_request(second)
        a=self.issue(request); b=self.issue(request2)
        new=self.materialize(a,key); competitor=self.materialize(b,key2)
        self.assertEqual(a["scope"],scope)
        self.assertEqual(self.post("hello",self.hello_body(),old)[0],200)
        self.assertEqual(self.activate(first,secret,new)["scope"],scope)
        self.activate(second,secret2,competitor,status=403)
        self.start(competitor,status=403)
        self.assertEqual(self.post("hello",self.hello_body(),old)[0],403)
        self.assertEqual(self.post("hello",self.hello_body(),new)[1]["scope"],scope)
        self.op("authorize-execution",new,status=409,ref=ref,grant=issued["grant"],envelope_sha256=digest)
        self.assertEqual(self.op("discover",new)["assignments"][0]["ref"],ref)
        fresh=self.op("issue-execution",new,ref=ref,request_id=req)
        self.assertEqual(fresh["envelope"],env)
        payload={"ref":ref,"grant":fresh["grant"],"envelope_sha256":digest,
                 "candidate_manifest":self.manifest(ref,env),"location_id":str(uuid4())}
        self.op("commit",old,status=403,**payload)
        receipt=self.op("commit",new,**payload)
        scope2,renewed,_=self.link(rotate=scope["device"])
        self.assertEqual(scope2,scope)
        read=self.op("issue-receipt",renewed,ref=ref,request_id=req)["grant"]
        self.assertEqual(self.op("read-receipt",renewed,ref=ref,grant=read),receipt)
        pending=self.invite(rotate=scope["device"])
        rp,kp,sp=self.local_request(pending)
        p=self.materialize(self.issue(rp),kp)
        self.browser_post("revoke",{"device_id":scope["device"],"consent":True})
        self.activate(pending,sp,p,status=403)
        self.assertEqual(self.post("hello",self.hello_body(),renewed)[0],403)
        self.assertEqual(self.post("hello",self.hello_body(),other_cert)[1]["scope"],other)
        with sqlite3.connect(self.config.sqlite_path) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM channel_devices").fetchone(),(2,))
            self.assertEqual(db.execute("SELECT count(*) FROM companion_deliveries WHERE receipt IS NOT NULL").fetchone(),(1,))
            self.assertEqual(db.execute("SELECT count(*) FROM artifact_publications").fetchone(),(0,))

    def test_renew_after_registry_expiry_with_controlled_core_clock(self):
        # Issue a leaf whose registry expiry is 20s ahead of real wall time.
        # Move Core's clock, not the OS/OpenSSL clock; both TLS handshakes
        # are real, this specifically tests registry expiration/recovery.
        t=int(time.time())
        with patch("time.time",return_value=t-86400+20):
            scope,old,approved=self.link()
        expiry=approved["expires_at"]
        self.assertEqual(expiry,t+20)
        with patch("time.time",return_value=expiry):
            self.assertEqual(self.post("hello",self.hello_body(),old)[0],403)
            same,new,response=self.link(rotate=scope["device"])
            self.assertEqual(same,scope)
            self.assertEqual(response["expires_at"],expiry+86400)
            self.assertEqual(self.post("hello",self.hello_body(),old)[0],403)
            self.assertEqual(self.post("hello",self.hello_body(),new)[1]["scope"],scope)
        with sqlite3.connect(self.config.sqlite_path) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM channel_devices").fetchone(),(1,))
            self.assertEqual(db.execute("SELECT revoked FROM channel_credentials WHERE fingerprint=?",(old[2],)).fetchone(),(1,))

    def test_expiry_key_reuse_and_schema_opt_in(self):
        invite=self.invite()
        request,key,secret=self.local_request(invite)
        approved=self.issue(request)
        cert=self.materialize(approved,key)
        t=invite["expires_at"]
        with patch("time.time",return_value=t):
            self.issue(request,status=403)
            self.activate(invite,secret,cert,status=403)
            later=self.invite()
            self.issue({**request,"invitation":later["invitation"]},status=403)
            self.start(cert,status=403)
            self.assertEqual(self.post("hello",self.hello_body(),cert)[0],403)
        # A regressed Core clock must not resurrect the expired invitation.
        with patch("time.time",return_value=t-1):
            self.issue(request,status=403)
        # The schema 10 store cannot be opened without invitation opt-in.
        with self.assertRaises(StorageError):
            build_core(self.config,enable_companion=True,enable_channel=True,
                       pairing_environment=fixture.ENV,enable_lifecycle=True)
        with sqlite3.connect(self.config.sqlite_path) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(),(10,))
            self.assertEqual(db.execute("SELECT count(*) FROM channel_devices").fetchone(),(0,))
            self.assertEqual(db.execute("SELECT count(*) FROM remote_issued_keys").fetchone(),(1,))
        # Old schema9 composition upgrades only when explicitly selected.
        from dataclasses import replace
        config=replace(self.config,sqlite_path=self.root/"legacy.db")
        legacy=build_core(config,enable_companion=True,enable_channel=True,
                          pairing_environment=fixture.ENV,enable_lifecycle=True)
        with sqlite3.connect(config.sqlite_path) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(),(9,))
        upgraded=build_core(config,enable_companion=True,enable_channel=True,
                          pairing_environment=fixture.ENV,enable_lifecycle=True,certificate_issuer=self.issuer)
        self.assertIsNotNone(upgraded.pairing)
        with sqlite3.connect(config.sqlite_path) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(),(10,))
