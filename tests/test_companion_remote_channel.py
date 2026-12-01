"""H3.9a Core transport delta: real TLS, OIDC and schema9, no media or AV."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from http.client import HTTPSConnection, HTTPException, HTTPResponse
import json
from pathlib import Path
import socket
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
from montara_core.application.ports import StorageError
from montara_core.bootstrap.channel import create_channel_server, create_remote_channel_server, RemoteLimits
from montara_core.bootstrap.remote_channel import service_authorities
from montara_core.domain.companion import envelope_digest
from test_companion_channel import make_ca, make_cert, name
from test_oidc_http import TestIdP
import test_companion_lifecycle as fixture

SERVICE="companion.montara.test"
CAPS=fixture.CAPS
# High allowance for functional tests; small limits tested separately.
FUNCTIONAL=RemoteLimits(accept_rate=128,accept_burst=128,peer_rate=32,peer_burst=64)


def service_cert(root,label,ca,*,dns=SERVICE):
    key=ec.generate_private_key(ec.SECP256R1())
    now=datetime.now(timezone.utc)
    builder=(x509.CertificateBuilder().subject_name(name(SERVICE)).issuer_name(ca[1].subject)
             .public_key(key.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=1))
             .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
             .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),critical=False))
    if dns is not None:
        builder=builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(dns)]),critical=False)
    cert=builder.sign(ca[0],hashes.SHA256())
    certfile,keyfile=root/(label+".crt"),root/(label+".key")
    certfile.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    keyfile.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
    keyfile.chmod(0o600)
    return certfile,keyfile


class NamedConnection(HTTPSConnection):
    """Test-only numeric dial, independent TLS authority; no DNS or proxy."""
    def __init__(self,address,service,context):
        super().__init__(service,address[1],context=context,timeout=4)
        self.address=address

    def connect(self):
        raw=socket.create_connection(self.address,timeout=self.timeout)
        try:
            self.sock=self._context.wrap_socket(raw,server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


class RemoteChannelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        root=Path(tmp.name)
        ca=make_ca(root,"remote-ca")
        foreign=make_ca(root,"foreign-ca")
        cls.ca=ca[2]
        cls.foreign_ca=foreign[2]
        cls.server_cert=make_cert(root,"legacy",ca,server=True)
        cls.service_cert=service_cert(root,"service",ca)
        cls.cn_only=service_cert(root,"cn-only",ca,dns=None)
        cls.wildcard=service_cert(root,"wildcard",ca,dns="*.montara.test")
        cls.wrong=service_cert(root,"wrong",ca,dns="other.montara.test")
        cls.a=make_cert(root,"device-a",ca)
        cls.b=make_cert(root,"device-b",ca)
        cls.unregistered=make_cert(root,"unregistered",ca)
        cls.foreign=make_cert(root,"foreign",foreign)
        cls.idp=TestIdP(root)
        cls.idp.browser_enabled=True
        cls.addClassCleanup(cls.idp.close)

    setUp=fixture.LifecycleTests.setUp
    close_browser=fixture.LifecycleTests.close_browser
    request_browser=fixture.LifecycleTests.request_browser
    login=fixture.LifecycleTests.login
    browser_post=fixture.LifecycleTests.browser_post
    start=fixture.LifecycleTests.start
    preview=fixture.LifecycleTests.preview
    approval_body=fixture.LifecycleTests.approval_body
    approve=fixture.LifecycleTests.approve
    confirm=fixture.LifecycleTests.confirm
    hello=fixture.LifecycleTests.hello
    pair=fixture.LifecycleTests.pair
    body=fixture.LifecycleTests.body
    op=fixture.LifecycleTests.op
    register=fixture.LifecycleTests.register
    assignment=fixture.LifecycleTests.assignment
    manifest=staticmethod(fixture.LifecycleTests.manifest)

    def serve(self,server):
        thread=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.02})
        thread.start()
        self.servers.append((server,thread))
        return server

    def remote(self,*,port=443,limits=FUNCTIONAL):
        return self.serve(create_remote_channel_server(self.core,*self.service_cert,self.ca,
                             service_name=SERVICE,service_port=port,limits=limits))

    def start_channel(self):
        self.servers=[]
        self.remote_server=self.remote()
        self.legacy=self.serve(create_channel_server(self.core,*self.server_cert[:2],self.ca))
        self.channel_port=self.legacy.server_port

    def stop_channel(self):
        for server,thread in reversed(self.servers):
            server.shutdown()
            server.server_close()
            thread.join(5)
            self.assertFalse(thread.is_alive())

    def context(self,cert,ca=None):
        ctx=ssl.create_default_context(cafile=str(ca or self.ca))
        ctx.hostname_checks_common_name=False
        if cert is not False:
            ctx.load_cert_chain(*cert[:2])
        return ctx

    def post(self,operation,body,cert=None,*,server=None,host=SERVICE,sni=SERVICE,
             ca=None,headers=None,path=None,raw=None):
        server=self.remote_server if server is None else server
        cert=self.a if cert is None else cert
        conn=NamedConnection(server.server_address,sni,self.context(cert,ca))
        try:
            conn.request("POST",path or "/companion/v1/"+operation,
                         json.dumps(body).encode() if raw is None else raw,
                         {"Host":host,"Content-Type":"application/json",**(headers or {})})
            resp=conn.getresponse()
            result=json.loads(resp.read())
            self.assertEqual(resp.getheader("Cache-Control"),"no-store")
            self.assertIsNone(resp.getheader("Location"))
            return resp.status,result
        finally:
            conn.close()

    def channel_post(self,operation,body,cert=None,status=200,headers=None):
        code,result=self.post(operation,body,cert,headers=headers)
        self.assertEqual(code,status,operation)
        return result

    def hello_body(self):
        return {"nonce":str(uuid4()),"protocol_min":1,"protocol_max":1,"capabilities":CAPS,
                "issued_at":int(time.time())}

    def raw_request(self,server,request,cert=None):
        raw=socket.create_connection(server.server_address,timeout=4)
        with self.context(cert or self.a).wrap_socket(raw,server_hostname=SERVICE) as tls:
            tls.sendall(request)
            response=HTTPResponse(tls)
            response.begin()
            result=json.loads(response.read())
            return response.status,result

    def nonce_count(self):
        with sqlite3.connect(self.config.sqlite_path) as db:
            return sum(db.execute("SELECT count(*) FROM "+table).fetchone()[0]
                       for table in ("channel_nonces","lifecycle_nonces"))

    def wait_counter(self,server,predicate,timeout=5):
        limit=time.monotonic()+timeout
        while time.monotonic()<limit:
            snap=server.snapshot()
            if predicate(snap):
                return snap
            time.sleep(.02)
        self.fail("admission counter did not reach expected state")

    def test_named_service_same_binding_receipt_and_private_client(self):
        scope=self.pair()
        other=self.pair(self.b,project=self.project_b,cookie=self.cookie_b,context=self.context_b)
        self.assertNotEqual(scope,other)
        self.assertEqual(self.post("hello",self.hello_body())[1]["scope"],scope)
        self.assertEqual(self.post("hello",self.hello_body(),host=SERVICE+":443")[1]["scope"],scope)
        nonstandard=self.remote(port=8443)
        self.assertEqual(self.post("hello",self.hello_body(),server=nonstandard,host=SERVICE+":8443")[1]["scope"],scope)
        self.assertEqual(self.post("hello",self.hello_body(),server=nonstandard)[0],403)
        ref,req=self.assignment(scope)
        item=self.op("discover")["assignments"][0]
        self.assertEqual(item["ref"],ref)
        self.op("status",self.b,status=403,ref=ref)
        issued=self.op("issue-execution",ref=ref,request_id=req)
        env=issued["envelope"]
        self.assertEqual(env,item["envelope"])
        digest=envelope_digest(env)
        self.assertEqual(self.op("authorize-execution",ref=ref,grant=issued["grant"],envelope_sha256=digest),env)
        payload=dict(ref=ref,grant=issued["grant"],envelope_sha256=digest,
                     candidate_manifest=self.manifest(ref,env),location_id=str(uuid4()))
        self.op("commit",self.b,status=403,**payload)
        receipt=self.op("commit",**payload)
        self.assertEqual(self.op("status",ref=ref)["state"],"succeeded")
        # Same credentials, same database, original private transport unchanged.
        import importlib.util
        spec=importlib.util.spec_from_file_location("legacy_h35",Path(__file__).parent/"fixtures/h3_5_channel_client.py")
        old=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(old)
        client=old.ChannelClient("127.0.0.1",self.legacy.server_port,self.ca,*self.a[:2],scope)
        self.assertEqual(client.hello()["scope"],scope)
        grant=client.issue_receipt(ref,req)
        self.assertEqual(client.read_receipt(ref,grant),receipt)
        grant=self.op("issue-receipt",ref=ref,request_id=req)["grant"]
        self.assertEqual(self.op("read-receipt",ref=ref,grant=grant),receipt)
        self.browser_post("revoke",{"device_id":scope["device"],"consent":True})
        self.assertEqual(self.post("hello",self.hello_body())[0],403)
        self.assertEqual(self.post("hello",self.hello_body(),self.b)[1]["scope"],other)
        with sqlite3.connect(self.config.sqlite_path) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(),(9,))
            self.assertEqual(db.execute("SELECT count(*) FROM companion_deliveries WHERE receipt IS NOT NULL").fetchone(),(1,))
            self.assertEqual(db.execute("SELECT count(*) FROM media_locations").fetchone(),(0,))
            self.assertEqual(db.execute("SELECT count(*) FROM artifact_publications").fetchone(),(0,))

    def test_tls_authority_headers_and_body_rejection_before_dispatch(self):
        self.pair()
        before=self.nonce_count()
        start=self.remote_server.snapshot()["dispatch_started"]
        for cert,opts in ((False,{}),(self.foreign,{}),(self.a,{"ca":self.foreign_ca}),
                          (self.a,{"sni":"other.montara.test"})):
            with self.assertRaises((OSError,HTTPException)):
                self.post("hello",self.hello_body(),cert,**opts)
        # No SNI at all, even if the client's TLS policy would accept it.
        raw=socket.create_connection(self.remote_server.server_address,timeout=3)
        ctx=self.context(self.a)
        ctx.check_hostname=False
        with self.assertRaises(OSError):
            ctx.wrap_socket(raw,server_hostname=None)
        for host in ("other.montara.test",SERVICE+":0443",SERVICE+":8443",SERVICE+".",
                     SERVICE.upper(),SERVICE+"@other.montara.test",SERVICE+",other.montara.test"):
            self.assertEqual(self.post("hello",self.hello_body(),host=host)[0],403)
        for h in ("X-Client-Cert","X-Forwarded-Client-Cert","Forwarded","X-Forwarded-For",
                  "Origin","Cookie","Authorization","Transfer-Encoding","Expect"):
            self.assertEqual(self.post("hello",self.hello_body(),headers={h:"fake"})[0],403)
        self.assertEqual(self.post("hello",self.hello_body(),path="//companion/v1/hello")[0],400)
        self.assertEqual(self.post("hello",self.hello_body(),path="https://"+SERVICE+"/companion/v1/hello")[0],404)
        body=json.dumps(self.hello_body()).encode()
        base=(b"POST /companion/v1/hello HTTP/1.1\r\nHost: "+SERVICE.encode()+
              b"\r\nContent-Type: application/json\r\nContent-Length: "+str(len(body)).encode()+b"\r\n")
        self.assertEqual(self.raw_request(self.remote_server,base+b"Host: "+SERVICE.encode()+b"\r\n\r\n"+body)[0],403)
        self.assertEqual(self.raw_request(self.remote_server,base+b"Accept: "+b"a"*8200+b"\r\n\r\n"+body)[0],431)
        self.assertEqual(self.post("hello",{},raw=b"x"*65537)[0],413)
        self.assertEqual(self.nonce_count(),before)
        self.assertEqual(self.remote_server.snapshot()["dispatch_started"],start)
        self.assertEqual(self.post("hello",self.hello_body())[0],200)

    def test_admission_before_tls_and_absolute_network_deadline(self):
        self.pair()
        server=self.remote(limits=RemoteLimits(max_connections=2,handshake_timeout=1.5,
                           request_timeout=2.5,accept_rate=64,accept_burst=32))
        a=socket.create_connection(server.server_address,timeout=3)
        b=socket.create_connection(server.server_address,timeout=3)
        try:
            self.wait_counter(server,lambda s:s["active"]==2)
            with socket.create_connection(server.server_address,timeout=3) as extra:
                try:
                    self.assertEqual(extra.recv(1),b"")
                except ConnectionResetError:
                    pass
            self.wait_counter(server,lambda s:s["pre_tls_rejected"]>=1)
            self.assertLessEqual(server.snapshot()["peak_active"],2)
            self.wait_counter(server,lambda s:s["active"]==0)
            self.assertEqual(server.snapshot()["tls_failures"],2)
        finally:
            a.close()
            b.close()
        self.assertEqual(self.post("hello",self.hello_body(),server=server)[0],200)
        # Authenticated slow incomplete body cannot hold a worker by trickling.
        before=self.nonce_count()
        start=server.snapshot()["dispatch_started"]
        raw=socket.create_connection(server.server_address,timeout=4)
        with self.context(self.a).wrap_socket(raw,server_hostname=SERVICE) as slow:
            slow.sendall(("POST /companion/v1/hello HTTP/1.1\r\nHost: "+SERVICE+
                          "\r\nContent-Type: application/json\r\nContent-Length: 500\r\n\r\n").encode())
            t=time.monotonic()
            while time.monotonic()-t<3.2:
                try:
                    slow.sendall(b"x")
                except OSError:
                    break
                time.sleep(.1)
            self.wait_counter(server,lambda s:s["deadline_expired"]>=1 and s["active"]==0)
        self.assertEqual(server.snapshot()["dispatch_started"],start)
        self.assertEqual(self.nonce_count(),before)
        self.assertEqual(self.post("hello",self.hello_body(),server=server)[0],200)

    def test_peer_quota_and_dispatch_busy_do_not_consume_nonce(self):
        self.pair()
        self.pair(self.b,project=self.project_b,cookie=self.cookie_b,context=self.context_b)
        server=self.remote(limits=RemoteLimits(peer_rate=.1,peer_burst=1,max_peers=2,
                            peer_idle_seconds=10,accept_rate=64,accept_burst=32))
        self.assertEqual(self.post("hello",self.hello_body(),server=server)[0],200)
        before=self.nonce_count()
        denied=self.hello_body()
        self.assertEqual(self.post("hello",denied,server=server)[0],429)
        self.assertEqual(self.nonce_count(),before)
        self.assertEqual(self.post("hello",self.hello_body(),self.b,server=server)[0],200)
        self.assertEqual(self.post("hello",self.hello_body(),self.unregistered,server=server)[0],429)
        self.assertEqual(server.snapshot()["tracked_peers"],2)
        # Rate window test is deterministic, without waiting ten seconds.
        admission=server.admission
        with admission.lock:
            for key,(tokens,at) in list(admission.peers.items()):
                admission.peers[key]=(tokens,at-11)
        self.assertEqual(self.post("hello",denied,server=server)[0],200)
        self.assertEqual(self.post("hello",self.hello_body(),self.unregistered,server=server)[0],403)
        # Hold one real dispatch at its entrance. Other device receives 503
        # rather than waiting behind a database writer; neither nonce nor grant.
        entered=threading.Event()
        resume=threading.Event()
        original=self.core.channel.dispatch
        def hold(cert,operation,body):
            if cert==self.a[2]:
                entered.set()
                if not resume.wait(4):
                    raise AssertionError("test dispatch release")
            return original(cert,operation,body)
        with patch.object(self.core.channel,"dispatch",side_effect=hold), ThreadPoolExecutor(max_workers=1) as pool:
            future=pool.submit(self.post,"hello",self.hello_body())
            try:
                self.assertTrue(entered.wait(2))
                before=self.nonce_count()
                pending=self.hello_body()
                self.assertEqual(self.post("hello",pending,self.b)[0],503)
                self.assertEqual(self.nonce_count(),before)
            finally:
                resume.set()
            self.assertEqual(future.result(timeout=5)[0],200)
        self.assertEqual(self.post("hello",pending,self.b)[0],200)
        self.assertEqual(self.remote_server.snapshot()["dispatch_busy"],1)

    def test_global_accept_rate_rejects_before_tls_even_with_free_workers(self):
        self.pair()
        server=self.remote(limits=RemoteLimits(max_connections=4,accept_rate=.1,accept_burst=1))
        self.assertEqual(self.post("hello",self.hello_body(),server=server)[0],200)
        snap=self.wait_counter(server,lambda s:s["active"]==0)
        self.assertEqual(snap["tls_attempts"],1)
        before=self.nonce_count()
        with socket.create_connection(server.server_address,timeout=3) as denied:
            try:
                self.assertEqual(denied.recv(1),b"")
            except ConnectionResetError:
                pass
        snap=self.wait_counter(server,lambda s:s["pre_tls_rejected"]==1)
        self.assertEqual(snap["tls_attempts"],1)
        self.assertEqual(self.nonce_count(),before)
        # Advance only the token-bucket clock, not the domain/grant clock.
        with server.admission.lock:
            tokens,at=server.admission.accept_bucket
            server.admission.accept_bucket=(tokens,at-11)
        self.assertEqual(self.post("hello",self.hello_body(),server=server)[0],200)
        self.assertEqual(server.snapshot()["tls_attempts"],2)

    def test_configuration_rejects_noncanonical_authority_and_nonprivate_bind(self):
        for name_value in ("localhost","127.0.0.1","*.montara.test","Companion.montara.test",
                           SERVICE+".","https://"+SERVICE,SERVICE+":443","bad..test","bad_underscore.test"):
            with self.assertRaises(StorageError):
                service_authorities(name_value,443)
        self.assertEqual(service_authorities(SERVICE,443),(SERVICE,SERVICE+":443"))
        self.assertEqual(service_authorities(SERVICE,8443),(SERVICE+":8443",))
        for host in ("0.0.0.0","::","localhost","192.0.2.1"):
            with self.assertRaises(StorageError):
                create_remote_channel_server(self.core,*self.service_cert,self.ca,service_name=SERVICE,bind_host=host)
        for certificate in (self.cn_only,self.wildcard,self.wrong):
            with self.assertRaises(StorageError):
                create_remote_channel_server(self.core,*certificate,self.ca,service_name=SERVICE)
        with self.assertRaises(StorageError):
            RemoteLimits(max_connections=0)
        with self.assertRaises(StorageError):
            RemoteLimits(handshake_timeout=4,request_timeout=1)
        with self.assertRaises(StorageError):
            RemoteLimits(peer_rate=.1,peer_burst=12,peer_idle_seconds=1)
