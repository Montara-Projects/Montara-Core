"""H3.9a differential client tests: real loopback TLS, no Core/Engine/AV.

The tiny HTTP fixture authenticates the synthetic TLS peer and records only
test metadata in memory. It is not a substitute for the joint Core gate.
"""
import bisect
from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import random
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch
from uuid import uuid4

from client import (ChannelClient, LifecycleClient, ChannelError, ChannelRejected,
                    RemoteService, remote_service_option, validate_remote_endpoint, READ_CAPS, LIFECYCLE)
from pairing import PairingClient
from lifecycle import poll_delay

SERVICE="companion.montara.test"


class ProfileTests(unittest.TestCase):
    def test_explicit_canonical_configuration(self):
        for value in ("localhost","127.0.0.1","*.montara.test","Companion.montara.test",
                      "companion.montara.test.","https://companion.montara.test",
                      "companion.montara.test:443","a..test","a_.test","a.123","ñ.test"):
            with self.subTest(value=value),self.assertRaises(ChannelError):
                RemoteService(value)
        for port in (0,65536,True,"443"):
            with self.assertRaises(ChannelError):
                RemoteService(SERVICE,port)
        for endpoint in ("localhost","0.0.0.0","127.1","127.0.0.2","::1","8.8.8.8",
                         "example.invalid","169.254.1.1","192.168.01.1"):
            with self.subTest(endpoint=endpoint),self.assertRaises(ChannelError):
                validate_remote_endpoint(endpoint,443)
        for endpoint in ("127.0.0.1","10.0.0.2","172.16.0.2","192.168.1.2"):
            validate_remote_endpoint(endpoint,12345)
        self.assertEqual(RemoteService(SERVICE).authority,SERVICE)
        self.assertEqual(RemoteService(SERVICE,8443).authority,SERVICE+":8443")
        self.assertIsNone(remote_service_option(None,None))
        with self.assertRaises(ChannelError):
            remote_service_option(None,443)

    def test_idle_only_virtual_measurement(self):
        # Sample assignment arrivals uniformly in time, not uniformly by
        # poll interval. Include a fixed 1s request-to-response latency:
        # next response is a conservative model for a just-missed request.
        # No real network/clock/sleep; this is a model, not an observed SLA.
        rows={}
        for profile in ("legacy","attended"):
            rng=random.Random(3939)
            clock=[0.]
            rtt=1.
            for _ in range(12000):
                clock.append(clock[-1]+poll_delay(rng=rng.uniform,idle_profile=profile)+rtt)
            arrivals=random.Random(4040)
            delays=[]
            for _ in range(30000):
                arrival=arrivals.random()*clock[-1]
                next_poll=clock[bisect.bisect_right(clock,arrival)]
                delays.append(next_poll-arrival+rtt)
            delays.sort()
            rows[profile]={"requests_per_virtual_hour":round(12000*3600/clock[-1],2),
                           "discovery_p95_seconds":round(delays[int(.95*len(delays))-1],3),
                           "max_seconds":round(max(delays),3)}
        self.assertLess(rows["attended"]["requests_per_virtual_hour"],rows["legacy"]["requests_per_virtual_hour"]*.75)
        self.assertLess(rows["attended"]["discovery_p95_seconds"],20)
        self.assertGreater(rows["attended"]["discovery_p95_seconds"],rows["legacy"]["discovery_p95_seconds"])
        for failures in range(1,6):
            for bound in (lambda a,b:a,lambda a,b:b):
                self.assertEqual(poll_delay(failures,bound),poll_delay(failures,bound,idle_profile="attended"))
        self.assertEqual(poll_delay(0,lambda a,b:a),5)
        self.assertEqual(poll_delay(0,lambda a,b:b),15)
        self.assertEqual(poll_delay(0,lambda a,b:a,idle_profile="attended"),12)
        self.assertEqual(poll_delay(0,lambda a,b:b,idle_profile="attended"),18)
        print("H39_IDLE_MODEL_RTT1="+json.dumps(rows,sort_keys=True)+"; MODEL_ONLY",flush=True)


@unittest.skipUnless(os.name=="posix" and shutil.which("openssl"),"POSIX synthetic TLS fixture needs openssl CLI")
class RemoteTLSTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root=Path(temp.name).resolve()
        cls.openssl=shutil.which("openssl")
        def command(*args):
            subprocess.run([cls.openssl,*map(str,args)],check=True,stdout=subprocess.DEVNULL,
                           stderr=subprocess.PIPE,timeout=15)
        def ca(label):
            key,cert=cls.root/(label+".key"),cls.root/(label+".pem")
            command("req","-new","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1",
                    "-nodes","-days","2","-subj","/CN="+label,"-keyout",key,"-out",cert,
                    "-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign")
            return key,cert
        def leaf(label,issuer,cn,san=None,*,server=True):
            key,cert,csr,ext=(cls.root/(label+s) for s in (".key",".crt",".csr",".ext"))
            command("req","-new","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1","-nodes",
                    "-subj","/CN="+cn,"-keyout",key,"-out",csr)
            ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage="+
                           ("serverAuth" if server else "clientAuth")+"\n"+
                           ("subjectAltName="+san+"\n" if san else ""),encoding="ascii")
            command("x509","-req","-in",csr,"-CA",issuer[1],"-CAkey",issuer[0],"-CAcreateserial",
                    "-days","1","-extfile",ext,"-out",cert)
            key.chmod(0o600)
            return cert,key
        local=ca("product-test-ca")
        foreign=ca("other-test-ca")
        cls.ca=local[1]
        cls.foreign_ca=foreign[1]
        cls.device=leaf("device",local,"device",server=False)
        cls.correct=leaf("correct",local,"irrelevant-cn","DNS:"+SERVICE)
        cls.wildcard=leaf("wildcard",local,"irrelevant-cn","DNS:*.montara.test")
        cls.cn_only=leaf("cn-only",local,SERVICE)
        cls.wrong=leaf("wrong",local,"irrelevant-cn","DNS:other.montara.test")
        cls.foreign=leaf("foreign",foreign,"irrelevant-cn","DNS:"+SERVICE)
        cls.ip_only=leaf("ip-only",local,"irrelevant-cn","IP:127.0.0.1")
        cls.scope={k:str(uuid4()) for k in ("owner","project","device")}
        cls.scope.update(origin="https://montara.test",environment="isolated")
        cls.fingerprint=hashlib.sha256(ssl.PEM_cert_to_DER_cert(cls.device[0].read_text())).hexdigest()

    @contextmanager
    def server(self,certificate,status=200):
        scope=self.scope
        calls=[]
        sni=[]
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args):
                pass
            def do_POST(self):
                body=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                peer=hashlib.sha256(self.connection.getpeercert(binary_form=True)).hexdigest()
                calls.append((self.headers.get_all("Host"),self.path,body,peer))
                value={"protocol":1,"capabilities":body.get("capabilities",[]),"scope":scope}
                raw=json.dumps(value).encode("ascii") if status==200 else b""
                self.send_response(status)
                if status==302:
                    self.send_header("Location","https://untrusted.invalid/never")
                self.send_header("Content-Type","application/json")
                self.send_header("Content-Length",str(len(raw)))
                self.send_header("Connection","close")
                self.end_headers()
                self.wfile.write(raw)
        server=HTTPServer(("127.0.0.1",0),Handler)
        try:
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version=ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(*map(str,certificate))
            ctx.load_verify_locations(cafile=str(self.ca))
            ctx.verify_mode=ssl.CERT_REQUIRED
            ctx.set_servername_callback(lambda sock,name,context:sni.append(name))
            server.socket=ctx.wrap_socket(server.socket,server_side=True)
            thread=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.02},daemon=True)
            thread.start()
            try:
                yield server.server_port,calls,sni
            finally:
                server.shutdown()
                thread.join(3)
                self.assertFalse(thread.is_alive())
        finally:
            server.server_close()

    def client(self,port,service=None,*,ca=None,remote_lab=False):
        return LifecycleClient("127.0.0.1",port,ca or self.ca,*self.device,self.scope,
                               timeout=2,remote_lab=remote_lab,remote_service=service)

    def test_exact_identity_peer_authority_and_pairing_reconcile(self):
        # Two sockets, same logical identity and peer/scope. Relay exercised
        # only by Efrain's joint gate, not duplicated here.
        for logical in (443,8443):
            service=RemoteService(SERVICE,logical)
            with self.server(self.correct) as (port,calls,sni):
                # If a resolver or global trust loader is accidentally used,
                # fail before any actual outbound connection.
                with patch("client.socket.getaddrinfo",side_effect=AssertionError("DNS forbidden")), \
                     patch("client.ssl.create_default_context",side_effect=AssertionError("global context forbidden")):
                    client=self.client(port,service)
                    self.assertEqual(client.hello()["scope"],self.scope)
                    pair=PairingClient("127.0.0.1",port,self.ca,*self.device,remote_service=service)
                    self.assertEqual(pair.reconcile(self.scope),self.scope)
                self.assertEqual(sni,[SERVICE,SERVICE])
                self.assertEqual([x[0] for x in calls],[[service.authority]]*2)
                self.assertEqual([x[1] for x in calls],["/companion/v1/hello"]*2)
                self.assertEqual([x[3] for x in calls],[self.fingerprint]*2)
                self.assertIn(LIFECYCLE,calls[0][2]["capabilities"])
                self.assertEqual(calls[1][2]["capabilities"],list(READ_CAPS))
                self.assertNotEqual(calls[0][2]["nonce"],calls[1][2]["nonce"])
                self.assertEqual(client.traffic["requests_sent"],1)
                self.assertEqual(client.traffic["original_tx"],0)
        # Exact pre-existing numeric private transport remains viable.
        with self.server(self.ip_only) as (port,calls,sni):
            client=self.client(port)
            self.assertEqual(client.hello()["scope"],self.scope)
            self.assertEqual(calls[0][0],["127.0.0.1:"+str(port)])
            self.assertEqual(sni,[None])

    def test_bad_chain_or_san_never_sends_metadata(self):
        for cert in (self.wildcard,self.cn_only,self.wrong,self.foreign,self.ip_only):
            with self.subTest(cert=cert[0].name),self.server(cert) as (port,calls,sni):
                client=self.client(port,RemoteService(SERVICE))
                with self.assertRaises(ChannelError):
                    client.hello()
                self.assertEqual(calls,[])
                self.assertFalse(client.negotiated)
                self.assertEqual(client.traffic["requests_sent"],0)
        with self.assertRaises(ChannelError):
            self.client(12345,RemoteService(SERVICE),remote_lab=True)

    def test_refusal_and_no_automatic_replay(self):
        for status in (302,403,429,503):
            with self.subTest(status=status),self.server(self.correct,status) as (port,calls,sni):
                client=self.client(port,RemoteService(SERVICE))
                with self.assertRaises(ChannelError) as caught:
                    client.hello()
                if status in (429,503):
                    self.assertNotIsInstance(caught.exception,ChannelRejected)
                else:
                    self.assertIsInstance(caught.exception,ChannelRejected)
                    self.assertEqual(caught.exception.status,status)
                self.assertEqual(len(calls),1)
                self.assertEqual(client.traffic["requests_sent"],1)
                self.assertFalse(client.negotiated)
                # Explicit subsequent request generates a fresh nonce and
                # never follows any Location header or retries in transport.
                with self.assertRaises(ChannelError):
                    client.hello()
                self.assertEqual(len(calls),2)
                self.assertNotEqual(calls[0][2]["nonce"],calls[1][2]["nonce"])

if __name__=="__main__":
    unittest.main()
