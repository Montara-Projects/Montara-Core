"""Only the new H3.9b credential boundary, no Core/Engine/AV.

The synthetic peer fixture models an already-authorized invitation and
atomic confirmation. Real CSR/key/cert/private storage and TLS are used;
Core's authority, ledger and relay are reserved for the combined gate.
"""
from contextlib import contextmanager, redirect_stdout
import io
import sys
from unittest.mock import patch
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
import hashlib
import json
import os
from pathlib import Path
import ssl
import tempfile
import threading
import time
import unittest
from uuid import uuid4

from client import ChannelError, LifecycleClient, RemoteService
from credentials import CredentialProfile, sha, spki
from lifecycle import private, installation_lock, read
from local import mkdir_at, sync_dir

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
    HAS_CRYPTO=True
except ImportError:
    HAS_CRYPTO=False

SERVICE=RemoteService("companion.montara.test")


def directory(parent,name):
    with private(parent).open() as fd:
        mkdir_at(fd,name)
        sync_dir(fd)
    return private(parent/name).path


@unittest.skipUnless(HAS_CRYPTO,"H3.9b focal gate supplies pinned cryptography")
class CredentialTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name).resolve()
        if os.name=="nt":
            # The runner temp directory is not a private product root.
            # Create an exclusive protected child, never normalize its ACL
            # or relax native custody checks (same pattern as H3.6 tests).
            from native_fs import make_private
            self.root=self.root/"private"
            make_private(self.root)
        self.state=directory(self.root,"state")
        self.profile_dir=directory(self.root,"profile")
        self.now=int(time.time())
        self.clock=lambda:self.now
        self.scope={k:str(uuid4()) for k in ("owner","project","device")}
        self.scope.update(origin="https://montara.test",environment="isolated")
        self.server_ca=self.ca("server-ca")
        self.client_ca=self.ca("client-ca")
        key=ec.generate_private_key(ec.SECP256R1())
        cert=self.certificate(self.server_ca,key.public_key(),server=True)
        self.server_cert=self.root/"server.crt"
        self.server_key=self.root/"server.key"
        self.server_cert.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        self.server_key.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                          serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        self.authority={"active":None,"pending":None,"confirm_calls":0,"hello_calls":0,"drop":False}

    def ca(self,label):
        key=ec.generate_private_key(ec.SECP256R1())
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,label)])
        start=datetime.fromtimestamp(self.now-3600,timezone.utc)
        end=datetime.fromtimestamp(self.now+4*86400,timezone.utc)
        cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
              .serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(end)
              .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
              .sign(key,hashes.SHA256()))
        path=self.root/(label+".pem")
        path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        return key,cert,path

    def certificate(self,ca,key,*,server=False):
        builder=(x509.CertificateBuilder()
                 .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"synthetic")]))
                 .issuer_name(ca[1].subject).public_key(key).serial_number(x509.random_serial_number())
                 .not_valid_before(datetime.fromtimestamp(self.now-60,timezone.utc))
                 .not_valid_after(datetime.fromtimestamp(self.now+86400,timezone.utc))
                 .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
                 .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,
                     key_encipherment=False,data_encipherment=False,key_agreement=False,
                     key_cert_sign=False,crl_sign=False,encipher_only=False,decipher_only=False),critical=True)
                 .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if server else
                                                       ExtendedKeyUsageOID.CLIENT_AUTH]),critical=False))
        if server:
            builder=builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(SERVICE.name)]),critical=False)
        return builder.sign(ca[0],hashes.SHA256())

    def profile(self,service=SERVICE):
        return CredentialProfile(self.profile_dir,self.state,self.server_ca[2],self.client_ca[2],
                                 service,clock=self.clock)

    def invitation(self,scope=None):
        import secrets
        return {"invitation":secrets.token_urlsafe(32),"expires_at":self.now+300,"scope":scope or self.scope}

    def approve(self,packet,invite,*,wrong_key=False,foreign=False):
        csr=x509.load_pem_x509_csr(packet["csr"].encode("ascii"))
        self.assertTrue(csr.is_signature_valid)
        self.assertIsInstance(csr.public_key().curve,ec.SECP256R1)
        self.assertFalse(csr.extensions)
        self.assertEqual(sha(packet["csr"].encode("ascii")),packet["csr_sha256"])
        key=ec.generate_private_key(ec.SECP256R1()).public_key() if wrong_key else csr.public_key()
        ca=self.server_ca if foreign else self.client_ca
        cert=self.certificate(ca,key)
        bundle={"certificate":cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
                "certificate_sha256":cert.fingerprint(hashes.SHA256()).hex(),
                "expires_at":self.now+86400,"scope":invite["scope"]}
        return bundle

    @contextmanager
    def server(self):
        owner=self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args):
                pass
            def do_POST(self):
                fp=hashlib.sha256(self.connection.getpeercert(binary_form=True)).hexdigest()
                body=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                authority=owner.authority
                result=None
                if self.path=="/companion/v1/pair-confirm":
                    authority["confirm_calls"]+=1
                    pending=authority["pending"]
                    if pending and fp==pending["fingerprint"] and body["code"]==pending["invite"] and \
                       sha(body["confirmation"].encode("ascii"))==pending["confirmation_sha256"]:
                        authority["active"]=fp
                        authority["pending"]=None
                        result={"scope":owner.scope}
                        if authority["drop"]:
                            authority["drop"]=False
                            return
                elif self.path=="/companion/v1/hello":
                    authority["hello_calls"]+=1
                    if fp==authority["active"]:
                        result={"protocol":1,"capabilities":body["capabilities"],"scope":owner.scope}
                elif self.path=="/companion/v1/discover" and fp==authority["active"]:
                    result={"assignments":[]}
                status=200 if result is not None else 403
                raw=json.dumps(result).encode("ascii") if result is not None else b""
                self.send_response(status)
                self.send_header("Content-Type","application/json")
                self.send_header("Content-Length",str(len(raw)))
                self.send_header("Connection","close")
                self.end_headers()
                self.wfile.write(raw)
        server=HTTPServer(("127.0.0.1",0),Handler)
        try:
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version=ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(str(self.server_cert),str(self.server_key))
            ctx.load_verify_locations(cafile=str(self.client_ca[2]))
            ctx.verify_mode=ssl.CERT_REQUIRED
            server.socket=ctx.wrap_socket(server.socket,server_side=True)
            worker=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.02},daemon=True)
            worker.start()
            try:
                yield server.server_port
            finally:
                server.shutdown()
                worker.join(3)
                self.assertFalse(worker.is_alive())
        finally:
            server.server_close()

    def authorize(self,packet,bundle):
        self.authority["pending"]={"fingerprint":bundle["certificate_sha256"],"invite":packet["invitation"],
                                   "confirmation_sha256":packet["confirmation_sha256"]}

    def test_real_csr_install_rotation_and_lost_ack(self):
        profile=self.profile()
        invite=self.invitation()
        with installation_lock(profile.state):
            packet=profile.prepare(invite)
            self.assertEqual(packet,profile.prepare(invite))
            self.assertEqual(set(packet),{"invitation","csr","csr_sha256","confirmation_sha256"})
            self.assertNotIn("PRIVATE KEY",packet["csr"])
            folder=profile.root.path/"g00000001"
            key_before=(folder/"device.key").read_bytes()
            self.assertNotIn(invite["invitation"].encode("ascii"),(folder/"request.json").read_bytes())
            self.assertNotIn((folder/"confirmation.secret").read_bytes(),json.dumps(packet).encode("ascii"))
            if os.name!="nt":
                self.assertEqual((folder/"device.key").stat().st_mode & 0o777,0o600)
            else:
                from native_fs import verify_private
                verify_private(folder/"device.key")
                verify_private(folder/"confirmation.secret")
            bundle=self.approve(packet,invite)
            for bad in (self.approve(packet,invite,wrong_key=True),self.approve(packet,invite,foreign=True),
                        {**bundle,"certificate_sha256":"0"*64},
                        {**bundle,"scope":{**self.scope,"project":str(uuid4())}},
                        {**bundle,"expires_at":bundle["expires_at"]-1}):
                with self.assertRaises((ValueError,ChannelError)):
                    profile.install(bad)
                self.assertFalse((folder/"device.crt").exists())
            profile.install(bundle)
            # Interruption before confirmation: reinstall identical bundle,
            # same local CSR and key; no new generation.
            self.profile().install(bundle)
            with self.assertRaises(ChannelError):
                profile.selected()
        self.authorize(packet,bundle)
        self.authority["drop"]=True
        with self.server() as port:
            with installation_lock(profile.state):
                with self.assertRaises(ChannelError):
                    profile.confirm(invite,"127.0.0.1",port,consent=True)
                self.assertTrue((folder/"confirm-intent.json").exists())
                self.assertFalse((folder/"active.json").exists())
                with self.assertRaises(ChannelError):
                    profile.confirm(invite,"127.0.0.1",port,consent=True)
                with self.assertRaises(ChannelError):
                    profile.abandon_unconfirmed(consent=True)
        self.assertEqual(self.authority["confirm_calls"],1)
        # New route/new process state: only hello, never confirmation again.
        fresh=self.profile()
        with self.server() as port, installation_lock(fresh.state):
            self.assertEqual(fresh.recover("127.0.0.1",port),folder)
            self.assertEqual(fresh.selected(),(folder,self.scope))
            self.assertFalse((folder/"confirmation.secret").exists())
        self.assertEqual(self.authority["confirm_calls"],1)
        old_cert=(folder/"device.crt").read_bytes()
        new_invite=self.invitation()
        with installation_lock(fresh.state):
            wrong={**new_invite,"scope":{**self.scope,"device":str(uuid4())}}
            with self.assertRaises(ChannelError):
                fresh.prepare(wrong)
            renewal=fresh.prepare(new_invite)
            second=fresh.root.path/"g00000002"
            self.assertNotEqual((second/"device.key").read_bytes(),key_before)
            with self.assertRaises(ChannelError):
                fresh.selected()
            new_bundle=self.approve(renewal,new_invite)
            fresh.install(new_bundle)
        self.authorize(renewal,new_bundle)
        with self.server() as port,installation_lock(fresh.state):
            self.assertEqual(fresh.confirm(new_invite,"127.0.0.1",port,consent=True),second)
            self.assertEqual(fresh.selected(),(second,self.scope))
            old=LifecycleClient("127.0.0.1",port,self.server_ca[2],folder/"device.crt",folder/"device.key",
                                self.scope,remote_service=SERVICE,timeout=2)
            with self.assertRaises(ChannelError):
                old.hello()
            self.assertEqual((folder/"device.key").read_bytes(),key_before)
            self.assertEqual((folder/"device.crt").read_bytes(),old_cert)
            self.assertFalse((second/"confirmation.secret").exists())
        self.assertEqual(self.authority["confirm_calls"],2)
        # Actual managed lifecycle CLI selects the new generation, preserving
        # the same local state and scope; no render and no manual slot path.
        import lifecycle
        with self.server() as port:
            argv=["lifecycle.py","--state",str(self.state),"--credential-profile",str(self.profile_dir),
                  "--ca",str(self.server_ca[2]),"--issuer-ca",str(self.client_ca[2]),
                  "--service-name",SERVICE.name,"--host","127.0.0.1","--port",str(port),"discover"]
            with patch.object(sys,"argv",argv),redirect_stdout(io.StringIO()):
                lifecycle.main()
        # Expiration prevents operational selection, but an approved new
        # invitation can prepare a renewal of the same stable scope.
        self.now+=86401
        with installation_lock(fresh.state):
            with self.assertRaises(ChannelError):
                fresh.selected()
            expired_renewal=fresh.prepare(self.invitation())
            self.assertTrue(expired_renewal["csr"])
            fresh.abandon_unconfirmed(consent=True)
        print("H39B_CSR_KEY_INSTALL=PASS; ACK_RECOVER_HELLO_ONLY=PASS; ROTATION_SCOPE=PASS; "
              "OLD_PEER_DENIED=PASS; CUSTODY=PASS; AV_RENDERS=0",flush=True)

    def test_uncertain_confirmation_cannot_replay_or_fallback(self):
        profile=self.profile()
        invite=self.invitation()
        with installation_lock(profile.state):
            packet=profile.prepare(invite)
            profile.install(self.approve(packet,invite))
        # The server deliberately has no authorization for this synthetic
        # invitation. A negative confirm and later hello cannot activate it.
        with self.server() as port,installation_lock(profile.state):
            with self.assertRaises(ChannelError):
                profile.confirm(invite,"127.0.0.1",port,consent=True)
            with self.assertRaises(ChannelError):
                self.profile().recover("127.0.0.1",port)
            with self.assertRaises(ChannelError):
                profile.selected()
            with self.assertRaises(ChannelError):
                profile.prepare(self.invitation())
            self.assertTrue((profile.root.path/"g00000001/confirm-intent.json").exists())
            self.assertFalse((profile.root.path/"g00000001/active.json").exists())
        self.assertEqual(self.authority["confirm_calls"],1)
        print("H39B_UNCERTAIN_FAIL_CLOSED=PASS; NO_REPLAY=PASS; AV_RENDERS=0",flush=True)

    def test_expired_unconfirmed_abandon_and_trust_binding(self):
        profile=self.profile()
        invite=self.invitation()
        with installation_lock(profile.state):
            profile.prepare(invite)
            self.now+=301
            with self.assertRaises(ChannelError):
                profile.prepare(invite)
            profile.abandon_unconfirmed(consent=True)
            self.assertFalse((profile.root.path/"g00000001/confirmation.secret").exists())
            self.assertTrue((profile.root.path/"g00000001/device.key").exists())
            with self.assertRaises(ChannelError):
                profile.selected()
            new=self.invitation({**self.scope,"device":str(uuid4())})
            profile.prepare(new)
            self.assertTrue((profile.root.path/"g00000002/request.json").exists())
            with self.assertRaises(ChannelError):
                self.profile(RemoteService("other.montara.test")).generations()
            # Same profile cannot be adopted by a different installation lock.
            other=directory(self.root,"other-state")
            changed=CredentialProfile(self.profile_dir,other,self.server_ca[2],self.client_ca[2],SERVICE)
            with self.assertRaises(ChannelError):
                changed.generations()
        self.assertEqual(self.authority["confirm_calls"],0)
        print("H39B_EXPIRY_ABANDON=PASS; NO_REUSE=PASS; TRUST_INSTALLATION_BINDING=PASS; AV_RENDERS=0",
              flush=True)


if __name__=="__main__":
    unittest.main()
