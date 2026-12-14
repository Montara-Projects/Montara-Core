"""H4.4 trust-epoch delta only: historical seed via public ports, real new
protected HTTP/OIDC/mTLS/SQLite, supervisor transport double (Efrain owns IPC).
All certificates/identities/clock offsets are confined to synthetic fixtures.
"""
from datetime import datetime, timezone, timedelta
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import select
import sqlite3
import ssl
import subprocess
import sys
import time
import unittest
from contextlib import closing
from unittest.mock import patch
from uuid import uuid4

sys.path.insert(0,str(Path(__file__).resolve().parent))
import test_h44_admission as fixture
import core_start_h43 as launcher
from persistent_issuer import PersistentIssuer,EPOCH_POLICY
from issuer import IssuerError,_key_usage
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID
from montara_core.application.identity import Session
from montara_core.application.ports import StorageError
from montara_core.domain.channel import CAPABILITIES,LIFECYCLE

SOURCE=fixture.SOURCE
write=fixture.write
IP=fixture.IP
CAPS=sorted(CAPABILITIES|{LIFECYCLE})


class TransportFixture:
    """Models only the new operation ACKs; no firewall or actual IPC claim."""
    def __init__(self):
        self.admission=None
        self.confirmed=False
    def call(self,op,event,*,deadline):
        assert time.monotonic()<deadline
        assert event["mode"]=="renewal"
        if op=="admit":
            assert self.admission is None
            self.admission=dict(event)
            return "pending"
        assert op=="confirm" and self.admission is not None and not self.confirmed
        assert all(event[k]==self.admission[k] for k in ("window_id","challenge","owner","project",
                "association_id","mode","device_id","certificate_sha256","session_hash"))
        self.confirmed=True
        if os.environ.get("H44_FIXTURE_DROP_CONFIRM")=="1":
            raise StorageError("synthetic confirm ACK lost")
        return "active"


def new_service(root,now):
    at=datetime.fromtimestamp(now,timezone.utc)
    ca_key=ec.generate_private_key(ec.SECP256R1())
    name=x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,"synthetic server CA")])
    ca=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(at-timedelta(seconds=60))
        .not_valid_after(at+timedelta(days=180))
        .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
        .add_extension(_key_usage(ca=True),critical=True).sign(ca_key,hashes.SHA256()))
    service=fixture.fixture.SERVICE
    key=ec.generate_private_key(ec.SECP256R1())
    leaf=(x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,service)]))
        .issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(at-timedelta(seconds=60)).not_valid_after(at+timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(service)]),critical=False)
        .sign(ca_key,hashes.SHA256()))
    def pem(cert):
        return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    return (write(root/"new-service-ca.pem",pem(ca)),write(root/"new-service.crt",pem(leaf)),
            write(root/"new-service.key",key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,serialization.NoEncryption()).decode("ascii")),
            ca.fingerprint(hashes.SHA256()).hex())


def csr_packet(inv):
    key=ec.generate_private_key(ec.SECP256R1())
    csr=x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).sign(
        key,hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode("ascii")
    confirm=secrets.token_urlsafe(32)
    return key,{"invitation":inv["invitation"],"csr":csr,
               "csr_sha256":hashlib.sha256(csr.encode("ascii")).hexdigest(),
               "confirmation_sha256":hashlib.sha256(confirm.encode("ascii")).hexdigest(),"consent":True}, {
               "nonce":str(uuid4()),"code":inv["invitation"],"confirmation":confirm}


class RenewalGate(unittest.TestCase):
    setUp=fixture.AdmissionGate.setUp
    save_profile=fixture.AdmissionGate.save_profile
    cli=fixture.AdmissionGate.cli
    closed=fixture.AdmissionGate.closed
    serving=fixture.AdmissionGate.serving
    login=fixture.AdmissionGate.login
    http=fixture.AdmissionGate.http
    post=fixture.AdmissionGate.post
    tls=fixture.AdmissionGate.tls
    durable=fixture.AdmissionGate.durable

    def seed_expired(self):
        # Seed history using existing domain ports at a synthetic past time.
        # No SQL rewrite of expiry, certificate or registry. This is setup,
        # not a claim that the old expired cert can authenticate now.
        past=int(time.time())-9*86400
        old_issuer=PersistentIssuer.initialize(self.root/"old-history-ca",now=past)
        self.profile.update(authority_dir=str(self.root/"old-history-ca"),ca_sha256=old_issuer.ca_sha256,
                            client_ca=str(write(self.root/"old-history-client.pem",old_issuer.ca_pem)))
        self.save_profile()
        cfg,prof=launcher.settings(self.root/"core.toml",self.profile_path)
        with patch("time.time",return_value=past):
            core,*_=launcher.compose(cfg,prof,for_cancel=True)
            actor=core.identity.resolve_identity(cfg.oidc.issuer,"owner-a")
            project=core.projects.create_project(actor,"synthetic prior project").id
            session=Session(actor,time.monotonic()+3600,secrets.token_urlsafe(32))
            inv=core.pairing.browser_request(session,"invite",{"project_id":project,"rotate_device_id":None,"consent":True})
            key,packet,confirm=csr_packet(inv)
            bundle=core.pairing.browser_request(session,"invite-approve",packet)
            old_fp=bundle["certificate_sha256"]
            self.assertEqual(core.channel.dispatch(old_fp,"pair-confirm",confirm)["scope"],inv["scope"])
            # Retain one durable original reference to test same-device continuity.
            core.channel.dispatch(old_fp,"register-original",{"protocol":1,"capabilities":CAPS,
                "issued_at":past,"nonce":str(uuid4()),"selection_id":str(uuid4()),"kind":"video","role":"original",
                "sha256":"a"*64,"size_bytes":128,"consent":True})
        self.assertLess(bundle["expires_at"],int(time.time()))
        with self.assertRaises(IssuerError):
            PersistentIssuer.load(self.root/"old-history-ca",expected_ca_sha256=old_issuer.ca_sha256,now=int(time.time()))
        old_cert=write(self.root/"old-leaf.crt",bundle["certificate"])
        old_key=write(self.root/"old-leaf.key",key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,serialization.NoEncryption()).decode("ascii"))
        return actor,project,inv["scope"],old_fp,(old_cert,old_key,inv["scope"])

    def configure(self):
        actor,project,scope,previous,old=self.seed_expired()
        prior=self.durable()
        now=int(time.time())
        issuer=PersistentIssuer.initialize(self.root/"epoch-ca",now=now,policy=EPOCH_POLICY)
        with self.assertRaises(IssuerError):
            PersistentIssuer.load(self.root/"epoch-ca",expected_ca_sha256=issuer.ca_sha256,now=now)
        with self.assertRaises(IssuerError):
            PersistentIssuer.load(self.root/"epoch-ca",expected_ca_sha256=issuer.ca_sha256,now=now,policy="arbitrary")
        copy=PersistentIssuer.load(self.root/"epoch-ca",expected_ca_sha256=issuer.ca_sha256,now=now,policy=EPOCH_POLICY)
        self.assertEqual(copy.ca_sha256,issuer.ca_sha256)
        self.server_ca,cert,key,pin=new_service(self.root,now)
        epoch=str(uuid4())
        plan={"owner":actor,"project":project,"association_id":str(uuid4()),"mode":"renewal",
              "device_id":scope["device"],"predecessor":previous,"epoch_id":epoch}
        self.profile.update(authority_mode="private-beta-v1",allowed_subjects=["owner-a","owner-b"],
            authority_dir=str(self.root/"epoch-ca"),ca_sha256=issuer.ca_sha256,
            client_ca=str(write(self.root/"epoch-client-ca.pem",issuer.ca_pem)),
            server_cert=str(cert),server_key=str(key),close_at=now+240,
            trust_epoch={"schema":1,"epoch_id":epoch,"policy":EPOCH_POLICY,"server_ca":str(self.server_ca),
                         "server_ca_sha256":pin},
            admission={"schema":1,"window_id":str(uuid4()),"ingress":"exclusive-vpc-v1","plans":[plan]})
        self.save_profile()
        # Real protected process except for the explicitly injected supervisor ACK double.
        self.cmd=[sys.executable,"-I","-B",str(Path(__file__).resolve()),"--fixture-serve",*self.cmd[4:]]
        return plan,scope,old,prior

    def issue(self,a,plan,scope):
        ctx=self.post(a,"admission-context",{"project_id":plan["project"]})
        self.assertEqual(ctx,{**{k:plan[k] for k in ("association_id","mode","device_id","predecessor","epoch_id")},
                            "schema":1,"window_id":self.profile["admission"]["window_id"],"project_id":plan["project"]})
        inv_body={"project_id":plan["project"],"rotate_device_id":plan["device_id"],"consent":True}
        self.post(a,"invite",dict(inv_body,rotate_device_id=None),403)
        self.post(a,"invite",dict(inv_body,rotate_device_id=str(uuid4())),403)
        inv=self.post(a,"invite",inv_body)
        self.assertEqual(inv["scope"],scope)
        self.post(a,"invite",inv_body,403)
        key,packet,confirm=csr_packet(inv)
        self.post(a,"invite-approve",dict(packet,invitation=secrets.token_urlsafe(32)),403)
        bundle=self.post(a,"invite-approve",packet)
        self.assertEqual(bundle["scope"],scope)
        self.assertNotEqual(bundle["certificate_sha256"],plan["predecessor"])
        self.assertGreater(bundle["expires_at"],time.time()+86390)
        d=(write(self.root/"renewed.crt",bundle["certificate"]),write(self.root/"renewed.key",
            key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()).decode("ascii")),scope)
        return d,confirm,bundle,{**ctx,"challenge":secrets.token_hex(32),"consent":True}

    def hello(self,d,status=200):
        return self.tls(d,"hello",{"protocol_min":1,"protocol_max":1,"capabilities":CAPS,
                                  "issued_at":int(time.time()),"nonce":str(uuid4())},status)

    def test_expired_same_uuid(self):
        plan,scope,old,prior=self.configure()
        # A wrong pin, mixed plan epoch or wrong predecessor fails before any listener.
        for change in ("pin","epoch","predecessor"):
            saved=json.loads(json.dumps(self.profile))
            if change=="pin":
                self.profile["trust_epoch"]["server_ca_sha256"]="0"*64
            elif change=="epoch":
                self.profile["admission"]["plans"][0]["epoch_id"]=str(uuid4())
            else:
                self.profile["admission"]["plans"][0]["predecessor"]="0"*64
            self.save_profile()
            before=self.db.read_bytes()
            r=self.cli("serve")
            self.assertEqual(r.returncode,1)
            self.closed()
            self.assertEqual(before,self.db.read_bytes())
            self.profile=saved
        with self.serving():
            self.login("owner-b",status=401)
            a=self.login("owner-a")
            self.assertEqual(a[1],plan["owner"])
            self.http("POST","/api/projects",{"name":"bad","session_context":a[2]},a[0],403)
            self.post(a,"revoke",{"device_id":plan["device_id"],"consent":True},403)
            self.post(a,"create-mix-job",{},403)
            self.post(a,"renewal-status",{"project_id":plan["project"]},403)
            d,confirm,bundle,body=self.issue(a,plan,scope)
            self.tls(d,"pair-confirm",confirm,403)
            self.post(a,"admission",dict(body,predecessor="0"*64),403,observed=IP)
            self.post(a,"admission",dict(body,epoch_id=str(uuid4())),403,observed=IP)
            self.post(a,"admission",body,403)
            self.assertEqual(self.post(a,"admission",body,observed=IP),{"schema":1,"status":"pending"})
            self.post(a,"admission",body,403,observed=IP)
            self.hello(d,403)
            self.assertEqual(self.tls(d,"pair-confirm",confirm)["scope"],scope)
            self.post(a,"renewal-status",{"project_id":plan["project"]},403)
            self.tls(d,"register-original",{},403)
            self.tls(d,"pair-confirm",confirm,403)
            self.assertEqual(self.hello(d)["scope"],scope)
            status=self.post(a,"renewal-status",{"project_id":plan["project"]})
            self.assertEqual(status,{"schema":1,"window_id":body["window_id"],"epoch_id":plan["epoch_id"],
                "scope":scope,"association_id":plan["association_id"],"previous_fingerprint":plan["predecessor"],
                "certificate_sha256":bundle["certificate_sha256"],"expires_at":bundle["expires_at"],
                "state":"confirmed","hello_verified":True})
            self.tls(d,"discover",{},403)
            with self.assertRaises((OSError,http.client.HTTPException)):
                self.hello(old)
        final=self.durable()
        for table in prior:
            if table=="channel_credentials":
                self.assertEqual(len(final[table]),len(prior[table])+1)
            else:
                self.assertTrue(all(row in final[table] for row in prior[table]),table)
        for table in ("accounts","oidc_identities","projects","channel_devices","lifecycle_originals",
                      "representations","jobs","tasks","attempts","recipe_revisions","mix_revisions"):
            self.assertEqual(final[table],prior[table],table)
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT revoked FROM channel_credentials WHERE fingerprint=?",
                                        (plan["predecessor"],)).fetchone(),(1,))
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(),(12,))
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(),[])
        print("H44_RENEWAL=PASS EXPIRED_CA_LEAF SAME_UUID OIDC_N1 NO_NEW_ACCOUNT PENDING_NEW_FP PAIR_CONFIRM BASE_HELLO READBACK OLD_RETIRED NO_MEDIA NO_JOB HISTORY_PRESERVED IPC_MODEL",flush=True)

    def test_lost_confirm_ack(self):
        plan,scope,old,prior=self.configure()
        self.env["H44_FIXTURE_DROP_CONFIRM"]="1"
        proc=subprocess.Popen(self.cmd+["serve"],env=self.env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            self.assertTrue(select.select([proc.stdout],[],[],15)[0])
            self.assertEqual(proc.stdout.readline().strip(),"H43_CORE_READY")
            a=self.login("owner-a")
            d,confirm,bundle,body=self.issue(a,plan,scope)
            self.post(a,"admission",body,observed=IP)
            self.tls(d,"pair-confirm",confirm,409)
            proc.communicate(timeout=15)
            self.assertEqual(proc.returncode,1)
            self.closed()
            with closing(sqlite3.connect(self.db)) as db:
                self.assertEqual(db.execute("SELECT revoked FROM channel_credentials WHERE fingerprint=?",
                                           (plan["predecessor"],)).fetchone(),(1,))
                self.assertEqual(db.execute("SELECT device_id,revoked FROM channel_credentials WHERE fingerprint=?",
                                           (bundle["certificate_sha256"],)).fetchone(),(scope["device"],0))
                self.assertEqual(db.execute("SELECT count(*) FROM jobs").fetchone(),(0,))
        finally:
            if proc.poll() is None:
                proc.terminate();proc.communicate(timeout=20)
        print("H44_RENEWAL_ACK_LOST=PASS DOMAIN_ROTATION_PRESERVED STOP NO_REPLAY NO_ROLLBACK",flush=True)


if __name__=="__main__":
    if len(sys.argv)>1 and sys.argv[1]=="--fixture-serve":
        launcher.SupervisorIPC=TransportFixture
        raise SystemExit(launcher.main(sys.argv[2:]))
    unittest.main(verbosity=2)
