"""H4.4 protected cohort delta: real OIDC crypto, loopback HTTP/mTLS and SQLite.
Synthetic metadata only; no real media, credentials, public ingress or render.
"""
from contextlib import closing, contextmanager
import hashlib
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import secrets
import select
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.parse import parse_qs, urlencode, urlsplit
from uuid import uuid4

SOURCE = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(SOURCE / p) for p in ("experiments/remote_h39_pilot",
    "experiments/remote_h39_credentials", "tests")]
from persistent_issuer import PersistentIssuer
from lab import server_fixture, SERVICE
from test_oidc_http import TestIdP
from test_companion_remote_channel import NamedConnection
import test_h42_mix_authority as mix_fixture
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from montara_core.domain.companion import envelope_digest
import montara_core

BOTH = mix_fixture.BOTH


def write(path, value):
    path.write_text(value)
    path.chmod(0o600)
    return path


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class PrivateBetaGate(unittest.TestCase):
    def setUp(self):
        self.assertNotEqual(os.geteuid(), 0)
        self.assertNotIn(str(SOURCE / "src"), str(montara_core.__file__))
        old = os.umask(0o077)
        self.addCleanup(os.umask, old)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.db = self.root / "core.db"
        self.idp = TestIdP(self.root)
        self.addCleanup(self.idp.close)
        now = int(time.time())
        issuer = PersistentIssuer.initialize(self.root / "authority", now=now)
        ca = write(self.root / "client-ca.pem", issuer.ca_pem)
        self.server_ca, cert, key = server_fixture(self.root / "server", now)
        secret = write(self.root / "secret", self.idp.secret)
        settings = self.idp.settings(secret)
        self.browser_port, self.remote_port = port(), port()
        while self.remote_port == self.browser_port:
            self.remote_port = port()
        for name in ("media", "workspace", "artifact"):
            (self.root / name).mkdir(mode=0o700)
        conf = "[http]\nport = " + str(self.browser_port) + "\n[storage]\n"
        for k, v in {"sqlite_path": self.db, "media_root": self.root/"media",
                     "workspace_root": self.root/"workspace", "artifact_root": self.root/"artifact"}.items():
            conf += k + " = " + json.dumps(str(v)) + "\n"
        conf += "[oidc]\n"
        for k in ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri",
                  "client_id", "client_secret_file", "public_origin"):
            conf += k + " = " + json.dumps(str(getattr(settings, k))) + "\n"
        config = write(self.root/"core.toml", conf)
        self.profile = {"environment":"h43-physical", "allowed_subjects":["owner-a"],
            "authority_dir":str(self.root/"authority"), "ca_sha256":issuer.ca_sha256,
            "client_ca":str(ca), "server_cert":str(cert), "server_key":str(key),
            "service_name":SERVICE, "service_port":443, "remote_port":self.remote_port,
            "db_identity":None, "close_at":now+1800}
        self.profile_path = self.root/"profile.json"
        self.cmd = [sys.executable, "-I", "-B", str(SOURCE/"experiments/remote_h39_pilot/core_start_h43.py"),
                    "--config", str(config), "--profile", str(self.profile_path)]
        self.env = {**os.environ, "SSL_CERT_FILE":str(self.root/"test-ca.pem")}
        self.save_profile()
        init = self.cli("initialize")
        self.assertEqual(init.returncode, 0)
        self.profile["db_identity"] = json.loads(init.stdout)["db_identity"]
        self.save_profile()

    def save_profile(self):
        write(self.profile_path, json.dumps(self.profile))

    def cli(self, *args):
        return subprocess.run(self.cmd+list(args), env=self.env, text=True,
                              capture_output=True, timeout=20)

    def closed(self):
        for p in (self.browser_port, self.remote_port):
            with socket.socket() as sock:
                sock.settimeout(.5)
                self.assertNotEqual(sock.connect_ex(("127.0.0.1",p)),0)

    def refuse(self):
        self.save_profile()
        before = self.db.read_bytes()
        result = self.cli("serve")
        self.assertEqual(result.returncode,1)
        self.assertNotIn("H43_CORE_READY",result.stdout)
        self.closed()
        self.assertEqual(self.db.read_bytes(),before)

    @contextmanager
    def serving(self):
        self.save_profile()
        proc = subprocess.Popen(self.cmd+["serve"],env=self.env,stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE,text=True)
        try:
            self.assertTrue(select.select([proc.stdout],[],[],15)[0],"startup timeout")
            self.assertEqual(proc.stdout.readline().strip(),"H43_CORE_READY")
            yield
        finally:
            proc.terminate()
            proc.communicate(timeout=20)
            self.assertEqual(proc.returncode,0)
            self.closed()

    def http(self,method,path,body=None,cookie=None,status=200,origin=True):
        headers={"Host":"montara.test"}
        if cookie is not None:
            headers["Cookie"]=cookie
        if body is not None:
            headers["Content-Type"]="application/json"
            if origin:
                headers["Origin"]=self.idp.origin
            body=json.dumps(body).encode()
        with closing(HTTPConnection("127.0.0.1",self.browser_port,timeout=10)) as conn:
            conn.request(method,path,body,headers)
            res=conn.getresponse()
            raw=res.read()
            self.assertIn(res.status,status if isinstance(status,tuple) else (status,),path)
            return json.loads(raw) if raw else {},res.headers

    def login(self,subject,*,beta=True,status=303):
        _,h=self.http("GET","/auth/login",status=303)
        cookie=h["Set-Cookie"].split(";",1)[0]
        q=parse_qs(urlsplit(h["Location"]).query)
        self.assertEqual(q.get("prompt"),None if beta else ["select_account"])
        self.assertEqual(q["code_challenge_method"],["S256"])
        state,code=self.idp.issue(h["Location"],subject)
        _,h=self.http("GET","/auth/callback?"+urlencode({"state":state,"code":code}),
                      cookie=cookie,status=status)
        if status!=303:
            return
        cookie=next(v for v in h.get_all("Set-Cookie") if v.startswith("__Host-montara-session=")).split(";",1)[0]
        me,_=self.http("GET","/api/me",cookie=cookie)
        return cookie,me["account_id"],me["session_context"]

    def post(self,session,op,body,status=200):
        return self.http("POST","/api/companion/"+op,{**body,"session_context":session[2]},
                         session[0],status)[0]

    def project(self,session):
        return self.http("POST","/api/projects",{"name":"synthetic","session_context":session[2]},
                         session[0],201)[0]["id"]

    def tls(self,device,op,body,status=200):
        # Pace requests under the unchanged protected server peer budget.
        time.sleep(.26)
        ctx=ssl.create_default_context(cafile=str(self.server_ca))
        ctx.hostname_checks_common_name=False
        ctx.load_cert_chain(*device[:2])
        with closing(NamedConnection(("127.0.0.1",self.remote_port),SERVICE,ctx)) as conn:
            conn.request("POST","/companion/v1/"+op,json.dumps(body).encode(),
                         {"Host":SERVICE,"Content-Type":"application/json"})
            res=conn.getresponse()
            out=json.loads(res.read())
            self.assertIn(res.status,status if isinstance(status,tuple) else (status,),op)
            return out

    def peer(self,device,op,status=200,**body):
        proto={"protocol_min":1,"protocol_max":1} if op=="hello" else {"protocol":1}
        return self.tls(device,op,{**proto,"capabilities":BOTH,"issued_at":int(time.time()),
                                   "nonce":str(uuid4()),**body},status)

    def link(self,session,project,label,rotate=None):
        inv=self.post(session,"invite",{"project_id":project,"rotate_device_id":rotate,"consent":True})
        key=ec.generate_private_key(ec.SECP256R1())
        csr=x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).sign(
            key,hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode("ascii")
        confirm=secrets.token_urlsafe(32)
        approved=self.post(session,"invite-approve",{"invitation":inv["invitation"],"csr":csr,
            "csr_sha256":hashlib.sha256(csr.encode("ascii")).hexdigest(),
            "confirmation_sha256":hashlib.sha256(confirm.encode("ascii")).hexdigest(),"consent":True})
        device=(write(self.root/(label+".crt"),approved["certificate"]),
                write(self.root/(label+".key"),key.private_bytes(serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,serialization.NoEncryption()).decode("ascii")),
                inv["scope"])
        self.assertEqual(self.tls(device,"pair-confirm",{"nonce":str(uuid4()),"code":inv["invitation"],
                         "confirmation":confirm})["scope"],inv["scope"])
        self.assertEqual(self.peer(device,"hello")["scope"],inv["scope"])
        return device

    def plan(self,session,project,device):
        rows=[self.peer(device,"register-original",selection_id=str(uuid4()),kind=k,role="original",
                        sha256=hashlib.sha256(str(i).encode()).hexdigest(),size_bytes=128,consent=True)
              for i,k in enumerate(("video","video","audio","audio"))]
        body={"project_id":project,"expected_revision":None,"device_id":device[2]["device"],
              "song_start_sample":0,"sample_count":288000,
              "tracks":[{"representation_id":r["representation_id"],"role":role,
                         "offset_samples":0,"fader_db":0,"mute":False}
                        for r,role in zip(rows[2:],("bass","keys"))],"consent":True}
        return rows,self.post(session,"save-mix-recipe",body)

    def job(self,session,project,rev,key,mix=True):
        return self.post(session,"create-mix-job" if mix else "create-job",
            {"project_id":project,"key":key,("mix_revision_id" if mix else "recipe_id"):rev["id"],"consent":True})

    def claim(self,session,job):
        return self.post(session,"claim",{"job_id":job["id"],"consent":True})

    def assign(self,session,device,ref,key):
        self.post(session,"assign",{"device_id":device[2]["device"],"ref":ref,"request_id":key,"consent":True})
        return self.peer(device,"issue-execution",ref=ref,request_id=key)

    def commit(self,device,ref,grant,manifest):
        return self.peer(device,"commit",ref=ref,grant=grant["grant"],
            envelope_sha256=envelope_digest(grant["envelope"]),candidate_manifest=manifest,location_id=str(uuid4()))

    def frame(self,session,project,rows,receipt):
        shots=[{"representation_id":rows[0]["representation_id"],"song_start_frame":0,
                "source_start_frame":0,"frame_count":61},
               {"representation_id":rows[1]["representation_id"],"song_start_frame":61,
                "source_start_frame":61,"frame_count":119}]
        return self.post(session,"save-frame-recipe",{"project_id":project,"expected_revision":None,
                    "master":receipt["binding"]["representation_id"],"shots":shots,"consent":True})

    def durable(self):
        with closing(sqlite3.connect(self.db)) as db:
            return {t:db.execute("SELECT * FROM "+t+" ORDER BY rowid").fetchall() for t in
                ("accounts","oidc_identities","projects","recipe_revisions","recipe_inputs",
                 "mix_revisions","mix_tasks","jobs","tasks","attempts","channel_devices",
                 "channel_credentials","remote_issued_keys","remote_invitations",
                 "representations","companion_deliveries","channel_assignments","lifecycle_originals")}

    def test_promote_and_two_owner_authority(self):
        with self.serving():
            a=self.login("owner-a",beta=False)
            pa=self.project(a)
            da=self.link(a,pa,"a")
            ra,ma=self.plan(a,pa,da)
            ja=self.job(a,pa,ma,"a-mix")
            fa=self.claim(a,ja)
            ga=self.assign(a,da,fa,"a-mix")
            receipt_a=self.commit(da,fa,ga,mix_fixture.MixAuthorityTests.manifest(self,ma))
            frame_a=self.frame(a,pa,ra,receipt_a)
            preview_a=self.peer(da,"read-preview",recipe_revision_id=frame_a["id"])
        previous=self.durable()
        before=self.db.read_bytes()
        ca_before=(self.root/"authority/authority.json").read_bytes()
        # Explicit beta profile negatives; no accidental two-subject legacy.
        for mode,subjects in ((None,["owner-a","owner-b"]),("unknown",["owner-a","owner-b"]),
                              ("private-beta-v1",["owner-a"]),("private-beta-v1",["owner-a","owner-a"]),
                              ("private-beta-v1",["owner-b","owner-c"])):
            self.profile.pop("authority_mode",None)
            if mode is not None:
                self.profile["authority_mode"]=mode
            self.profile["allowed_subjects"]=subjects
            self.refuse()
        self.profile.update(authority_mode="private-beta-v1",allowed_subjects=["owner-a","owner-b"])
        self.save_profile()
        self.assertNotEqual(self.cli("initialize").returncode,0)
        self.assertEqual(self.db.read_bytes(),before)
        with self.serving():
            self.assertEqual(self.db.read_bytes(),before)
            self.login("owner-c",status=401)
            self.assertEqual(self.durable(),previous)
            self.http("GET","/api/me",cookie=a[0],status=401)
            a2=self.login("owner-a")
            b=self.login("owner-b")
            self.assertEqual(a2[1],a[1])
            self.assertNotEqual(b[1],a[1]) # fixture ID tokens deliberately share email
            pb=self.project(b)
            self.assertNotEqual(pa,pb)
            db=self.link(b,pb,"b")
            self.assertNotEqual(da[2]["device"],db[2]["device"])
            self.assertEqual(self.peer(da,"hello")["scope"],da[2])
            for owner,project,other in ((a2,pa,pb),(b,pb,pa)):
                self.assertEqual([x["id"] for x in self.http("GET","/api/projects",cookie=owner[0])[0]],[project])
                self.http("GET","/api/projects/"+other+"/recipe",cookie=owner[0],status=404)
                self.post(owner,"invite",{"project_id":other,"rotate_device_id":None,"consent":True},403)
            self.http("GET","/api/recipes/"+frame_a["id"],cookie=b[0],status=404)
            self.http("POST","/api/projects",{"name":"bad","session_context":a2[2]},b[0],409)
            self.post(b,"get-mix-recipe",{"project_id":pa,"mix_revision_id":ma["id"],"consent":True},404)
            self.post(b,"revoke",{"device_id":da[2]["device"],"consent":True},403)
            self.post(b,"invite",{"project_id":pb,"rotate_device_id":da[2]["device"],"consent":True},403)
            self.peer(db,"read-preview",403,recipe_revision_id=frame_a["id"])
            self.peer(db,"read-mix-binding",403,mix_revision_id=ma["id"])
            self.peer(db,"status",403,ref=fa)
            self.peer(db,"issue-receipt",403,ref=fa,request_id="a-mix")
            ar=self.peer(da,"issue-receipt",ref=fa,request_id="a-mix")["grant"]
            self.peer(db,"read-receipt",403,ref=fa,grant=ar)
            self.assertEqual(self.peer(da,"read-receipt",ref=fa,grant=ar),receipt_a)
            self.assertEqual(self.peer(da,"read-preview",recipe_revision_id=frame_a["id"]),preview_a)
            rb,mb=self.plan(b,pb,db)
            self.assertTrue(set(x["representation_id"] for x in ra).isdisjoint(x["representation_id"] for x in rb))
            self.peer(da,"hello")
            self.peer(db,"hello")
            ea=self.job(a2,pa,frame_a,"a-export",mix=False)
            fe=self.claim(a2,ea)
            ge=self.assign(a2,da,fe,"a-export")
            self.peer(db,"authorize-execution",403,ref=fe,grant=ge["grant"],
                      envelope_sha256=envelope_digest(ge["envelope"]))
            self.post(b,"assign",{"device_id":db[2]["device"],"ref":fe,"request_id":"a-export","consent":True},(403,404))
            self.assertEqual(self.peer(db,"discover")["assignments"],[])
            jb=self.job(b,pb,mb,"b-mix")
            self.assertIsNone(self.claim(b,jb)) # global scheduler unchanged
            sem=ge["envelope"]["snapshot"]["stage_semantics"]
            em={"schema":2,"job_id":fe["job_id"],"task_id":fe["task_id"],"attempt_id":fe["id"],
                "generation":fe["generation"],"recipe_revision_id":frame_a["id"],
                "snapshot_sha256":ge["envelope"]["snapshot_sha256"],"stage_semantics":sem,
                "candidate":{"sha256":"a"*64,"size_bytes":128,
                             "engine_version":sem["engine_version"],"engine_revision":sem["engine_revision"]}}
            self.commit(da,fe,ge,em)
            fb=self.claim(b,jb)
            self.assertIsNotNone(fb)
            gb=self.assign(b,db,fb,"b-mix")
            bm=mix_fixture.MixAuthorityTests.manifest(self,mb)
            self.peer(da,"commit",403,ref=fb,grant=gb["grant"],envelope_sha256=envelope_digest(gb["envelope"]),
                      candidate_manifest=bm,location_id=str(uuid4()))
            receipt_b=self.commit(db,fb,gb,bm)
            frame_b=self.frame(b,pb,rb,receipt_b)
            self.peer(da,"read-preview",403,recipe_revision_id=frame_b["id"])
            self.assertEqual(self.peer(db,"read-preview",recipe_revision_id=frame_b["id"])["snapshot"]["recipe_revision_id"],frame_b["id"])
            # Same device renewal, not a new account/project/media association.
            db2=self.link(b,pb,"b-renewed",rotate=db[2]["device"])
            self.assertEqual(db2[2],db[2])
            self.peer(db,"hello",403)
            self.assertEqual(self.peer(db2,"read-mix-binding",mix_revision_id=mb["id"])["binding"],receipt_b["binding"])
            br=self.peer(db2,"issue-receipt",ref=fb,request_id="b-mix")["grant"]
            self.assertEqual(self.peer(db2,"read-receipt",ref=fb,grant=br),receipt_b)
            self.assertEqual(self.peer(da,"hello")["scope"],da[2])
        final=self.durable()
        self.assertEqual((self.root/"authority/authority.json").read_bytes(),ca_before)
        # Original durable rows remain included; only B's rotation changes its credential.
        for table in previous:
            self.assertTrue(all(row in final[table] for row in previous[table]),table)
        with self.serving():
            self.assertEqual(self.durable(),final)
            a3=self.login("owner-a")
            b3=self.login("owner-b")
            self.assertEqual(a3[1],a2[1])
            self.assertEqual(b3[1],b[1])
            self.assertEqual(self.peer(da,"hello")["scope"],da[2])
            self.assertEqual(self.peer(db2,"hello")["scope"],db2[2])
            self.assertEqual(self.peer(da,"read-preview",recipe_revision_id=frame_a["id"]),preview_a)
            self.post(b3,"revoke",{"device_id":db2[2]["device"],"consent":True})
            self.peer(db2,"hello",403)
            self.assertEqual(self.peer(da,"hello")["scope"],da[2])
        # New launcher rejects downgrade even when the unadmitted device is revoked.
        self.profile.pop("authority_mode")
        self.profile["allowed_subjects"]=["owner-a"]
        self.refuse()
        with closing(sqlite3.connect(self.db)) as sql:
            self.assertEqual(sql.execute("PRAGMA user_version").fetchone(),(12,))
            self.assertEqual(sql.execute("PRAGMA foreign_key_check").fetchall(),[])
            self.assertEqual(sql.execute("SELECT count(*) FROM oidc_identities").fetchone(),(2,))
            self.assertEqual(sql.execute("SELECT count(*) FROM companion_deliveries WHERE receipt IS NOT NULL").fetchone(),(3,))
        for name in ("media","workspace","artifact"):
            self.assertEqual(list((self.root/name).iterdir()),[])
        print("H44_COMMON_AUTHORITY=PASS LEGACY_PROMPT BETA_NO_FORCED_PROMPT TWO_REAL_OIDC_SUBJECTS SAME_EMAIL THIRD_DENIED NO_ACCOUNT_ON_DENIAL N1 OWNER_PROJECT_DEVICE_ISOLATION EXACT_REF_MTLS_DENIED SERIAL_SCHEDULER SAME_UUID_RENEWAL RESTART_RECEIPTS REVOCATION_ISOLATED COHORT_DOWNGRADE_DENIED HISTORY_PRESERVED SCHEMA12 AV=0 WAN=0",flush=True)


if __name__=="__main__":
    unittest.main(verbosity=2)
