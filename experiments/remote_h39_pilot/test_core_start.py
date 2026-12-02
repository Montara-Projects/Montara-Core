"""H3.10a focal: installed Core, real private process, no AV or public dials."""
from contextlib import closing
import hashlib
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import secrets
import select
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.parse import urlencode
from uuid import uuid4

SOURCE = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(SOURCE / p) for p in ("experiments/remote_h39_pilot",
    "experiments/remote_h39_credentials", "experiments/companion_h3_3", "tests")]
from persistent_issuer import PersistentIssuer
from lab import server_fixture, SERVICE
from client import LifecycleClient, RemoteService
from pairing import PairingClient
from test_oidc_http import TestIdP
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
import montara_core


def write(path, data):
    path.write_text(data)
    path.chmod(0o600)
    return path


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Startup(unittest.TestCase):
    def test_installed_private_recipe(self):
        self.assertNotIn(str(SOURCE / "src"), str(montara_core.__file__))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            self.root = root
            self.db = root / "core.db"
            self.idp = TestIdP(root)
            try:
                self.exercise()
            finally:
                self.idp.close()

    def exercise(self):
        root = self.root
        now = int(time.time())
        issuer = PersistentIssuer.initialize(root / "authority", now=now)
        ca = write(root / "client-ca.pem", issuer.ca_pem)
        server_ca, cert, key = server_fixture(root / "server", now)
        secret = write(root / "secret", self.idp.secret)
        settings = self.idp.settings(secret)
        self.browser_port, self.remote_port = port(), port()
        while self.remote_port == self.browser_port:
            self.remote_port = port()
        for name in ("media", "workspace", "artifact"):
            (root / name).mkdir(mode=0o700)
        conf = "[http]\nport = "+str(self.browser_port)+"\n[storage]\n"
        for k, v in {"sqlite_path": self.db, "media_root": root/"media",
                     "workspace_root": root/"workspace", "artifact_root": root/"artifact"}.items():
            conf += k+" = "+json.dumps(str(v))+"\n"
        conf += "[oidc]\n"
        for k in ("issuer","authorization_endpoint","token_endpoint","jwks_uri",
                  "client_id","client_secret_file","public_origin"):
            conf += k+" = "+json.dumps(str(getattr(settings,k)))+"\n"
        config = write(root/"core.toml",conf)
        self.profile = {"environment":"h310a-focal", "allowed_subjects":["owner-a"],
            "authority_dir":str(root/"authority"),"ca_sha256":issuer.ca_sha256,
            "client_ca":str(ca),"server_cert":str(cert),"server_key":str(key),
            "service_name":SERVICE,"service_port":443,"remote_port":self.remote_port,
            "db_identity":None,"close_at":now+5400}
        self.profile_path = root/"pilot.json"
        self.cmd = [sys.executable,"-I","-B",str(SOURCE/"experiments/remote_h39_pilot/core_start.py"),
                    "--config",str(config),"--profile",str(self.profile_path)]
        self.env = {**os.environ,"SSL_CERT_FILE":str(root/"test-ca.pem")}
        self.save_profile()
        self.refuse()
        self.assertFalse(self.db.exists())
        initialized = self.run_cli("initialize")
        self.assertEqual(initialized.returncode,0,initialized.stderr)
        self.profile["db_identity"] = json.loads(initialized.stdout)["db_identity"]
        self.save_profile()
        self.assertNotEqual(self.run_cli("initialize").returncode,0)
        # Exact absent database, with valid CA and externally retained DB identity.
        saved = root/"saved.db"
        self.db.rename(saved)
        self.refuse()
        self.assertFalse(self.db.exists())
        self.db.touch(mode=0o600)
        self.refuse()
        self.assertEqual(self.db.stat().st_size,0)
        self.db.unlink()
        with closing(sqlite3.connect(self.db)) as db:
            db.execute("PRAGMA user_version=5")
        self.db.chmod(0o600)
        original_identity=self.profile["db_identity"]
        info=self.db.stat()
        self.profile["db_identity"]=[info.st_dev,info.st_ino]
        self.save_profile()
        self.refuse()
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(),(5,))
        self.db.unlink()
        saved.rename(self.db)
        self.profile["db_identity"]=original_identity
        # Valid schema but wrong origin/environment is rejected even with same inode.
        self.profile["environment"]="wrong-scope"
        self.save_profile()
        self.refuse()
        self.profile["environment"]="h310a-focal"
        self.save_profile()
        # Real process and both real listeners; no alternate composition in test.
        proc=subprocess.Popen(self.cmd+["serve"],env=self.env,stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,text=True)
        try:
            self.assertTrue(select.select([proc.stdout],[],[],15)[0],"startup timeout")
            self.assertEqual(proc.stdout.readline().strip(),"PILOT_CORE_READY")
            self.assertEqual(self.login("unadmitted")[0],401)
            status,cookie,owner,context=self.login("owner-a")
            self.assertEqual(status,200)
            self.cookie,self.context=cookie,context
            project=self.browser("POST","/api/projects",{"name":"synthetic","session_context":context},cookie,201)[1]["id"]
            self.post("invite",{"project_id":project,"rotate_device_id":None,"consent":False},403)
            invite=self.post("invite",{"project_id":project,"rotate_device_id":None,"consent":True})
            key=ec.generate_private_key(ec.SECP256R1())
            csr=x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).sign(
                key,hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode("ascii")
            confirmation=secrets.token_urlsafe(32)
            approved=self.post("invite-approve",{"invitation":invite["invitation"],"csr":csr,
                "csr_sha256":hashlib.sha256(csr.encode("ascii")).hexdigest(),
                "confirmation_sha256":hashlib.sha256(confirmation.encode("ascii")).hexdigest(),"consent":True})
            device_cert=write(root/"device.crt",approved["certificate"])
            device_key=write(root/"device.key",key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,serialization.NoEncryption()).decode("ascii"))
            service=RemoteService(SERVICE)
            peer=PairingClient("127.0.0.1",self.remote_port,server_ca,device_cert,device_key,remote_service=service)
            result=peer._exchange("pair-confirm",{"code":invite["invitation"],"confirmation":confirmation})
            self.assertEqual(result["scope"],invite["scope"])
            peer=LifecycleClient("127.0.0.1",self.remote_port,server_ca,device_cert,device_key,
                invite["scope"],remote_service=service)
            self.assertEqual(peer.hello()["scope"],invite["scope"])
            self.assertEqual(peer.discover(),[])
            camera=peer.register_original(str(uuid4()),"video","a"*64,1)
            master=peer.register_original(str(uuid4()),"audio","b"*64,1)
            recipe=self.post("save-recipe",{"project_id":project,"expected_revision":None,
                "master":master["representation_id"],"shots":[{"representation_id":camera["representation_id"],
                "start_ms":0,"end_ms":1000}],"consent":True})
            job=self.post("create-job",{"project_id":project,"key":"focal","recipe_id":recipe["id"],"consent":True})
            ref=self.post("claim",{"job_id":job["id"],"consent":True})
            self.post("assign",{"device_id":invite["scope"]["device"],"ref":ref,"request_id":"focal","consent":True})
            self.assertEqual(peer.discover()[0]["ref"],ref)
            self.assertEqual(peer.status(ref)["state"],"running")
            def cancel(actor,generation):
                return self.run_cli("cancel","--owner",actor,"--job",ref["job_id"],"--generation",
                    str(generation),"--attempt",ref["id"],"--consent")
            self.assertNotEqual(cancel(str(uuid4()),ref["generation"]).returncode,0)
            self.assertNotEqual(cancel(owner,ref["generation"]+1).returncode,0)
            self.assertEqual(peer.status(ref)["state"],"running")
            self.assertEqual(json.loads(cancel(owner,ref["generation"]).stdout),{"state":"cancelled"})
            self.assertEqual(json.loads(cancel(owner,ref["generation"]).stdout),{"state":"cancelled"})
            self.assertEqual(peer.status(ref)["state"],"cancelled")
            self.assertEqual(peer.discover(),[])
            print("DB_GUARD=PASS OIDC_ADMISSION=PASS N1_CONSENT=PASS MTLS_HELLO=PASS EXACT_CANCEL=PASS AV=0",flush=True)
        finally:
            proc.terminate()
            out,err=proc.communicate(timeout=20)
            self.assertEqual(proc.returncode,0,err)
        self.assert_closed()
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(),(10,))
            self.assertEqual(db.execute("SELECT count(*) FROM attempts").fetchone(),(1,))
            self.assertEqual(db.execute("SELECT count(*) FROM media_locations").fetchone(),(0,))

    def save_profile(self):
        write(self.profile_path,json.dumps(self.profile))

    def run_cli(self,*args):
        return subprocess.run(self.cmd+list(args),env=self.env,text=True,capture_output=True,timeout=20)

    def assert_closed(self):
        for p in (self.browser_port,self.remote_port):
            with socket.socket() as s:
                s.settimeout(.5)
                self.assertNotEqual(s.connect_ex(("127.0.0.1",p)),0)

    def refuse(self):
        result=self.run_cli("serve")
        self.assertEqual(result.returncode,1,result.stderr)
        self.assertNotIn("PILOT_CORE_READY",result.stdout)
        self.assert_closed()

    def browser(self,method,path,body=None,cookie=None,expected=None):
        headers={"Host":"montara.test"}
        if cookie:
            headers["Cookie"]=cookie
        if body is not None:
            headers.update({"Origin":self.idp.origin,"Content-Type":"application/json"})
            body=json.dumps(body).encode()
        with closing(HTTPConnection("127.0.0.1",self.browser_port,timeout=10)) as conn:
            conn.request(method,path,body,headers)
            res=conn.getresponse()
            raw=res.read()
            if expected is not None:
                self.assertEqual(res.status,expected,raw)
            return res.status,json.loads(raw) if raw else {},dict(res.getheaders())

    def login(self,subject):
        _,_,headers=self.browser("GET","/auth/login",expected=303)
        cookie=headers["Set-Cookie"].split(";",1)[0]
        state,code=self.idp.issue(headers["Location"],subject)
        status,_,headers=self.browser("GET","/auth/callback?"+urlencode({"state":state,"code":code}),cookie=cookie)
        if status!=303:
            return status,None,None,None
        # The callback sends two Set-Cookie headers; dict retains the final session.
        cookie=headers["Set-Cookie"].split(";",1)[0]
        status,me,_=self.browser("GET","/api/me",cookie=cookie,expected=200)
        return status,cookie,me["account_id"],me["session_context"]

    def post(self,operation,body,status=200):
        return self.browser("POST","/api/companion/"+operation,
            {**body,"session_context":self.context},self.cookie,status)[1]


if __name__=="__main__":
    unittest.main()
