"""Only the new admission seam, real Core/HTTP/mTLS/SQLite and root IPC.
Reuses existing fixture helpers, never executes PR74's cohort gate.
Actual Efrain IPC/Supervisor pinned in CI; network rules are a double here.
"""
from contextlib import closing,contextmanager
import hashlib
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import secrets
import select
import sqlite3
import subprocess
import sys
import time
import unittest
from uuid import uuid4

import test_h44_private_beta as fixture
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec

SOURCE=fixture.SOURCE
write=fixture.write
IP="8.8.8.8" # public-shaped fixture input, never contacted
OTHER="9.9.9.9"


class AdmissionGate(unittest.TestCase):
    setUp=fixture.PrivateBetaGate.setUp
    save_profile=fixture.PrivateBetaGate.save_profile
    cli=fixture.PrivateBetaGate.cli
    closed=fixture.PrivateBetaGate.closed
    serving=fixture.PrivateBetaGate.serving
    login=fixture.PrivateBetaGate.login
    project=fixture.PrivateBetaGate.project
    tls=fixture.PrivateBetaGate.tls
    peer=fixture.PrivateBetaGate.peer
    link=fixture.PrivateBetaGate.link
    durable=fixture.PrivateBetaGate.durable

    def http(self,method,path,body=None,cookie=None,status=200,origin=True,*,observed=None,extra=None):
        headers={"Host":"montara.test"}
        if cookie is not None:
            headers["Cookie"]=cookie
        if body is not None:
            headers["Content-Type"]="application/json"
            if origin:
                headers["Origin"]=self.idp.origin
            body=json.dumps(body).encode()
        if extra:
            headers.update(extra)
        if observed is not None:
            headers["X-Montara-Admission-IPv4"]=observed
        with closing(HTTPConnection("127.0.0.1",self.browser_port,timeout=10)) as conn:
            conn.request(method,path,body,headers)
            res=conn.getresponse()
            raw=res.read()
            self.assertIn(res.status,status if isinstance(status,tuple) else (status,),path)
            return json.loads(raw) if raw else {},res.headers

    def post(self,session,op,body,status=200,*,observed=None,origin=True):
        return self.http("POST","/api/companion/"+op,{**body,"session_context":session[2]},
                         session[0],status,origin,observed=observed)[0]

    def plan(self,owner,project,mode,device=None):
        return {"owner":owner[1],"project":project,"association_id":str(uuid4()),
                "mode":mode,"device_id":device}

    def profile_admission(self,plans):
        self.profile.update(authority_mode="private-beta-v1",allowed_subjects=["owner-a","owner-b"],
            admission={"schema":1,"window_id":str(uuid4()),"ingress":"exclusive-vpc-v1","plans":plans},
            close_at=int(time.time())+240)
        self.save_profile()

    @contextmanager
    def supervisor(self,*,fault="none",expected):
        plan=write(self.root/"ipc-fixture.json",json.dumps({"admission":self.profile["admission"],
                   "cutoff":self.profile["close_at"],"fault":fault}))
        donor=Path(os.environ["H44_EFRAIN_FIXTURE"]).resolve()
        cmd=["sudo","-n","env","H44_ADMISSION_FIXTURE=1","/usr/bin/python3","-I","-B",
             str(SOURCE/"experiments/remote_h39_pilot/h44_admission_root_fixture.py"),
             str(donor),str(os.getuid()),str(os.getgid()),str(plan)]
        proc=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            self.assertTrue(select.select([proc.stdout],[],[],15)[0],"IPC startup timeout")
            self.assertEqual(proc.stdout.readline().strip(),"IPC_FIXTURE_READY")
            yield
        finally:
            if proc.poll() is None:
                try:
                    proc.stdin.write("stop\n");proc.stdin.flush()
                except BrokenPipeError:
                    pass
            out,err=proc.communicate(timeout=20)
            self.assertEqual(proc.returncode,0,err)
            self.assertEqual(json.loads(out.strip()),{"counts":expected,"closed":True})
            self.assertFalse(Path("/run/montara-h44-admission").exists())

    def issue(self,session,project,label):
        inv=self.post(session,"invite",{"project_id":project,"rotate_device_id":None,"consent":True})
        key=ec.generate_private_key(ec.SECP256R1())
        csr=x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).sign(
            key,hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode("ascii")
        confirm=secrets.token_urlsafe(32)
        approved=self.post(session,"invite-approve",{"invitation":inv["invitation"],"csr":csr,
            "csr_sha256":hashlib.sha256(csr.encode("ascii")).hexdigest(),
            "confirmation_sha256":hashlib.sha256(confirm.encode("ascii")).hexdigest(),"consent":True})
        device=(write(self.root/(label+".crt"),approved["certificate"]),
                write(self.root/(label+".key"),key.private_bytes(serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,serialization.NoEncryption()).decode("ascii")),inv["scope"])
        return device,{"nonce":str(uuid4()),"code":inv["invitation"],"confirmation":confirm}

    def request_body(self,session,plan,device):
        ctx=self.post(session,"admission-context",{"project_id":plan["project"]})
        self.assertEqual(ctx,{"schema":1,"window_id":self.profile["admission"]["window_id"],
                              "project_id":plan["project"],"association_id":plan["association_id"],
                              "mode":plan["mode"],"device_id":plan["device_id"]})
        return {**ctx,"device_id":device[2]["device"],"challenge":secrets.token_hex(32),"consent":True}

    def test_exact_ipc_existing_and_initial(self):
        with self.serving():
            a=self.login("owner-a",beta=False)
            pa=self.project(a)
            da=self.link(a,pa,"a")
            self.post(a,"admission-context",{"project_id":pa},(400,403,404))
        # Provision B using existing verified identity path, no new authority.
        self.profile.update(authority_mode="private-beta-v1",allowed_subjects=["owner-a","owner-b"])
        with self.serving():
            b=self.login("owner-b")
            pb=self.project(b)
        plan_a=self.plan(a,pa,"existing",da[2]["device"])
        plan_b=self.plan(b,pb,"initial")
        self.profile_admission([plan_a,plan_b])
        before=self.db.read_bytes()
        denied=self.cli("serve")
        self.assertEqual(denied.returncode,1)
        self.closed()
        self.assertEqual(self.db.read_bytes(),before)
        with self.supervisor(expected={"admit":2,"confirm":2,"retire":2}):
            with self.serving():
                a=self.login("owner-a")
                b=self.login("owner-b")
                old=self.durable()
                ba=self.request_body(a,plan_a,da)
                self.assertEqual(self.durable(),old)
                self.post(b,"admission-context",{"project_id":pa},403)
                self.post(a,"admission-context",{"project_id":pa},403,observed=IP)
                self.post(a,"admission",ba,403) # no trusted ingress observation
                self.post(a,"admission",ba,403,observed="127.0.0.1")
                self.post(a,"admission",dict(ba,owner=a[1]),403,observed=IP)
                self.post(a,"admission",dict(ba,observed_ipv4=IP),403,observed=IP)
                self.post(a,"admission",dict(ba,consent=False),403,observed=IP)
                self.post(a,"admission",dict(ba,association_id=str(uuid4())),403,observed=IP)
                self.post(a,"admission",dict(ba,window_id=str(uuid4())),403,observed=IP)
                self.post(b,"admission",ba,403,observed=IP)
                self.post(a,"admission",ba,401,observed=IP,origin=False)
                self.http("POST","/api/companion/admission",{**ba,"session_context":b[2]},a[0],409,observed=IP)
                self.peer(da,"hello",403) # valid cert but no network lease
                self.assertEqual(self.durable(),old)
                self.assertEqual(self.post(a,"admission",ba,observed=IP),{"schema":1,"status":"pending"})
                self.post(a,"admission",ba,403,observed=IP)
                self.peer(da,"discover",403) # pending is not active
                self.assertEqual(self.peer(da,"hello")["scope"],da[2])
                self.assertEqual(self.peer(da,"hello")["scope"],da[2]) # no confirm replay
                db,confirm=self.issue(b,pb,"b")
                bb=self.request_body(b,plan_b,db)
                self.tls(db,"pair-confirm",confirm,403) # no admission yet; no domain effect
                self.post(b,"admission",dict(bb,device_id=str(uuid4())),403,observed=IP)
                self.assertEqual(self.post(b,"admission",bb,observed=IP),{"schema":1,"status":"pending"})
                self.peer(db,"hello",403)
                self.assertEqual(self.tls(db,"pair-confirm",confirm)["scope"],db[2])
                self.assertEqual(self.peer(db,"hello")["scope"],db[2])
                self.post(b,"revoke",{"device_id":da[2]["device"],"consent":True},403)
                self.post(a,"revoke",{"device_id":da[2]["device"],"consent":True})
                self.peer(da,"hello",403)
                self.assertEqual(self.peer(db,"hello")["scope"],db[2]) # same IP, other scope stays alive
                self.post(b,"revoke",{"device_id":db[2]["device"],"consent":True})
                self.peer(db,"hello",403)
                self.post(b,"admission",bb,403,observed=IP)
        with closing(sqlite3.connect(self.db)) as sql:
            self.assertEqual(sql.execute("PRAGMA user_version").fetchone(),(12,))
            self.assertEqual(sql.execute("PRAGMA foreign_key_check").fetchall(),[])
            self.assertEqual(sql.execute("SELECT count(*) FROM jobs").fetchone(),(0,))
        print("H44_CORE_SUPERVISOR=PASS REAL_IPC EXACT_EFRAIN_SERVER ROOT_PEER N1_CONTEXT_NO_EFFECT PENDING_BEFORE_MTLS ACTIVE_AFTER_MTLS INITIAL_EXISTING SHARED_NAT REVOKE_NO_REPLAY NO_JOB NO_AV",flush=True)

    def test_confirm_ack_lost_preserves_domain(self):
        with self.serving():
            a=self.login("owner-a",beta=False)
            pa=self.project(a)
        self.profile_admission([self.plan(a,pa,"initial")])
        with self.supervisor(fault="drop-confirm",expected={"admit":1,"confirm":1,"retire":0}):
            proc=subprocess.Popen(self.cmd+["serve"],env=self.env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            try:
                self.assertTrue(select.select([proc.stdout],[],[],15)[0],"startup timeout")
                self.assertEqual(proc.stdout.readline().strip(),"H43_CORE_READY")
                a=self.login("owner-a")
                d,confirm=self.issue(a,pa,"ack-lost")
                body=self.request_body(a,self.profile["admission"]["plans"][0],d)
                self.assertEqual(self.post(a,"admission",body,observed=OTHER),{"schema":1,"status":"pending"})
                self.tls(d,"pair-confirm",confirm,409)
                proc.communicate(timeout=15)
                self.assertEqual(proc.returncode,1)
                self.closed()
                with closing(sqlite3.connect(self.db)) as sql:
                    self.assertEqual(sql.execute("SELECT count(*) FROM remote_invitations WHERE confirmed=1").fetchone(),(1,))
                    self.assertEqual(sql.execute("SELECT count(*) FROM channel_devices WHERE revoked=0").fetchone(),(1,))
                    self.assertEqual(sql.execute("SELECT count(*) FROM jobs").fetchone(),(0,))
            finally:
                if proc.poll() is None:
                    proc.terminate();proc.communicate(timeout=20)
        print("H44_CONFIRM_ACK_LOST=PASS CORE_STOP DOMAIN_CONFIRM_PRESERVED NO_REPLAY NO_REVOKE NO_JOB",flush=True)


if __name__=="__main__":
    unittest.main(verbosity=2)
