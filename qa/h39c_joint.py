"""H3.9c joint QA only, synthetic metadata; hosted isolated Linux."""
import hashlib
import json
import os
from pathlib import Path
import random
import select
import socket
import sqlite3
import ssl
import subprocess
import sys
import sysconfig
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import asdict
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

source=Path(sys.argv[1]).resolve()
sys.path[:0]=[str(source/p) for p in ("experiments/remote_h39_pilot","experiments/remote_h39_credentials",
    "experiments/remote_h39_lab","experiments/companion_h3_3","experiments/companion_h3_2","tests")]
import montara_core
import client
from credentials import CredentialProfile
from client import LifecycleClient, RemoteService, ChannelError, ChannelRejected
from lifecycle import State, SHORT_LAYOUT, installation_lock, Lease, run_once, read, poll_delay
from local import LocalError
from lab import server_fixture, SERVICE
from persistent_issuer import PersistentIssuer, copy_authority
from isolated import IsolatedRelay, lab_environment, UPSTREAM, FORBIDDEN
from route_lab import Route
import test_companion_invitations as fixture
from test_companion_channel import make_ca, make_cert
from test_oidc_http import TestIdP
from montara_core.adapters.oidc import OIDCProvider
from montara_core.api.authenticated import create_authenticated_server
from montara_core.application.identity import AuthenticationService, OIDCSettings
from montara_core.bootstrap.channel import create_remote_channel_server, RemoteLimits
from montara_core.bootstrap.config import Config
from montara_core.bootstrap.core import build_core
from montara_core.domain.companion import envelope_digest
from montara_core.adapters.native_engine_process import run_native, NativeStopped
from montara_core.adapters.zucker_engine import EngineStopped
from cryptography import x509

real_time=time.time

def need(ok,msg):
    if not ok:raise AssertionError(msg)

def emit(name,data):
    print(name+"="+json.dumps(data,sort_keys=True,separators=(",",":")),flush=True)

def private_dir(p):
    p.mkdir(mode=0o700);return p

def put(p,b):
    with os.fdopen(os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),"wb") as f:f.write(b)
    return p

def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def files(root):
    return {str(p.relative_to(root)):digest(p) for p in root.rglob("*") if p.is_file()}

def ms(t):
    return round((time.monotonic()-t)*1000,3)

def stats(v):
    import math
    v=sorted(v)
    return {"n":len(v),"p95_ms":round(v[max(0,math.ceil(.95*len(v))-1)],3) if v else None,
            "max_ms":round(v[-1],3) if v else None}

def server_process(config_path):
    """Actual separate Core process. Local pipe is trusted fixture control only."""
    cfg=json.loads(Path(config_path).read_text());root=Path(cfg["root"])
    issuer=PersistentIssuer.load(root/"authority",expected_ca_sha256=cfg["pin"],now=int(real_time()))
    need(issuer.ca_pem.encode("ascii")== (root/"client-ca.pem").read_bytes(),"CA pin/public mismatch")
    oidc=dict(cfg["oidc"]);oidc["client_secret_file"]=Path(oidc["client_secret_file"])
    settings=OIDCSettings(**oidc)
    core=build_core(Config(sqlite_path=root/"core.db",oidc=settings),enable_companion=True,enable_channel=True,
        pairing_environment=fixture.fixture.ENV,enable_lifecycle=True,certificate_issuer=issuer)
    provider=OIDCProvider(settings,(root/"secret").read_text(),ssl_context=ssl.create_default_context(cafile=str(root/"idp"/"test-ca.pem")))
    auth=AuthenticationService(core.identity,provider,admitted={(settings.issuer,s) for s in ("owner-a","owner-b")})
    browser=create_authenticated_server(0,settings.public_origin,core,auth)
    tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(cfg["browser_cert"],cfg["browser_key"])
    browser.socket=tls.wrap_socket(browser.socket,server_side=True)
    remote=create_remote_channel_server(core,root/"server"/"server.crt",root/"server"/"server.key",root/"client-ca.pem",
             service_name=SERVICE,port=UPSTREAM,limits=RemoteLimits(dispatch_wait=1))
    threads=[threading.Thread(target=s.serve_forever,kwargs={"poll_interval":.02}) for s in (browser,remote)]
    for t in threads:t.start()
    try:
        print(json.dumps({"ready":True,"pid":os.getpid(),"browser":browser.server_port,"ca_matches":issuer.ca_sha256==cfg["pin"]}),flush=True)
        for line in sys.stdin:
            cmd=json.loads(line)
            if cmd["op"]=="close":break
            if cmd["op"]=="historical":
                offset=cmd["offset"];need(-86400<offset<-86000,"historical issue offset only")
                time.time=lambda:real_time()+offset;out={"ok":True}
            elif cmd["op"]=="real":time.time=real_time;out={"ok":True}
            elif cmd["op"]=="snapshot":out=remote.snapshot()
            elif cmd["op"]=="cancel":
                ref=cmd["ref"];core.jobs.cancel(cmd["owner"],ref["job_id"],ref["generation"],ref["id"]);out={"ok":True}
            else:raise AssertionError("unknown fixture command")
            print(json.dumps(out),flush=True)
    finally:
        time.time=real_time
        for s in (remote,browser):s.shutdown();s.server_close()
        for t in threads:t.join(5);need(not t.is_alive(),"Core threads not closed")
    print(json.dumps({"closed":True}),flush=True)

class CoreChild:
    def __init__(self,config,log):
        self.proc=subprocess.Popen([sys.executable,"-I","-B",str(Path(__file__).absolute()),str(source),"server",str(config)],
          stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=log,text=True,bufsize=1)
        try:
            self.ready=self.read()
            need(self.ready["ready"] and self.ready["ca_matches"] and self.ready["pid"]==self.proc.pid,"Core ready")
        except BaseException:
            self.proc.terminate();self.proc.wait(timeout=10);raise
    def read(self):
        need(bool(select.select([self.proc.stdout],[],[],15)[0]),"Core child response timeout")
        line=self.proc.stdout.readline();need(bool(line),"Core child exited")
        return json.loads(line)
    def cmd(self,op,**kw):
        self.proc.stdin.write(json.dumps({"op":op,**kw})+"\n");self.proc.stdin.flush()
        return self.read()
    def close(self):
        if self.proc.poll() is None:
            self.proc.stdin.write('{"op":"close"}\n');self.proc.stdin.flush()
            need(self.read()=={"closed":True},"Core close")
            need(self.proc.wait(timeout=10)==0,"Core exit")
        self.proc.stdin.close();self.proc.stdout.close()
        need(self.proc.returncode==0,"Core exit code")

class Gate(unittest.TestCase):
    request_browser=fixture.InvitationTests.request_browser
    login=fixture.InvitationTests.login
    browser_post=fixture.InvitationTests.browser_post
    invite=fixture.InvitationTests.invite
    issue=fixture.InvitationTests.issue
    manifest=staticmethod(fixture.InvitationTests.manifest)

    def setUp(self):
        stage,_=lab_environment();self.root=stage/"core"
        self.idp=TestIdP(private_dir(self.root/"idp"));self.idp.browser_enabled=True;self.addCleanup(self.idp.close)
        secret=put(self.root/"secret",self.idp.secret.encode());self.settings=self.idp.settings(secret)
        browser_ca=make_ca(self.root,"browser-ca");self.ca=browser_ca[2]
        self.server_cert=make_cert(self.root,"browser",browser_ca,server=True)
        self.server_ca,_,_=server_fixture(self.root/"server",int(real_time()))
        issuer=PersistentIssuer.initialize(self.root/"authority",now=int(real_time())-86400-600)
        self.pin=issuer.ca_sha256;self.issuer_ca=put(self.root/"client-ca.pem",issuer.ca_pem.encode("ascii"))
        self.ca_hash=digest(self.root/"authority"/"authority.json")
        copy_authority(self.root/"authority",self.root/"backup",expected_ca_sha256=self.pin,now=int(real_time()))
        del issuer
        oidc={k:str(v) if isinstance(v,Path) else v for k,v in asdict(self.settings).items()}
        self.config_path=put(self.root/"launch.json",json.dumps({"root":str(self.root),"pin":self.pin,"oidc":oidc,
             "browser_cert":str(self.server_cert[0]),"browser_key":str(self.server_cert[1])}).encode())
        self.log=open(self.root/"child.log","w+b");self.addCleanup(self.log.close)
        self.child=None;self.addCleanup(self.close_child);self.start_child()
        self.service=RemoteService(SERVICE,443);self.direct=Route("127.0.0.1",UPSTREAM,SERVICE,443)
        self.cookie_a,self.owner_a,self.context_a=self.login("owner-a")
        self.cookie_b,self.owner_b,self.context_b=self.login("owner-b")
        self.project_a=self.project(self.cookie_a,self.context_a,"A")
        self.project_b=self.project(self.cookie_b,self.context_b,"B")

    def start_child(self):
        self.child=CoreChild(self.config_path,self.log);self.browser=SimpleNamespace(server_port=self.child.ready["browser"])

    def close_child(self):
        if self.child is not None:
            child=self.child;self.child=None
            try:child.close()
            except BaseException:
                if child.proc.poll() is None:child.proc.terminate();child.proc.wait(timeout=10)
                raise

    def project(self,cookie,context,label):
        status,_,raw=self.request_browser("POST","/api/projects",cookie=cookie,body={"name":label,"session_context":context})
        need(status==201,"create project");return json.loads(raw)["id"]

    def profile(self,label):
        return CredentialProfile(private_dir(self.root/("profile-"+label)),private_dir(self.root/("state-"+label)),
             self.server_ca,self.issuer_ca,self.service,clock=lambda:time.time())

    def reopen(self,p):
        return CredentialProfile(p.root.path,p.state.path,self.server_ca,self.issuer_ca,self.service,clock=lambda:time.time())

    def peer(self,p,route,folder=None,scope=None):
        if folder is None:
            with installation_lock(p.state):folder,scope=p.selected()
        c=LifecycleClient(route.host,route.port,self.server_ca,folder/"device.crt",folder/"device.key",scope,timeout=5,remote_service=self.service)
        need(c.hello()["scope"]==scope,"scope hello");return c

    def prepare(self,p,iv,kw):
        with installation_lock(p.state):packet=p.prepare(iv)
        approved=self.issue({**packet,"consent":True},**kw)
        with installation_lock(p.state):folder=p.install(approved).path
        return approved,folder

    def confirm(self,p,iv,route):
        with installation_lock(p.state):return p.confirm(iv,route.host,route.port,consent=True)

    def enroll(self,label,project,kw,route):
        p=self.profile(label);iv=self.invite(project=project,**kw)
        self.prepare(p,iv,kw);self.confirm(p,iv,route)
        return p,self.peer(p,route)

    def rows(self,sql,args=()):
        with closing(sqlite3.connect(self.root/"core.db")) as db:return db.execute(sql,args).fetchall()

    def authority_snapshot(self):
        return {t:self.rows("SELECT * FROM "+t+" ORDER BY 1") for t in (
            "channel_devices","channel_credentials","channel_assignments","companion_grants",
            "companion_deliveries","jobs","tasks","attempts","remote_invitations","remote_issued_keys")}

    def assign(self,scope,recipe,key):
        job=self.browser_post("create-job",{"project_id":self.project_a,"key":key,"recipe_id":recipe,"consent":True})
        ref=self.browser_post("claim",{"job_id":job["id"],"consent":True})
        need(isinstance(ref,dict),"single running claim");req=key+"-request"
        self.browser_post("assign",{"device_id":scope["device"],"ref":ref,"request_id":req,"consent":True})
        return ref,req

    def originals(self,p,c):
        st=State(p.state.path,c.expected_scope,workspace_layout=SHORT_LAYOUT)
        original=private_dir(self.root/"originals");dest=private_dir(self.root/"output");ids=[]
        with installation_lock(st.install):
            st.destination(dest,True)
            for name,kind in (("camera.mp4","video"),("master.wav","audio")):
                path=put(original/name,("synthetic-"+kind).encode());selection=str(uuid4())
                st.selection(selection,path,kind,True);ids.append(st.register(c,selection)["representation_id"])
        recipe=self.browser_post("save-recipe",{"project_id":self.project_a,"expected_revision":None,
          "master":ids[1],"shots":[{"representation_id":ids[0],"start_ms":0,"end_ms":1000}],"consent":True})
        return st,original,dest,recipe["id"]

    def runTest(self):
        need(self.rows("PRAGMA user_version")==[(10,)],"schema10")
        kwb={"cookie":self.cookie_b,"context":self.context_b};offset=-86400+25
        self.child.cmd("historical",offset=offset)
        try:
            with patch("time.time",side_effect=lambda:real_time()+offset):
                pa,old=self.enroll("a",self.project_a,{},self.direct);scope=old.expected_scope
                st,original,dest,recipe=self.originals(pa,old);original_hash=files(original)
                ref,req=self.assign(scope,recipe,"historical-receipt")
                grant,env=old.issue_execution(ref,req)
                receipt=old.commit(ref,grant,envelope_digest(env),self.manifest(ref,env),str(uuid4()))
                iv=self.invite(rotate=scope["device"]);approved,folder=self.prepare(pa,iv,{})
                expires=approved["expires_at"];actual=client._ServiceConnection.getresponse;seen=[]
                def lost(conn,*a,**kw):
                    response=actual(conn,*a,**kw);seen.append(response.status)
                    need(response.status==200,"confirmation HTTP status")
                    def unread(*args,**kwargs):raise OSError("QA dropped committed confirmation body")
                    response.read=unread;return response
                with patch.object(client._ServiceConnection,"getresponse",lost):
                    with installation_lock(pa.state),self.assertRaises(ChannelError):
                        pa.confirm(iv,self.direct.host,self.direct.port,consent=True)
                need(seen==[200],"one confirmation")
                with installation_lock(pa.state):
                    packet=pa.recovery_request()
                    with self.assertRaises(ChannelError):pa.selected()
                need(self.rows("SELECT confirmed FROM remote_invitations WHERE code_hash=?",(packet["invitation_sha256"],))==[(1,)],"actual committed confirmation")
        finally:self.child.cmd("real")
        pb,b=self.enroll("b",self.project_b,kwb,self.direct)
        with installation_lock(pb.state):bf,_=pb.selected()
        b_files=files(pb.root.path)
        with socket.socket() as forbidden:
            forbidden.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);forbidden.bind(("127.0.0.1",FORBIDDEN));forbidden.listen(2)
            with socket.create_connection(("127.0.0.1",FORBIDDEN),timeout=2) as probe:
                conn,_=forbidden.accept();conn.close()
            with IsolatedRelay(private_paths=[self.root/"authority"/"authority.json",self.root/"backup"/"authority.json",
                 self.root/"core.db",self.root/"server"/"server.key",bf/"device.key"],delay_ms=40) as relay:
                relayed=Route(*relay.address,SERVICE,443);other=self.peer(pb,relayed);need(other.discover()==[],"independent link")
                before=self.authority_snapshot();pid=self.child.proc.pid;self.close_child()
                need(digest(self.root/"authority"/"authority.json")==self.ca_hash,"CA changed before restart")
                start=time.monotonic();self.start_child();restart_ms=ms(start)
                need(self.child.proc.pid!=pid and self.authority_snapshot()==before,"process restart changed authority")
                need(digest(self.root/"authority"/"authority.json")==self.ca_hash,"CA changed after restart")
                old_owner=(self.owner_a,self.owner_b)
                self.cookie_a,self.owner_a,self.context_a=self.login("owner-a")
                self.cookie_b,self.owner_b,self.context_b=self.login("owner-b")
                kwb={"cookie":self.cookie_b,"context":self.context_b}
                need(old_owner==(self.owner_a,self.owner_b),"owner identity after restart")
                need(other.hello()["scope"]==b.expected_scope and other.discover()==[],"B not authorized after restart")
                emit("PROCESS_RESTART",{"distinct_pid":True,"authority_snapshot_equal":True,"same_ca_bytes":True,"restart_ms":restart_ms,"old_b_hello":True})
                remain=max(0,expires-real_time()+1.1);need(remain<=35,"unexpected historical leaf duration")
                time.sleep(remain)
                cert=x509.load_pem_x509_certificate((folder/"device.crt").read_bytes())
                need(int(cert.not_valid_after_utc.timestamp())==expires and real_time()>=expires,"X509 expiry")
                with self.assertRaises(ChannelError):self.peer(pa,relayed,folder,scope)
                pa=self.reopen(pa)
                with installation_lock(pa.state):
                    with self.assertRaises(ChannelError):pa.recover(relayed.host,relayed.port)
                    with self.assertRaises(ChannelError):pa.selected()
                    need(pa.recovery_request()==packet,"recovery journal changed")
                snap=self.authority_snapshot();start=time.monotonic()
                status=self.browser_post("invite-recovery-status",packet)
                need(status["state"]=="confirmed" and status["scope"]==scope and status["expires_at"]==expires,"owner recovery status")
                self.browser_post("invite-recovery-status",packet,**kwb,status=403)
                replacement=self.browser_post("invite-recover",packet)
                after=self.authority_snapshot()
                for table in ("channel_devices","channel_credentials","companion_deliveries","companion_grants","channel_assignments","jobs","tasks","attempts"):
                    need(after[table]==snap[table],"status/recover changed authority")
                with installation_lock(pa.state):
                    req2=pa.resolve_recovery(status,replacement,consent=True)
                    with self.assertRaises(ChannelError):pa.selected()
                new_approved=self.issue({**req2,"consent":True})
                with installation_lock(pa.state):
                    pa.install(new_approved);pa.confirm(replacement,relayed.host,relayed.port,consent=True)
                pa=self.reopen(pa);current=self.peer(pa,relayed)
                need(current.expected_scope==scope,"device identity changed")
                need(current.read_receipt(ref,current.issue_receipt(ref,req))==receipt,"receipt changed after recovery")
                need(self.rows("SELECT count(*) FROM channel_devices")==[(2,)] and files(original)==original_hash and files(pb.root.path)==b_files,"other link or originals changed")
                need(other.discover()==[],"cross link")
                emit("EXPIRED_OWNER_RECOVERY",{"same_uuid":True,"same_receipt":True,"real_x509_expiry":True,
                     "manual_recovery_ms":ms(start),"old_confirm_dispatches":1,"new_key":new_approved["certificate_sha256"]!=approved["certificate_sha256"]})
                print("RESTART_CA_DB_EXPIRED_OWNER_RECOVERY=PASS",flush=True)
                self.load_and_cut(pa,current,other,b_files,pb,st,original,original_hash,dest,recipe,ref,req,receipt,relay,relayed,kwb)
            emit("RELAY_FINAL",relay.final)
        self.close_child()
        print("H39C_JOINT=PASS; CORE_PROCESS_RESTART=PASS; AV_RENDERS=0; REEXECUTIONS=0; PUBLIC_DIALS=0",flush=True)

    def load_and_cut(self,pa,current,other,b_files,pb,st,original,original_hash,dest,recipe,ref,req,receipt,relay,relayed,kwb):
        idle=[other]
        for i in range(10):
            project=self.project_a if i%2==0 else self.project_b;kw={} if i%2==0 else kwb
            _,c=self.enroll("idle-"+str(i),project,kw,self.direct if i%2==0 else relayed)
            idle.append(c);time.sleep(.12)
        need(len({c.expected_scope["device"] for c in [current]+idle})==12,"distinct links")
        ref2,req2=self.assign(current.expected_scope,recipe,"offline-stop")
        item=current.discover()[0];need(item["ref"]==ref2 and item["request_id"]==req2,"active attempt")
        stop=threading.Event();cut=threading.Event();ready=threading.Event()
        renewals=[];failures=[];idle_ok=[];idle_err=[];calls=[];lease_ref=[]
        timing_lock=threading.Lock();original_refresh=Lease.refresh
        def refresh(lease):
            t=time.monotonic();prev=(lease.last,lease.grant);ok=original_refresh(lease)
            with timing_lock:
                if ok:
                    lease_ref[:]=[lease]
                    gh=hashlib.sha256(lease.grant.encode("ascii")).hexdigest()
                    expiry=self.rows("SELECT expires FROM companion_grants WHERE token_sha256=?",(gh,))
                    need(len(expiry)==1 and 118<=expiry[0][0]-int(real_time())<=120,"grant TTL not 120")
                    renewals.append((lease.last,ms(t),lease.grant,expiry[0][0]))
                    if len(renewals)>=3:ready.set()
                else:
                    need((lease.last,lease.grant)==prev,"failed renewal extended authority")
                    failures.append(ms(t))
            return ok
        def poll(i,c):
            rng=random.Random(920+i)
            if stop.wait(rng.uniform(0,10)):return
            errors=0
            while not stop.is_set():
                t=time.monotonic()
                try:
                    need(c.discover()==[],"idle peer got assignment")
                    with timing_lock:idle_ok.append(ms(t))
                    errors=0
                except ChannelRejected:raise
                except ChannelError:
                    with timing_lock:idle_err.append({"during_cut":cut.is_set(),"relay":c.port==relayed.port})
                    errors+=1
                if stop.wait(poll_delay(errors,rng.uniform,idle_profile="attended")):return
        def execute(spec,*,stop_requested):
            calls.append(1)
            pidfile=spec.workspace/"qa-child.pid"
            code="import os,time,sys; from pathlib import Path; Path(sys.argv[1]).write_text(str(os.getpid())); time.sleep(300)"
            try:
                with open(spec.workspace/"qa-child.log","wb") as log:
                    run_native([sys.executable,"-I","-B","-c",code,str(pidfile)],cwd=spec.workspace,
                        env=dict(os.environ),log=log,timeout=210,stop_requested=stop_requested)
                raise AssertionError("cheap child ended without offline stop")
            except NativeStopped:
                need(pidfile.is_file(),"child never ran");pid=int(pidfile.read_text())
                try:os.kill(pid,0)
                except ProcessLookupError:pass
                else:raise AssertionError("child still live")
                self.stopped_at=time.monotonic()
                raise EngineStopped("QA synthetic supervised process drained") from None
        def run_active():
            with installation_lock(st.install),self.assertRaises(EngineStopped):
                run_once(current,st,execute)
        start=time.monotonic();before_counts=self.child.cmd("snapshot");relay_before=relay.snapshot()
        with patch.object(Lease,"refresh",refresh),ThreadPoolExecutor(max_workers=12) as pool:
            futures=[pool.submit(poll,i,c) for i,c in enumerate(idle)];active=pool.submit(run_active)
            try:
                need(ready.wait(85),"two actual refresh cycles missing")
                with timing_lock:
                    last,_,last_grant,last_exp=renewals[-1]
                    need(len(renewals)==3 and all(30<=renewals[i][0]-renewals[i-1][0]<=35 for i in (1,2)),"refresh30 timing")
                cut.set()
                with relay.blocked():
                    active.result(timeout=75)
                    time.sleep(max(0,last+61-time.monotonic()))
                    need(lease_ref[0].stop() and lease_ref[0].last==last and lease_ref[0].grant==last_grant,"offline authority extended")
                    need(60<=self.stopped_at-last<=63,"stop60 timing")
                    gh=hashlib.sha256(last_grant.encode("ascii")).hexdigest()
                    need(self.rows("SELECT expires FROM companion_grants WHERE token_sha256=?",(gh,))==[(last_exp,)],"offline grant extended")
                    need(read(st.attempts,ref2["id"]+".stopped")=={"reason":"engine-drained"},"confirmed stop journal")
                    need(not (st.reservations.path/(ref2["id"]+".released")).exists(),"premature release")
                cut.clear()
            finally:stop.set()
            for f in futures:f.result(timeout=8)
        need(len(calls)==1 and len(failures)>=1,"missing renewal failure or execution")
        need(all(e["during_cut"] and e["relay"] for e in idle_err),"unexpected idle error")
        need(not lease_ref[0].refresh(),"expired lease resumed")
        need(current.status(ref2)["state"]=="running","unexpected Core terminal")
        need(other.hello()["scope"]==other.expected_scope and other.discover()==[],"other link recovery")
        with installation_lock(st.install),self.assertRaises(LocalError):
            run_once(current,st,lambda *a,**kw:need(False,"unexpected reexecution"))
        self.child.cmd("cancel",owner=self.owner_a,ref=ref2)
        with installation_lock(st.install):
            need(run_once(current,st,lambda *a,**kw:need(False,"unexpected reexecution")) is None,"terminal reconcile")
        need(read(st.reservations,ref2["id"]+".released")=={"reason":"stopped"},"reservation not released")
        need(current.read_receipt(ref,current.issue_receipt(ref,req))==receipt,"receipt after cut")
        need(files(original)==original_hash and files(pb.root.path)==b_files and not list(dest.iterdir()),"original/output/other custody")
        need(self.rows("SELECT count(*) FROM attempts")==[(2,)] and
             self.rows("SELECT count(*) FROM companion_deliveries WHERE receipt IS NOT NULL")==[(1,)] and
             self.rows("SELECT count(*) FROM channel_devices")==[(12,)],"attempt/receipt/device cardinality")
        need(self.rows("SELECT count(*) FROM media_locations")==[(0,)] and
             self.rows("SELECT count(*) FROM artifact_publications")==[(0,)],"media transferred")
        after=self.child.cmd("snapshot")
        emit("LATENCY_CUT",{"links":12,"elapsed_s":round(time.monotonic()-start,3),"delay_ms_chunk_direction":40,
            "successful_renewals":len(renewals),"refresh_intervals_s":[round(renewals[i][0]-renewals[i-1][0],3) for i in (1,2)],
            "renewal":stats([x[1] for x in renewals]),"idle":stats(idle_ok),"idle_cut_errors":len(idle_err),
            "failed_renewals":len(failures),"stop_after_last_s":round(self.stopped_at-last,3),
            "cut_gt_60":True,"grant_ttl_120_unchanged":True,"real_child_drained":True,"reexecutions":0,
            "server_delta":{k:after[k]-before_counts[k] for k in ("tls_successes","tls_failures","dispatch_started","dispatch_finished","dispatch_busy","dispatch_wait_timeouts","pre_tls_rejected","peer_rejected","deadline_expired")},
            "relay_before":relay_before,"relay_after":relay.snapshot()})
        print("REAL_REFRESH30_OFFLINE_STOP60_GRANT120_RECONCILE=PASS; AV_RENDERS=0; REEXECUTIONS=0",flush=True)

if __name__=="__main__":
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted","runner only")
    need(sys.flags.isolated and sys.flags.dont_write_bytecode,"isolated interpreter")
    need(Path(montara_core.__file__).resolve().is_relative_to(Path(sysconfig.get_path("purelib")).resolve()),"installed Core required")
    if len(sys.argv)>2 and sys.argv[2]=="server":server_process(sys.argv[3])
    else:
        case=Gate("runTest")
        outcome=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([case]))
        if not outcome.wasSuccessful():
            p=Path(os.environ["H39C_STAGE"])/"core"/"child.log"
            if p.exists():print(p.read_text(errors="replace")[-3000:],flush=True)
        need(outcome.wasSuccessful(),"H39c joint failed")
        print("H39C_GATE_TEARDOWN=PASS",flush=True)
