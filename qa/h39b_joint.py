"""H3.9b QA integration only: real Core, LabIssuer, CredentialProfile, isolated network."""
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import ssl
import sys
import sysconfig
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from unittest.mock import patch
from uuid import uuid4

source=Path(sys.argv[1]).resolve()
sys.path[:0]=[str(source/p) for p in ("experiments/remote_h39_credentials","experiments/remote_h39_lab",
    "experiments/companion_h3_3","experiments/companion_h3_2","tests")]
import montara_core
import client
import credentials
from credentials import CredentialProfile
from client import LifecycleClient, RemoteService, ChannelError, ChannelRejected, ResponseLost
from lifecycle import State, SHORT_LAYOUT, installation_lock, Lease
from pairing import PairingClient
from lab import credential_lab
from route_lab import route_lab
import test_companion_invitations as fixture
from test_companion_channel import make_ca, make_cert
from test_oidc_http import TestIdP
from montara_core.adapters.oidc import OIDCProvider
from montara_core.api.authenticated import create_authenticated_server
from montara_core.application.identity import AuthenticationService
from montara_core.bootstrap.channel import create_remote_channel_server, RemoteLimits
from montara_core.bootstrap.config import Config
from montara_core.bootstrap.core import build_core
from montara_core.domain.companion import envelope_digest
from montara_core.application.ports import StorageError

def need(ok,msg):
    if not ok:raise AssertionError(msg)

def emit(name,data):
    print(name+"="+json.dumps(data,sort_keys=True,separators=(",",":")),flush=True)

def private_dir(p):
    p.mkdir(mode=0o700)
    return p

def filehash(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def files(root):
    return {str(p.relative_to(root)):filehash(p) for p in root.rglob("*") if p.is_file()}

def ms(start):
    return round((time.monotonic()-start)*1000,3)

class Gate(fixture.InvitationTests):
    @classmethod
    def setUpClass(cls):
        temp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        root=Path(temp.name).resolve()
        browser_ca=make_ca(root,"browser-ca")
        cls.ca=browser_ca[2]
        cls.server_cert=make_cert(root,"browser",browser_ca,server=True)
        cls.idp=TestIdP(root)
        cls.idp.browser_enabled=True
        cls.addClassCleanup(cls.idp.close)

    wait_counter=fixture.transport.RemoteChannelTests.wait_counter

    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        self.lab=self.enterContext(credential_lab())
        self.issuer=self.lab["issuer"]
        self.server_ca=self.lab["server_ca"]
        self.client_ca_path=self.lab["client_ca"]
        need(self.server_ca.read_bytes()!=self.client_ca_path.read_bytes(),"separate CAs")
        self.service=RemoteService(self.lab["service_name"],443)
        secret=self.root/"secret"
        secret.write_text(self.idp.secret);secret.chmod(0o600)
        self.settings=self.idp.settings(secret)
        self.config=Config(sqlite_path=self.root/"core.db",oidc=self.settings)
        self.core=self.build()
        provider=OIDCProvider(self.settings,self.idp.secret,ssl_context=self.idp.context)
        self.auth=AuthenticationService(self.core.identity,provider,admitted={(self.idp.issuer,s) for s in ("owner-a","owner-b")})
        self.browser=create_authenticated_server(0,self.settings.public_origin,self.core,self.auth)
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(*self.server_cert[:2])
        self.browser.socket=tls.wrap_socket(self.browser.socket,server_side=True)
        self.browser_thread=threading.Thread(target=self.browser.serve_forever,daemon=True)
        self.browser_thread.start();self.addCleanup(self.close_browser)
        self.servers=[]
        self.remote_server=self.serve(create_remote_channel_server(self.core,self.lab["server_cert"],self.lab["server_key"],
           self.client_ca_path,service_name=self.service.name,limits=RemoteLimits(dispatch_wait=1)))
        self.addCleanup(self.stop_channel)
        self.cookie_a,self.owner_a,self.context_a=self.login("owner-a")
        self.cookie_b,self.owner_b,self.context_b=self.login("owner-b")
        self.project_a=self.core.projects.create_project(self.owner_a,"A").id
        self.project_b=self.core.projects.create_project(self.owner_b,"B").id
        self.signatures=0
        self.original_issue=self.issuer.issue
        def issue(*args,**kw):
            t=time.monotonic();result=self.original_issue(*args,**kw)
            self.signatures+=1;self.sign_times.append(ms(t))
            return result
        self.sign_times=[]
        self.enterContext(patch.object(self.issuer,"issue",side_effect=issue))
        self.ops=[];self.ops_lock=threading.Lock()
        original=self.core.channel.dispatch
        def dispatch(cert,op,body):
            with self.ops_lock:self.ops.append(op)
            return original(cert,op,body)
        self.enterContext(patch.object(self.core.channel,"dispatch",side_effect=dispatch))
        self.timing=[]

    def profile(self,label,state=None,clock=time.time):
        root=private_dir(self.root/("profile-"+label))
        state=state or private_dir(self.root/("state-"+label))
        return CredentialProfile(root,state,self.server_ca,self.client_ca_path,self.service,clock=clock)

    def reopen(self,p,clock=time.time):
        return CredentialProfile(p.root.path,p.state.path,self.server_ca,self.client_ca_path,self.service,clock=clock)

    def browser_invite(self,project,rotate=None,kw=None):
        return self.invite(project=project,rotate=rotate,**(kw or {}))

    def peer(self,p,route,folder=None,scope=None):
        if folder is None:
            with installation_lock(p.state):folder,scope=p.selected()
        c=LifecycleClient(route.host,route.port,self.server_ca,folder/"device.crt",folder/"device.key",scope,timeout=5,remote_service=self.service)
        need(c.hello()["scope"]==scope,"scope hello")
        return c

    def prepare(self,p,invite,kw,drop=False):
        start=time.monotonic()
        with installation_lock(p.state):
            t=time.monotonic();packet=p.prepare(invite);prepare_ms=ms(t)
            need(p.prepare(invite)==packet,"prepare retry changed key/CSR")
            with self.assertRaises(ChannelError):p.selected()
        req={**packet,"consent":True}
        previous=self.signatures
        t=time.monotonic()
        if drop:
            self.discard_approval(req)
            # reopen store, same ephemeral CA; no restart/persistence assertion for CA.
            reopened=self.build()
            approved=reopened.pairing.browser_request(self.auth.session(self.cookie_a.split("=",1)[1]),"invite-approve",req)
            need(self.issue(req,**kw)==approved,"approval replay changed")
        else:approved=self.issue(req,**kw)
        approve_ms=ms(t)
        need(self.signatures==previous+1,"signer not exactly once per approval")
        with installation_lock(p.state):
            t=time.monotonic();folder=p.install(approved);install_ms=ms(t)
            need(p.install(approved).path==folder.path,"install retry changed slot")
        return approved,folder.path,{"prepare_ms":prepare_ms,"approve_ms":approve_ms,"install_ms":install_ms,"start":start}

    def confirm(self,p,invite,route,timing,*,drop=False,recover_route=None):
        # Real transport sends exactly one pair-confirm. Drop successful body
        # at HTTPResponse.read, not a stub of Core's result or authority.
        count=self.ops.count("pair-confirm")
        t=time.monotonic()
        if drop:
            original=client._ServiceConnection.getresponse
            dropped=[];statuses=[]
            target_thread=threading.current_thread()
            def getresponse(conn,*a,**kw):
                response=original(conn,*a,**kw)
                if threading.current_thread() is not target_thread:
                    return response
                statuses.append(response.status)
                if response.status==200:
                    def unread(*args,**kwargs):
                        dropped.append(1)
                        raise OSError("QA dropped successful response body")
                    response.read=unread
                return response
            with patch.object(client._ServiceConnection,"getresponse",getresponse):
                with installation_lock(p.state),self.assertRaises(ChannelError):
                    p.confirm(invite,route.host,route.port,consent=True)
            emit("CONFIRM_ACK_INJECTION",{"http_statuses":statuses,"dropped_bodies":len(dropped),
                  "pair_confirm_dispatches":self.ops.count("pair-confirm")-count})
            need(statuses==[200] and dropped==[1] and self.ops.count("pair-confirm")==count+1,"exactly one real confirmation")
            timing["confirm_lost_ms"]=ms(t)
            p=self.reopen(p)
            t=time.monotonic()
            with installation_lock(p.state):
                with self.assertRaises(ChannelError):p.selected()
                with self.assertRaises(ChannelError):p.confirm(invite,route.host,route.port,consent=True)
                with self.assertRaises(ChannelError):p.abandon_unconfirmed(consent=True)
                r=recover_route or route
                folder=p.recover(r.host,r.port)
            timing["recover_ms"]=ms(t)
            need(self.ops.count("pair-confirm")==count+1,"confirmation replay")
        else:
            with installation_lock(p.state):folder=p.confirm(invite,route.host,route.port,consent=True)
            timing["confirm_hello_ms"]=ms(t)
            need(self.ops.count("pair-confirm")==count+1,"confirmation count")
        p=self.reopen(p)
        with installation_lock(p.state):
            selected,scope=p.selected()
        need(selected==folder and scope==invite["scope"],"selected identity")
        need(not (folder/"confirmation.secret").exists(),"temporary confirmation secret retained")
        timing["total_ms"]=ms(timing.pop("start"))
        self.timing.append(timing)
        return p,folder

    def db_rows(self,sql,args=()):
        with closing(sqlite3.connect(self.config.sqlite_path)) as db:return db.execute(sql,args).fetchall()

    def assignment_local(self,p,c):
        st=State(p.state.path,c.expected_scope,workspace_layout=SHORT_LAYOUT)
        original=private_dir(self.root/"original")
        ids=[]
        with installation_lock(st.install):
            for name,kind in (("camera.mp4","video"),("master.wav","audio")):
                path=original/name;path.write_bytes(("synthetic-"+kind).encode());path.chmod(0o600)
                selection=str(uuid4());st.selection(selection,path,kind,True)
                ids.append(st.register(c,selection)["representation_id"])
            recipe=self.browser_post("save-recipe",{"project_id":self.project_a,"expected_revision":None,
                "master":ids[1],"shots":[{"representation_id":ids[0],"start_ms":0,"end_ms":1000}],"consent":True})
            job=self.browser_post("create-job",{"project_id":self.project_a,"key":"qa-h39b","recipe_id":recipe["id"],"consent":True})
            ref=self.browser_post("claim",{"job_id":job["id"],"consent":True})
            req="qa-h39b-assignment"
            self.browser_post("assign",{"device_id":c.expected_scope["device"],"ref":ref,"request_id":req,"consent":True})
            rec=st.attempt(c.discover()[0])
        return st,original,ref,req,rec

    def runTest(self):
        need(self.db_rows("PRAGMA user_version")==[(10,)],"schema10")
        server=self.remote_server
        with route_lab(server.server_address,service_name=self.service.name) as (direct,relayed,relay):
            pa=self.profile("a");pb=self.profile("b")
            kwb={"cookie":self.cookie_b,"context":self.context_b}
            ia=self.browser_invite(self.project_a)
            aa,fa,ta=self.prepare(pa,ia,{})
            ta.update(stage="setup",route="direct",approval_ack_lost=False)
            pa,fa=self.confirm(pa,ia,direct,ta)
            time.sleep(.5)
            ib=self.browser_invite(self.project_b,kw=kwb)
            ab,fb,tb=self.prepare(pb,ib,kwb)
            tb.update(stage="setup",route="relay")
            pb,fb=self.confirm(pb,ib,relayed,tb)
            old=self.peer(pa,direct);other=self.peer(pb,relayed)
            need(other.discover()==[],"other assignment")
            scope=ia["scope"];state,original,ref,req,rec=self.assignment_local(pa,old)
            lease=Lease(old,rec);need(lease.refresh(),"initial execution authority")
            grant=lease.grant;envelope=rec["envelope"];digest=rec["envelope_sha256"]
            state_snapshot=files(state.root.path);original_snapshot=files(original);other_snapshot=files(pb.root.path)
            historical=files(fa)
            print("TWO_LINKS_SETUP_FOR_RENEWAL=PASS",flush=True)
            # Two competing approvals for same predecessor, each with a genuine
            # local key. A second profile is a separate lab installation.
            time.sleep(1)
            competing=self.profile("competitor")
            ir=self.browser_invite(self.project_a,scope["device"])
            ic=self.browser_invite(self.project_a,scope["device"])
            ac,fc,tc=self.prepare(competing,ic,{})
            ar,fr,tr=self.prepare(pa,ir,{})
            need(ar["scope"]==aa["scope"] and ar["certificate_sha256"]!=aa["certificate_sha256"] and
                filehash(fr/"device.key")!=filehash(fa/"device.key"),"rotation key/device")
            need(old.status(ref)["envelope"]==envelope,"pre-confirm old authority")
            # Real short background load on other independent link while A rotates.
            stop=threading.Event();polls=[]
            def background():
                while not stop.is_set():
                    t=time.monotonic();need(other.discover()==[],"cross link")
                    polls.append(ms(t));stop.wait(.35)
            tr.update(stage="renew-running",route="relay-to-direct",confirm_ack_lost=True)
            with ThreadPoolExecutor(max_workers=1) as pool:
                future=pool.submit(background)
                try:pa,fr=self.confirm(pa,ir,relayed,tr,drop=True,recover_route=direct)
                finally:stop.set()
                future.result(timeout=6)
            need(polls,"representative other-link load absent")
            emit("OTHER_LINK_LOAD",{"polls":len(polls),"max_ms":max(polls)})
            # No re-enroll or new job; old credential still cryptographically
            # valid but denied by Core. Grant from old generation also denied.
            time.sleep(.6)
            with self.assertRaises(ChannelRejected) as denied:old.status(ref)
            need(denied.exception.status==403,"old authority not retired")
            new=self.peer(pa,direct)
            with self.assertRaises(ChannelRejected) as denied:new.authorize_execution(ref,grant,digest)
            need(denied.exception.status in (403,409),"old grant accepted")
            need(new.discover()==[{"ref":ref,"request_id":req,"state":"running","envelope":envelope}],"assignment changed")
            with self.assertRaises(ChannelRejected) as denied:other.status(ref)
            need(denied.exception.status==403,"cross link status")
            with installation_lock(competing.state):
                with self.assertRaises(ChannelRejected) as denied:competing.confirm(ic,relayed.host,relayed.port,consent=True)
                need(denied.exception.status==403,"competing rotation accepted")
                with self.assertRaises(ChannelError):competing.recover(direct.host,direct.port)
                with self.assertRaises(ChannelError):competing.selected()
            need(files(state.root.path)==state_snapshot and files(original)==original_snapshot and
                 files(fa)==historical and files(pb.root.path)==other_snapshot,"rotation altered local custody")
            print("ROTATION_ACK_HELLO_ONLY_FENCED_COMPETITOR_GRANTS_STATE=PASS",flush=True)
            # Existing real attempt, synthetic manifest only; no Engine.
            time.sleep(1)
            lease2=Lease(new,rec);t=time.monotonic();need(lease2.refresh(),"renewed grant");renew_ms=ms(t)
            payload=self.manifest(ref,envelope)
            with self.assertRaises(ResponseLost):
                new.commit(ref,lease2.grant,digest,payload,str(uuid4()),discard_response=True)
            receipt=new.read_receipt(ref,new.issue_receipt(ref,req))
            # Rotate again after committed receipt, preserve its bytes and identity.
            time.sleep(1)
            ip=self.browser_invite(self.project_a,scope["device"])
            ap,fp,tp=self.prepare(pa,ip,{})
            tp.update(stage="renew-receipt",route="direct")
            pa,fp=self.confirm(pa,ip,direct,tp)
            current=self.peer(pa,relayed)
            need(current.read_receipt(ref,current.issue_receipt(ref,req))==receipt,"receipt changed after rotation")
            need(current.status(ref)["state"]=="succeeded","terminal changed")
            need(self.db_rows("SELECT count(*) FROM companion_deliveries WHERE receipt IS NOT NULL")==[(1,)],"receipt multiplicity")
            need(self.db_rows("SELECT count(*) FROM channel_devices")==[(2,)],"device identity count")
            need(self.db_rows("SELECT count(*) FROM media_locations")==[(0,)] and
                 self.db_rows("SELECT count(*) FROM artifact_publications")==[(0,)],"unexpected media")
            print("RECEIPT_PRESERVED_ACROSS_SECOND_ROTATION=PASS; AV_RENDERS=0; REEXECUTIONS=0",flush=True)
            # Expired invite, never confirmed: local abandon, new key; no
            # mutation of wall clock/OpenSSL. Controlled local profile clock
            # verifies expiry and Core's expiry already focal-accredited.
            time.sleep(.6)
            ix=self.browser_invite(self.project_a,scope["device"])
            ax,fx,tx=self.prepare(pa,ix,{})
            late=self.reopen(pa,clock=lambda:ix["expires_at"])
            with installation_lock(late.state):
                with self.assertRaises(ChannelError):late.confirm(ix,direct.host,direct.port,consent=True)
                need(not (fx/"confirm-intent.json").exists(),"expired local invitation intent")
                late.abandon_unconfirmed(consent=True)
            with installation_lock(pa.state):need(pa.selected()[0]==fp,"unconfirmed abandon changed selected")
            # New approval, then revoke while pending; confirmation genuinely denied,
            # profile remains fenced and other link remains operational.
            iy=self.browser_invite(self.project_a,scope["device"])
            ay,fy,ty=self.prepare(pa,iy,{})
            need(filehash(fx/"device.key")!=filehash(fy/"device.key"),"abandoned key reused")
            self.browser_post("revoke",{"device_id":scope["device"],"consent":True})
            with installation_lock(pa.state):
                with self.assertRaises(ChannelRejected) as denied:pa.confirm(iy,relayed.host,relayed.port,consent=True)
                need(denied.exception.status==403,"revoked pending activated")
                with self.assertRaises(ChannelError):pa.recover(direct.host,direct.port)
                with self.assertRaises(ChannelError):pa.selected()
            with self.assertRaises(ChannelRejected) as denied:current.status(ref)
            need(denied.exception.status==403,"revoked active authorized")
            need(other.discover()==[] and other.hello()["scope"]==ib["scope"],"other link revoked")
            need(files(state.root.path)==state_snapshot and files(original)==original_snapshot and files(pb.root.path)==other_snapshot,
                 "state or other link changed")
            need(self.db_rows("SELECT count(*) FROM channel_devices")==[(2,)] and
                 self.db_rows("SELECT count(*) FROM remote_issued_keys")==[(self.signatures,)],"ledger count")
            need(self.db_rows("SELECT count(*) FROM channel_credentials WHERE revoked=0")==[(1,)],"active credentials")
            print("EXPIRED_UNCONFIRMED_ABANDON_REVOKED_PENDING_FAIL_CLOSED=PASS",flush=True)
            self.wait_counter(server,lambda s:s["active"]==0 and s["dispatch_waiting"]==0)
            emit("H39B_TIMING",{"ceremonies":self.timing,"issuer_ms":self.sign_times,"signatures":self.signatures,
              "renewal_grant_ms":renew_ms,"server":server.snapshot(),"relay":relay.snapshot(),
              "scope":"synthetic loopback; excludes human clipboard/approval time; n small; no WAN or CA persistence"})
            print("H39B_JOINT=PASS; AV_RENDERS=0; REEXECUTIONS=0",flush=True)

# Explicitly select only this one method, never discover inherited tests.
if __name__=="__main__":
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted","runner only")
    need(sys.flags.isolated and sys.flags.dont_write_bytecode,"isolated interpreter")
    need(Path(montara_core.__file__).resolve().is_relative_to(Path(sysconfig.get_path("purelib")).resolve()),"installed Core required")
    case=Gate("runTest")
    result=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([case]))
    need(result.wasSuccessful(),"H39b joint failed")
    need(not case.root.exists() and not case.browser_thread.is_alive(),"fixture teardown")
    print("H39B_TEARDOWN=PASS",flush=True)
