"""H3.5 one AV gate over a private veth and opaque TCP relay.
Reuse H3.3/H3.4 execution/recovery; operator and device separate processes
and network namespaces, same runner UID and shared filesystem (not a sandbox).
Only sanitized result/phase markers; no credential or media artifact.
"""
from dataclasses import asdict,replace
from datetime import datetime,timedelta,timezone
from http.client import HTTPSConnection
from pathlib import Path
from urllib.parse import urlsplit
from unittest.mock import patch
from uuid import uuid4
import getpass
import hashlib
import ipaddress
import json
import multiprocessing
import ssl
import os
import queue
import re
import select
import socket
import socketserver
import sqlite3
import subprocess
import sys
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID

from client import ChannelClient,ChannelError,ALL_CAPS,READ_CAPS,EXPORT_CAPS
import gate
from pairing import PairingClient,persist_scope,load_scope
from local import Root,regular,hash_stream,require,Publication
require(Path(gate.__file__).resolve()==Path(__file__).resolve().with_name("gate.py"),
        "wrong authenticated gate module")
from test_companion_channel import make_ca,make_cert,name
from test_oidc_http import TestIdP
from montara_core.adapters.oidc import OIDCProvider
from montara_core.adapters.local_media import LocalMedia
from montara_core.api.authenticated import create_authenticated_server,SESSION
from montara_core.application.identity import AuthenticationService
from montara_core.bootstrap.config import Config
from montara_core.bootstrap.core import build_core
from montara_core.bootstrap.channel import create_channel_server
from montara_core.domain.companion import envelope_digest
from montara_core.domain.execution import canonical_json,Shot
from montara_core.domain.jobs import JobState

HOST="10.203.0.1"
PEER="10.203.0.2"
ENVIRONMENT="isolated"


def mark(value):
    print("H3_5_"+value,flush=True)


def safe_thread(server):
    t=threading.Thread(target=server.serve_forever,daemon=True)
    t.start()
    return t


def close_server(server,t):
    server.shutdown()
    server.server_close()
    t.join(5)
    require(not t.is_alive(),"server shutdown timeout")


class Relay(socketserver.ThreadingTCPServer):
    daemon_threads=True
    allow_reuse_address=False

    def __init__(self):
        self.target=None
        self.counts={"connections":0,"device_to_core_encrypted":0,"core_to_device_encrypted":0}
        self.lock=threading.Lock()
        super().__init__((HOST,0),RelayHandler)

    def handle_error(self,*args):
        pass


class RelayHandler(socketserver.BaseRequestHandler):
    def handle(self):
        relay=self.server
        if self.client_address[0]!=PEER or relay.target is None:
            return
        with socket.create_connection(("127.0.0.1",relay.target),timeout=5) as upstream:
            downstream=self.request
            downstream.settimeout(10)
            upstream.settimeout(10)
            with relay.lock:
                relay.counts["connections"]+=1
            mapping={downstream:(upstream,"device_to_core_encrypted"),
                     upstream:(downstream,"core_to_device_encrypted")}
            while mapping:
                ready,_,_=select.select(list(mapping),[],[],15)
                if not ready:
                    return
                for source in ready:
                    target,key=mapping[source]
                    data=source.recv(65536)
                    if not data:
                        mapping.pop(source)
                        try: target.shutdown(socket.SHUT_WR)
                        except OSError: pass
                        continue
                    target.sendall(data)
                    with relay.lock:
                        relay.counts[key]+=len(data)


def remote_server_cert(root,ca):
    key=ec.generate_private_key(ec.SECP256R1())
    now=datetime.now(timezone.utc)
    cert=(x509.CertificateBuilder().subject_name(name("h3.5 lab"))
        .issuer_name(ca[1].subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=5))
        .not_valid_after(now+timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(HOST))]),critical=False)
        .sign(ca[0],hashes.SHA256()))
    certpath,keypath=root/"device.crt",root/"device.key"
    certpath.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    with os.fdopen(os.open(keypath,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),"wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    return certpath,keypath


class Browser:
    """Owner HTTP fixture: real OIDC PKCE/token/JWKS and N1, loopback trusted edge.
    No browser secrets passed to device. This is not a human browser test.
    """
    def __init__(self,server,idp,ca):
        self.port=server.server_port
        self.idp=idp
        self.tls=ssl.create_default_context(cafile=str(ca))
        self.cookie=None
        self.context=None
        self.account=None

    def request(self,method,path,body=None,*,cookie=None):
        headers={"Host":"montara.test"}
        if cookie is not None:
            headers["Cookie"]=cookie
        if body is not None:
            headers.update({"Origin":self.idp.origin,"Content-Type":"application/json"})
            body=canonical_json(body).encode()
        conn=HTTPSConnection("127.0.0.1",self.port,context=self.tls,timeout=15)
        try:
            conn.request(method,path,body,headers)
            response=conn.getresponse()
            return response.status,response.headers,response.read(65536)
        finally:
            conn.close()

    def login(self,subject):
        status,headers,_=self.request("GET","/auth/login")
        require(status==303,"owner login start")
        login=headers["Set-Cookie"].split(";",1)[0]
        authorize=urlsplit(headers["Location"])
        conn=HTTPSConnection(authorize.hostname,authorize.port,context=self.idp.context,timeout=5)
        try:
            conn.request("GET",authorize.path+"?"+authorize.query,headers={"Cookie":"fixture-subject="+subject})
            result=conn.getresponse()
            require(result.status==303,"test IdP authorize")
            callback=urlsplit(result.headers["Location"])
            result.read()
        finally:
            conn.close()
        status,headers,_=self.request("GET",callback.path+"?"+callback.query,cookie=login)
        require(status==303,"owner OIDC callback")
        self.cookie=next(x.split(";",1)[0] for x in headers.get_all("Set-Cookie") if x.startswith(SESSION+"="))
        status,_,raw=self.request("GET","/api/me",cookie=self.cookie)
        require(status==200,"owner session")
        result=json.loads(raw)
        self.context,self.account=result["session_context"],result["account_id"]
        return self.account

    def post(self,path,body,*,expected=(200,201),context=None):
        status,_,raw=self.request("POST",path,{**body,"session_context":self.context if context is None else context},cookie=self.cookie)
        require(status in expected,"owner request status "+str(status))
        return json.loads(raw) if raw else {}


def device_client(root,port,scope,credential="active",ca=None,host=HOST):
    directory=root/credential
    require(load_scope(directory,directory/"device.crt")==scope,"persisted scope mismatch")
    return ChannelClient(host,port,ca or root/"ca.pem",directory/"device.crt",
                         directory/"device.key",scope,remote_lab=True)


def remote_pair(root,port,label,project,origin):
    cred=root/label
    pair=PairingClient(HOST,port,root/"ca.pem",cred/"device.crt",cred/"device.key",remote_lab=True)
    challenge=pair.start()
    print(json.dumps(challenge),flush=True)
    approval=json.loads(sys.stdin.readline(8192))
    if approval is None:
        return
    scope=pair.confirm(approval,expected_project=project,expected_origin=origin,expected_environment=ENVIRONMENT)
    persist_scope(cred,scope,pair.fingerprint)
    print(json.dumps({"scope":scope,"traffic":pair.traffic}),flush=True)


def device_action(root,port,action,label):
    settings=gate.read_settings(root)
    scope=settings["scope"]
    directory=root/label
    if (directory/"paired-scope.json").exists():
        scope=load_scope(directory,directory/"device.crt")
    client=ChannelClient(HOST,port,root/"ca.pem",directory/"device.crt",
                         directory/"device.key",scope,remote_lab=True)
    payload=json.loads(sys.stdin.readline(8192))
    try:
        if action=="hello":
            value=client.hello()
        elif action=="raw-confirm":
            cred=root/label
            pair=PairingClient(HOST,port,root/"ca.pem",cred/"device.crt",cred/"device.key",remote_lab=True)
            value=pair._exchange("pair-confirm",payload)
        elif action=="authorize":
            client.hello(EXPORT_CAPS)
            value=client.authorize_execution(settings["ref"],payload["grant"],payload["digest"])
        elif action=="issue":
            client.hello(EXPORT_CAPS)
            grant,env=client.issue_execution(settings["ref"],settings["request_id"])
            value={"grant":grant,"envelope":env}
        elif action=="receipt":
            client.hello(READ_CAPS)
            value=client.read_receipt(settings["ref"],client.issue_receipt(settings["ref"],settings["request_id"]))
        elif action=="replay":
            nonce=str(uuid4())
            body={"protocol_min":1,"protocol_max":1,"capabilities":list(ALL_CAPS)}
            client._exchange("hello",body,nonce=nonce)
            value=client._exchange("hello",body,nonce=nonce)
        else:
            raise RuntimeError("unknown fixture action")
        print(json.dumps({"accepted":True,"value":value,"traffic":client.traffic}),flush=True)
    except ChannelError:
        print(json.dumps({"accepted":False,"traffic":client.traffic}),flush=True)


def child_command(*args):
    here=Path(__file__).resolve().parent
    return ["sudo","-n","ip","netns","exec","h35-device","runuser","-u",getpass.getuser(),"--",
        "env","PATH="+os.environ["PATH"],sys.executable,"-I","-c",
        "import runpy,sys;sys.path[:0]=sys.argv[1:4];del sys.argv[1:4];runpy.run_path(sys.argv.pop(1),run_name='__main__')",
        str(here),str(here.parent/"companion_h3_2"),str(here.parents[1]/"tests"),str(Path(__file__).resolve()),*map(str,args)]


def line_from(proc):
    result=queue.Queue(maxsize=1)
    threading.Thread(target=lambda:result.put(proc.stdout.readline(65536)),daemon=True).start()
    try:
        line=result.get(timeout=25)
    except queue.Empty:
        raise RuntimeError("device pairing timeout") from None
    require(bool(line),"device pairing exited")
    return json.loads(line)


def pair_begin(root,port,label,project,origin):
    proc=subprocess.Popen(child_command("--pair",root,port,label,project,origin),
                          stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
    try:
        return proc,line_from(proc)
    except BaseException:
        proc.kill()
        proc.wait(timeout=5)
        raise


def pair_finish(proc,approval):
    try:
        proc.stdin.write(json.dumps(approval)+"\n")
        proc.stdin.flush()
        value=line_from(proc) if approval is not None else None
        require(proc.wait(timeout=15)==0,"device pair confirmation failed")
        return value
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        proc.stdin.close()
        proc.stdout.close()


def run_device(*args,payload=None):
    result=subprocess.run(child_command(*args),input=json.dumps(payload)+"\n",capture_output=True,text=True,timeout=240)
    # Do not emit raw child output, which may contain one-time codes/grants.
    for line in result.stderr.splitlines():
        if line in {"H3_3_RENDER_START=1","H3_3_RENDER_FINISHED=1"}:
            print(line,flush=True)
    if result.returncode:
        safe=result.stderr.splitlines()[-1:] or ["child failure"]
        for line in result.stderr.splitlines():
            match=re.search(r\'File "[^"]*[/\\\\](h3_5_gate|gate|client|pairing|local)\\.py", line ([0-9]+)\',line)
            if match:
                print("CHILD_FRAME="+match[1]+":"+match[2],flush=True)
        print("CHILD_FAILURE="+safe[0].split(":",1)[0][:100],flush=True)
        raise RuntimeError("remote device process failed")
    return json.loads(result.stdout)


def approve(browser,challenge,project,rotate=None):
    preview=browser.post("/api/companion/pair-preview",{"code":challenge["code"]})
    require(preview["fingerprint"]==challenge["fingerprint"],"owner fingerprint mismatch")
    return browser.post("/api/companion/pair-approve",{"code":challenge["code"],
        "fingerprint":challenge["fingerprint"],"project_id":project,"consent":True,
        "rotate_device_id":rotate})


def serve_rootless(cfg,cert,key,ca,authority,pipe,stop):
    require(cfg.media_root is None and cfg.workspace_root is None and cfg.artifact_root is None,
            "remote channel must have no media roots")
    core=build_core(cfg,enable_companion=True,enable_channel=True,pairing_environment=ENVIRONMENT)
    server=create_channel_server(core,cert,key,ca,authority=authority)
    server.timeout=.2
    pipe.send(server.server_port)
    pipe.close()
    try:
        while not stop.is_set():
            server.handle_request()
    finally:
        server.server_close()


def main(jm,engine,root):
    from h3_av_oracle import load_fixture
    root.mkdir(mode=0o700)
    core_root,local_root,operator=(root/n for n in ("core","companion","operator"))
    for d in (core_root,local_root,operator,core_root/"catalog",core_root/"work",
              core_root/"artifacts",core_root/"server",local_root/"work",local_root/"exports"):
        d.mkdir(mode=0o700)
    require(os.getuid()!=0,"app cannot run as root")
    own_namespace=os.readlink("/proc/self/ns/net")
    peer_namespace=subprocess.check_output(["sudo","-n","ip","netns","exec","h35-device","readlink","/proc/self/ns/net"],text=True).strip()
    require(own_namespace!=peer_namespace,"network namespaces not distinct")
    idp=TestIdP(operator)
    idp.browser_enabled=True
    secret=operator/"client-secret"
    secret.write_text(idp.secret)
    secret.chmod(0o600)
    settings=idp.settings(secret)
    cfg=Config(sqlite_path=core_root/"core.db",media_root=core_root/"catalog",
               workspace_root=core_root/"work",artifact_root=core_root/"artifacts",oidc=settings)
    core=build_core(cfg,enable_companion=True,enable_channel=True,pairing_environment=ENVIRONMENT)
    provider=OIDCProvider(settings,idp.secret,ssl_context=idp.context)
    auth=AuthenticationService(core.identity,provider,admitted={(idp.issuer,s) for s in ("owner-a","owner-b")})
    ca=make_ca(operator,"h35-ca")
    web_cert=make_cert(operator,"owner-web",ca,server=True)
    web=create_authenticated_server(0,settings.public_origin,core,auth)
    browser_tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    browser_tls.load_cert_chain(*web_cert[:2])
    web.socket=browser_tls.wrap_socket(web.socket,server_side=True)
    web_thread=safe_thread(web)
    cert,key=remote_server_cert(core_root/"server",ca)
    (local_root/"ca.pem").write_bytes(ca[2].read_bytes())
    for label in ("active","other","rotated"):
        d=local_root/label
        d.mkdir(mode=0o700)
        make_cert(d,"device",ca)
    relay=Relay()
    port=relay.server_address[1]
    # The remote channel process has no media/workspace/artifact roots.
    channel_config=replace(cfg,media_root=None,workspace_root=None,artifact_root=None)
    ctx=multiprocessing.get_context("spawn")
    reader,writer=ctx.Pipe(duplex=False)
    stop=ctx.Event()
    from h3_5_gate import serve_rootless
    channel=ctx.Process(target=serve_rootless,args=(channel_config,cert,key,ca[2],
                                HOST+":"+str(port),writer,stop))
    channel.start()
    writer.close()
    try:
        require(reader.poll(15),"rootless Core startup timeout")
        relay.target=reader.recv()
    finally:
        reader.close()
    relay_thread=safe_thread(relay)
    proc=None
    try:
        browser,alien=Browser(web,idp,ca[2]),Browser(web,idp,ca[2])
        owner,other=browser.login("owner-a"),alien.login("owner-b")
        require(owner!=other,"owner isolation")
        project=browser.post("/api/projects",{"name":"H3.5 synthetic"})["id"]
        alien_project=alien.post("/api/projects",{"name":"H3.5 other"})["id"]
        # Explicit QA consent: fixture generated in Companion's local root only.
        bank=local_root/"originals"
        media=load_fixture(jm,bank)
        files,reps={},{}
        for filename,kind in (("camera-a.mp4","video"),("camera-b.mp4","video"),("master.wav","audio")):
            def fixture_read(self,project_id,locator,destination=None):
                require(project_id==project and locator==filename and destination is None,"unexpected fixture read")
                with Root(bank).open() as fd,regular(fd,locator) as stream:
                    return hash_stream(stream,limit=32*1024*1024)
            with patch.object(LocalMedia,"read",fixture_read):
                _,rep,_=core.media.register_original(owner,project,kind,filename)
            files[rep.id]=filename
            reps[filename]=rep.id
        a,b,m=(reps[x] for x in ("camera-a.mp4","camera-b.mp4","master.wav"))
        recipe=core.media.save_recipe(owner,project,None,m,(Shot(a,0,2000),Shot(b,2000,4000),Shot(a,4000,6000)))
        # Pairing challenge crosses private veth, approval crosses owner HTTP only.
        proc,challenge=pair_begin(local_root,port,"active",project,settings.public_origin)
        preview=browser.post("/api/companion/pair-preview",{"code":challenge["code"]})
        require(preview["fingerprint"]==challenge["fingerprint"],"owner fingerprint mismatch")
        alien.post("/api/companion/pair-preview",{"code":challenge["code"]},expected=(403,))
        fields={"code":challenge["code"],"fingerprint":challenge["fingerprint"],
                "project_id":project,"consent":True,"rotate_device_id":None}
        browser.post("/api/companion/pair-approve",{**fields,"consent":False},expected=(403,))
        browser.post("/api/companion/pair-approve",{**fields,"project_id":alien_project},expected=(403,))
        approval=browser.post("/api/companion/pair-approve",fields)
        scope=approval["scope"]
        require(scope["owner"]==owner and scope["project"]==project,"owner approval scope")
        job=core.companion.create_job(owner,project,"h35-remote",recipe.id)
        ref=core.companion.claim(owner,job.id)
        request_id="delivery-"+str(uuid4())
        (local_root/"settings.json").write_text(canonical_json({"scope":scope,"ref":asdict(ref),
            "request_id":request_id,"files":files}))
        (local_root/"settings.json").chmod(0o600)
        def action(op,label="active",payload=None,accepted=True):
            value=run_device("--action",local_root,port,op,label,payload=payload)
            require(value["accepted"]==accepted,"unexpected remote action outcome "+op)
            return value
        action("hello",accepted=False) # approval alone cannot enroll
        action("raw-confirm","other",{"code":challenge["code"],"confirmation":approval["confirmation"]},accepted=False)
        paired=pair_finish(proc,approval)
        proc=None
        require(paired["scope"]==scope,"pairing scope mismatch")
        action("raw-confirm","active",{"code":challenge["code"],"confirmation":approval["confirmation"]},accepted=False)
        action("replay",accepted=False)
        assigned=browser.post("/api/companion/assign",{"device_id":scope["device"],"ref":asdict(ref),"request_id":request_id,"consent":True})
        require(assigned=={"assigned":True},"owner assignment missing")
        # Another OIDC owner and its device cannot access A's attempt.
        proc,other_challenge=pair_begin(local_root,port,"other",alien_project,settings.public_origin)
        other_approval=approve(alien,other_challenge,alien_project)
        other_paired=pair_finish(proc,other_approval)
        proc=None
        require(other_paired["scope"]["owner"]==other,"second owner scope")
        action("issue","other",accepted=False)
        issued=action("issue")["value"]
        action("authorize","other",{"grant":issued["grant"],"digest":envelope_digest(issued["envelope"])},accepted=False)
        action("receipt",accepted=False)
        mark("REMOTE_NEGATIVES=PASS")
        executed=run_device("--execute",local_root,port,jm,engine)
        require(core.jobs.get_job(owner,job.id).state==JobState.SUCCEEDED,"missing commit")
        # Rotation requires the same owner approval with a NEW cert, then old
        # peer loses access. No new render, only authenticated receipt.
        proc,new_challenge=pair_begin(local_root,port,"rotated",project,settings.public_origin)
        rotated_approval=approve(browser,new_challenge,project,rotate=scope["device"])
        require(rotated_approval["scope"]==scope,"rotation changed device scope")
        rotated=pair_finish(proc,rotated_approval)
        proc=None
        require(rotated["scope"]==scope,"rotation scope")
        action("hello",accepted=False)
        intent=Publication(local_root/"exports").read_intent(ref.id)
        final=local_root/"exports"/intent["filename"]
        final.write_bytes(b"existing local destination")
        collision=run_device("--recover-negative",local_root,port)
        require(collision=={"rejected":True} and final.read_bytes()==b"existing local destination","destination overwritten")
        final.unlink()
        recovered=run_device("--recover",local_root,port)
        require(gate.digest(final)==executed["oracle"]["sha256"],"publication hash")
        (local_root/"work"/ref.id/"engine/candidate.mp4").unlink()
        replay=run_device("--recover",local_root,port)
        require(replay["receipt_sha256"]==recovered["receipt_sha256"],"receipt replay")
        # Altered/missing output: same authorized receipt, fail closed. Preserve
        # bytes in this disposable QA fixture, no second Engine execution.
        saved=final.read_bytes()
        final.write_bytes(b"changed")
        altered=run_device("--recover-negative",local_root,port)
        final.write_bytes(saved)
        held=final.with_suffix(".held")
        final.rename(held)
        missing=run_device("--recover-negative",local_root,port)
        held.rename(final)
        require(altered==missing=={"rejected":True},"local corruption not rejected")
        browser.post("/api/companion/revoke",{"device_id":scope["device"],"consent":True})
        action("hello","rotated",accepted=False)
        require(media.verify_inputs(bank)==media.h3_manifest,"originals changed")
        require(all(not list((core_root/n).iterdir()) for n in ("catalog","work","artifacts")),"Core media not empty")
        with sqlite3.connect(core_root/"core.db") as db:
            require(db.execute("SELECT count(*) FROM companion_deliveries WHERE receipt IS NOT NULL").fetchone()==(1,),"receipt count")
        parts=[paired["traffic"],other_paired["traffic"],rotated["traffic"],executed["traffic"],recovered["traffic"],replay["traffic"]]
        traffic={k:sum(x[k] for x in parts) for k in parts[0]}
        require(all(traffic[k]==0 for k in ("original_tx","candidate_tx","proxy_tx","preview_tx")),"unexpected media transfer")
        with relay.lock:
            network=dict(relay.counts)
        require(network["connections"]>0 and network["device_to_core_encrypted"]>0 and network["core_to_device_encrypted"]>0,"no relay traffic observed")
        report={"status":"PASS","network":"two private Linux network namespaces, distinct processes, same UID/shared FS, opaque TCP relay; no WAN",
            "owner_oidc":"real test IdP authorize/PKCE/token/JWKS, owner HTTPS fixture; not Google or human","channel_core_rootless":True,
            "pairing":"PASS","remote_negatives":"PASS","rotation_revocation":"PASS",
            "render_calls":1,"restart_render_calls":0,"oracle":executed["oracle"],
            "engine":executed["engine"],"local_publication":"PASS","originals_unchanged":True,
            "core_media_roots_empty":True,"receipt_replay":"PASS","altered_missing":"PASS","destination_collision":"PASS",
            "http_body_bytes_selected_clients":traffic,"opaque_tcp_relay_bytes":network,
            "traffic_scope":"selected pairing/execute/recover HTTP body counters, excludes negative requests and confirmation hello; TCP ciphertext forwarded by relay, not payload classifier",
            "native_av_reruns":0,"wan":"NOT RUN","production_pki":"NOT RUN"}
        (root/"quality-report.json").write_text(json.dumps(report,indent=2))
        print(json.dumps(report),flush=True)
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        close_server(relay,relay_thread)
        stop.set()
        channel.join(8)
        if channel.is_alive():
            channel.terminate()
            channel.join(5)
            raise RuntimeError("rootless Core shutdown timeout")
        require(channel.exitcode==0,"rootless Core process failed")
        close_server(web,web_thread)
        idp.close()


if __name__=="__main__":
    args=sys.argv[1:]
    if args[0]=="--pair":
        remote_pair(Path(args[1]),int(args[2]),*args[3:])
    elif args[0]=="--action":
        device_action(Path(args[1]),int(args[2]),*args[3:])
    elif args[0] in {"--execute","--recover","--recover-negative"}:
        root,port=Path(args[1]),int(args[2])
        with patch.object(gate,"client_for",device_client):
            if args[0]=="--execute":
                result=gate.execute_local(root,port,*map(Path,args[3:]))
            elif args[0]=="--recover":
                result=gate.recover_local(root,port)
            else:
                from local import LocalError
                try:
                    gate.recover_local(root,port)
                except LocalError:
                    result={"rejected":True}
                else:
                    raise RuntimeError("corruption accepted")
        print(json.dumps(result),flush=True)
    else:
        main(*(Path(a).resolve() for a in args))
