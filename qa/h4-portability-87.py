"""#87 isolated portability donor. Real installed Core; synthetic custody only."""
import os,sys,json,hashlib,time,ssl,sqlite3,socket,select,subprocess,secrets,shutil,platform
from pathlib import Path
from contextlib import contextmanager,closing
from http.client import HTTPConnection,HTTPSConnection
from http.server import HTTPServer
from urllib.parse import urlencode
from unittest.mock import patch
from uuid import uuid4

mode,source,slot,root,transfer,manifest=sys.argv[1:]
source,slot,root,transfer=map(Path,(source,slot,root,transfer))
assert mode in ("source","destination") and os.geteuid()!=0
assert root.resolve()==root and transfer.resolve()==transfer
assert set(x[1] for x in socket.if_nameindex())=={"lo"}
os.umask(0o077)
sys.path[:0]=[str(slot/"experiments/remote_h39_pilot"),str(slot/"experiments/remote_h39_credentials"),
 str(source/"experiments/remote_h39_credentials"),str(source/"experiments/companion_h3_3"),str(source/"experiments/companion_h3_2"),str(source/"tests")]
import montara_core
from persistent_issuer import PersistentIssuer,copy_authority
from lab import server_fixture,SERVICE
from client import LifecycleClient,RemoteService,ChannelRejected
from pairing import PairingClient
from test_companion_lifecycle import LifecycleTests
from test_companion_channel import make_ca,make_cert
import test_oidc_http as oidc_fixture
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from montara_core.domain.companion import envelope_digest
from montara_core.api.authenticated import SESSION
assert Path(montara_core.__file__).resolve().is_relative_to(slot/"venv")
assert hashlib.sha256((slot/"manifest.json").read_bytes()).hexdigest()==manifest
assert sys.version.split()[0]=="3.12.12"
OS=platform.freedesktop_os_release()
print("ENVIRONMENT="+mode+" "+OS["ID"]+" "+OS["VERSION_ID"]+" NONROOT_LOOPBACK_ONLY=PASS",flush=True)
print("BUNDLE_MANIFEST_SHA256="+manifest,flush=True)
ORIGIN="https://montara.test"; ENV="h4-portability"
BROWSER=18181; REMOTE=18182; FRONT_BROWSER=18183; FRONT_REMOTE=18184
ISSUER_A=18191; ISSUER_B=18192
def emit(v):print(v,flush=True)
def put(p,b):
    if isinstance(b,str):b=b.encode()
    with os.fdopen(os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),"wb") as f:f.write(b)
    return p
def directory(p):p.mkdir(mode=0o700);return p
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def logical(db):
    with closing(sqlite3.connect(db.as_uri()+"?mode=ro",uri=True)) as c:
        assert c.execute("PRAGMA user_version").fetchone()==(10,)
        assert c.execute("PRAGMA quick_check").fetchall()==[("ok",)]
        assert c.execute("PRAGMA foreign_key_check").fetchall()==[]
        return hashlib.sha256(("\n".join(c.iterdump())+"\n").encode()).hexdigest()
def copy_db(src,dst):
    put(dst,b"")
    with closing(sqlite3.connect(src.as_uri()+"?mode=ro",uri=True)) as a,closing(sqlite3.connect(dst.as_uri()+"?mode=rw",uri=True)) as b:
        a.backup(b,pages=128)
        assert b.execute("PRAGMA journal_mode=DELETE").fetchone()==("delete",)
    assert logical(src)==logical(dst)
def copy_file(p,q):return put(q,p.read_bytes())
def rows(db,sql):
    with closing(sqlite3.connect(db.as_uri()+"?mode=ro",uri=True)) as c:return c.execute(sql).fetchall()
@contextmanager
def idp(label,port):
    # Same logical issuer A in each isolated network; new issuer B has different URL.
    p=directory(root/label)
    with patch.object(oidc_fixture,"HTTPServer",lambda addr,handler:HTTPServer((addr[0],port),handler)):
        provider=oidc_fixture.TestIdP(p)
    try:yield provider,p
    finally:provider.close()
class Core:
    def __init__(self,state,provider,idpdir,profile,init=False):
        self.state=state;self.profile=profile;self.proc=None
        secret=state/"secret"
        conf=state/"core.toml";pf=state/"pilot.json"
        # Scratch-only external configuration for each start, never modify artifact.
        for p in (secret,conf,pf):
            if p.exists():p.unlink()
        put(secret,provider.secret);settings=provider.settings(secret)
        body="[http]\nport = "+str(BROWSER)+"\n[storage]\n"
        for k,v in {"sqlite_path":state/"core.db","media_root":state/"media","workspace_root":state/"work","artifact_root":state/"artifacts"}.items():
            body+=k+" = "+json.dumps(str(v))+"\n"
        body+="[oidc]\n"
        for k in ("issuer","authorization_endpoint","token_endpoint","jwks_uri","client_id","client_secret_file","public_origin"):
            body+=k+" = "+json.dumps(str(getattr(settings,k)))+"\n"
        put(conf,body);put(pf,json.dumps(profile))
        self.cmd=[str(slot/"venv/bin/python"),"-I","-B",str(slot/"experiments/remote_h39_pilot/core_start.py"),
                  "--config",str(conf),"--profile",str(pf)]
        self.env={**os.environ,"SSL_CERT_FILE":str(idpdir/"test-ca.pem"),"PYTHONDONTWRITEBYTECODE":"1"}
        if init:
            result=subprocess.run(self.cmd+["initialize"],env=self.env,capture_output=True,text=True,timeout=20)
            assert result.returncode==0,"initialize"
            profile["db_identity"]=json.loads(result.stdout)["db_identity"]
            pf.unlink();put(pf,json.dumps(profile))
    def __enter__(self):
        self.proc=subprocess.Popen(self.cmd+["serve"],env=self.env,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
        try:
            assert select.select([self.proc.stdout],[],[],15)[0],"core ready timeout"
            assert self.proc.stdout.readline().strip()=="PILOT_CORE_READY","core start refused"
            return self
        except BaseException:
            self.stop();raise
    def stop(self):
        if self.proc is None:return
        if self.proc.poll() is None:self.proc.terminate()
        self.proc.communicate(timeout=20)
        assert self.proc.returncode==0,"core shutdown"
        for p in (BROWSER,REMOTE):
            with socket.socket() as s:
                s.settimeout(.5);assert s.connect_ex(("127.0.0.1",p))!=0
    def __exit__(self,*exc):self.stop()
class Browser:
    def __init__(self,provider,context=None):
        self.idp=provider;self.tls=context;self.cookie=None;self.context=None
    def call(self,method,path,body=None,cookie=None,status=200):
        h={"Host":"montara.test"}
        if cookie is not None:h["Cookie"]=cookie
        if body is not None:
            h.update({"Origin":ORIGIN,"Content-Type":"application/json"});body=json.dumps(body).encode()
        conn=HTTPSConnection("127.0.0.1",FRONT_BROWSER,context=self.tls,timeout=5) if self.tls else HTTPConnection("127.0.0.1",BROWSER,timeout=5)
        with closing(conn):
            conn.request(method,path,body,h);res=conn.getresponse();raw=res.read();headers=res.headers
            assert res.status==status,"browser status "+str(res.status)+" expected "+str(status)
            return (json.loads(raw) if raw else {},headers)
    def login(self):
        _,h=self.call("GET","/auth/login",status=303)
        state,code=self.idp.issue(h["Location"],"owner-a")
        _,h=self.call("GET","/auth/callback?"+urlencode({"state":state,"code":code}),cookie=h["Set-Cookie"].split(";",1)[0],status=303)
        self.cookie=next(v.split(";",1)[0] for v in h.get_all("Set-Cookie") if v.startswith(SESSION+"="))
        me,_=self.call("GET","/api/me",cookie=self.cookie);self.context=me["session_context"];return me["account_id"]
    def get(self,path):return self.call("GET",path,cookie=self.cookie)[0]
    def mutate(self,path,body,status=200):return self.call("POST",path,{**body,"session_context":self.context},cookie=self.cookie,status=status)[0]
    def post(self,operation,body):return self.mutate("/api/companion/"+operation,body)
def profile(state,pin,identity):
    return {"environment":ENV,"allowed_subjects":["owner-a"],"authority_dir":str(state/"authority"),
      "ca_sha256":pin,"client_ca":str(state/"client-ca.pem"),"server_cert":str(state/"server/server.crt"),
      "server_key":str(state/"server/server.key"),"service_name":SERVICE,"service_port":443,
      "remote_port":REMOTE,"db_identity":identity,"close_at":int(time.time())+1800}
def enroll(browser,project,state,clientdir):
    invite=browser.post("invite",{"project_id":project,"rotate_device_id":None,"consent":True})
    key=ec.generate_private_key(ec.SECP256R1())
    csr=x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).sign(key,hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode()
    proof=secrets.token_urlsafe(32)
    approved=browser.post("invite-approve",{"invitation":invite["invitation"],"csr":csr,
      "csr_sha256":hashlib.sha256(csr.encode()).hexdigest(),"confirmation_sha256":hashlib.sha256(proof.encode()).hexdigest(),"consent":True})
    cert=put(clientdir/"device.crt",approved["certificate"])
    k=put(clientdir/"device.key",key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    svc=RemoteService(SERVICE)
    p=PairingClient("127.0.0.1",REMOTE,state/"server/server-ca.pem",cert,k,remote_service=svc)
    assert p._exchange("pair-confirm",{"code":invite["invitation"],"confirmation":proof})["scope"]==invite["scope"]
    c=peer(state,clientdir,invite["scope"],REMOTE)
    assert c.hello()["scope"]==invite["scope"]
    return c,invite["scope"]
def peer(state,clientdir,scope,port):
    return LifecycleClient("127.0.0.1",port,state/"server/server-ca.pem",clientdir/"device.crt",clientdir/"device.key",scope,timeout=5,remote_service=RemoteService(SERVICE))
def prepare_state(state):
    directory(state)
    for n in ("media","work","artifacts"):directory(state/n)
def verify_ledger(db):
    assert rows(db,"SELECT revoked,count(*) FROM channel_devices GROUP BY revoked ORDER BY revoked")==[(0,1),(1,1)]
    assert rows(db,"SELECT revoked,count(*) FROM channel_credentials GROUP BY revoked ORDER BY revoked")==[(0,1),(1,1)]
    assert rows(db,"SELECT count(*) FROM remote_issued_keys")==[(2,)]
    assert rows(db,"SELECT count(*) FROM companion_deliveries WHERE receipt IS NOT NULL")==[(1,)]
    assert rows(db,"SELECT state,count(*) FROM attempts GROUP BY state")==[("succeeded",1)]
    assert rows(db,"SELECT count(*) FROM media_locations")==[(0,)]
def run_source():
    state=root/"a-state";prepare_state(state)
    issuer=PersistentIssuer.initialize(state/"authority",now=int(time.time()))
    pin=issuer.ca_sha256;put(state/"client-ca.pem",issuer.ca_pem)
    server_fixture(state/"server",int(time.time()))
    active=directory(root/"a-client");revoked=directory(root/"a-revoked")
    with idp("idp-a",ISSUER_A) as (provider,ip):
        pr=profile(state,pin,None)
        with Core(state,provider,ip,pr,init=True):
            br=Browser(provider);owner=br.login()
            project=br.mutate("/api/projects",{"name":"synthetic portability"},201)["id"]
            c,scope=enroll(br,project,state,active)
            other,revoked_scope=enroll(br,project,state,revoked)
            camera=c.register_original(str(uuid4()),"video","a"*64,1)
            master=c.register_original(str(uuid4()),"audio","b"*64,1)
            recipe=br.post("save-recipe",{"project_id":project,"expected_revision":None,"master":master["representation_id"],
                   "shots":[{"representation_id":camera["representation_id"],"start_ms":0,"end_ms":1000}],"consent":True})
            req="portability-receipt"
            job=br.post("create-job",{"project_id":project,"key":req,"recipe_id":recipe["id"],"consent":True})
            ref=br.post("claim",{"job_id":job["id"],"consent":True})
            br.post("assign",{"device_id":scope["device"],"ref":ref,"request_id":req,"consent":True})
            grant,env=c.issue_execution(ref,req)
            receipt=c.commit(ref,grant,envelope_digest(env),LifecycleTests.manifest(ref,env),str(uuid4()))
            assert c.read_receipt(ref,c.issue_receipt(ref,req))==receipt
            br.post("revoke",{"device_id":revoked_scope["device"],"consent":True})
            try:other.hello()
            except ChannelRejected:pass
            else:raise AssertionError("revoked source accepted")
    verify_ledger(state/"core.db")
    assert all(not any((state/n).iterdir()) for n in ("media","work","artifacts"))
    # Transfer only new synthetic custody, not source live paths or private production data.
    assert not any(transfer.iterdir())
    copy_db(state/"core.db",transfer/"core.db")
    copy_authority(state/"authority",transfer/"authority",expected_ca_sha256=pin,now=int(time.time()))
    for n in ("server","active","revoked"):directory(transfer/n)
    for n in ("server-ca.pem","server.crt","server.key"):copy_file(state/"server"/n,transfer/"server"/n)
    for a,b in ((active,"active"),(revoked,"revoked")):
        for n in ("device.crt","device.key"):copy_file(a/n,transfer/b/n)
    copy_file(state/"client-ca.pem",transfer/"client-ca.pem")
    put(transfer/"checkpoint.json",json.dumps({"owner":owner,"project":project,"scope":scope,"revoked_scope":revoked_scope,
      "ref":ref,"request":req,"receipt":receipt,"pin":pin,"source_identity":pr["db_identity"],"logical":logical(state/"core.db"),
      "bundle":manifest,"files":{str(p.relative_to(transfer)):digest(p) for p in transfer.rglob("*") if p.is_file()}},sort_keys=True))
    emit("SOURCE_SYNTHETIC_PROJECT_MTLS_REVOCATION_RECEIPT_BACKUP=PASS AV=0")
@contextmanager
def alternative_entry():
    # Maintained HAProxy: TLS client-auth on browser, fixed opaque TCP mTLS to Core.
    p=directory(root/"entry")
    ca=make_ca(p,"entry-ca")
    server=make_cert(p,"entry-server",ca,server=True)
    client=make_cert(p,"entry-client",ca)
    combined=put(p/"server.pem",server[0].read_bytes()+server[1].read_bytes())
    cfg=put(p/"haproxy.cfg",f"""global
    maxconn 16
defaults
    timeout connect 2s
    timeout client 15s
    timeout server 15s
frontend owner
    mode http
    bind 127.0.0.1:{FRONT_BROWSER} ssl crt {combined} ca-file {ca[2]} verify required
    default_backend owner_core
backend owner_core
    mode http
    server core 127.0.0.1:{BROWSER}
frontend companion
    mode tcp
    bind 127.0.0.1:{FRONT_REMOTE}
    default_backend companion_core
backend companion_core
    mode tcp
    server core 127.0.0.1:{REMOTE}
""")
    subprocess.run(["haproxy","-c","-f",str(cfg)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
    proc=subprocess.Popen(["haproxy","-db","-f",str(cfg)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        until=time.monotonic()+8
        while True:
            assert proc.poll() is None,"HAProxy exited"
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1",FRONT_REMOTE))==0:break
            assert time.monotonic()<until,"HAProxy ready timeout";time.sleep(.1)
        ctx=ssl.create_default_context(cafile=str(ca[2]));ctx.load_cert_chain(client[0],client[1])
        bare=ssl.create_default_context(cafile=str(ca[2]))
        yield ctx,bare
    finally:
        if proc.poll() is None:proc.terminate()
        proc.wait(timeout=10)
        for port in (FRONT_BROWSER,FRONT_REMOTE):
            with socket.socket() as s:assert s.connect_ex(("127.0.0.1",port))!=0
def run_destination():
    meta=json.loads((transfer/"checkpoint.json").read_text())
    assert meta["bundle"]==manifest
    assert {str(p.relative_to(transfer)):digest(p) for p in transfer.rglob("*") if p.is_file() and p.name!="checkpoint.json"}==meta["files"]
    state=root/"b-state";prepare_state(state)
    copy_db(transfer/"core.db",state/"core.db")
    assert logical(state/"core.db")==meta["logical"]
    copy_authority(transfer/"authority",state/"authority",expected_ca_sha256=meta["pin"],now=int(time.time()))
    copy_file(transfer/"client-ca.pem",state/"client-ca.pem")
    directory(state/"server")
    for n in ("server-ca.pem","server.crt","server.key"):copy_file(transfer/"server"/n,state/"server"/n)
    active=directory(root/"b-client");revoked=directory(root/"b-revoked")
    for a,b in ((active,"active"),(revoked,"revoked")):
        for n in ("device.crt","device.key"):copy_file(transfer/b/n,a/n)
    st=(state/"core.db").stat();identity=[st.st_dev,st.st_ino]
    assert identity!=meta["source_identity"]
    verify_ledger(state/"core.db")
    pr=profile(state,meta["pin"],identity)
    with alternative_entry() as (tls,bare):
        with idp("idp-a",ISSUER_A) as (provider,ip):
            with Core(state,provider,ip,pr):
                # TLS negative: browser ingress must not accept a missing client cert.
                try:
                    Browser(provider,bare).call("GET","/auth/login",status=303)
                except (ssl.SSLError,ConnectionError):pass
                else:raise AssertionError("anonymous transport admitted")
                br=Browser(provider,tls);assert br.login()==meta["owner"]
                assert any(p["id"]==meta["project"] for p in br.get("/api/projects"))
                c=peer(state,active,meta["scope"],FRONT_REMOTE)
                assert c.hello()["scope"]==meta["scope"] and c.discover()==[]
                assert c.read_receipt(meta["ref"],c.issue_receipt(meta["ref"],meta["request"]))==meta["receipt"]
                try:peer(state,revoked,meta["revoked_scope"],FRONT_REMOTE).hello()
                except ChannelRejected:pass
                else:raise AssertionError("revoked destination accepted")
                emit("RESTORE_PROJECT_SAME_OWNER_ACTIVE_MTLS_RECEIPT_REVOKED_DENIED_HAPROXY=PASS")
        with idp("idp-b",ISSUER_B) as (provider,ip):
            with Core(state,provider,ip,pr):
                br=Browser(provider,tls);new_owner=br.login()
                assert new_owner!=meta["owner"] and br.get("/api/projects")==[]
                # Same subject and same email fixture, independent issuer, no old project mutation.
                assert peer(state,active,meta["scope"],FRONT_REMOTE).hello()["scope"]==meta["scope"]
                emit("OIDC_ALTERNATE_ISSUER_SAME_SUB_EMAIL_DISTINCT_OWNER_NO_PROJECT_LINK=PASS")
        with idp("idp-a-return",ISSUER_A) as (provider,ip):
            with Core(state,provider,ip,pr):
                br=Browser(provider,tls);assert br.login()==meta["owner"]
                assert any(p["id"]==meta["project"] for p in br.get("/api/projects"))
                emit("OIDC_RETURN_ORIGINAL_OWNER_PROJECT=PASS")
    verify_ledger(state/"core.db")
    assert rows(state/"core.db","SELECT count(*) FROM oidc_identities")==[(2,)]
    assert digest(state/"authority/authority.json")==meta["files"]["authority/authority.json"]
    assert {str(p.relative_to(transfer)):digest(p) for p in transfer.rglob("*") if p.is_file() and p.name!="checkpoint.json"}==meta["files"]
    assert all(not any((state/n).iterdir()) for n in ("media","work","artifacts"))
    emit("PORTABILITY_DESTINATION_PASS NO_AV_NO_REEXEC_NO_PUBLIC_DIALS")
if mode=="source":run_source()
else:run_destination()
