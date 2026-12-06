"""#93 only installed startup, owner provisioning, shutdown. No AV or pairing."""
import os,sys,json,ssl,sqlite3,socket,select,subprocess,time,hashlib
from pathlib import Path
from contextlib import closing
from http.client import HTTPConnection
from urllib.parse import urlencode
from uuid import UUID
slot,source,root=map(lambda p:Path(p).resolve(),sys.argv[1:])
assert os.geteuid()!=0 and {name for _,name in socket.if_nameindex()}=={"lo"}
os.umask(0o077)
sys.path[:0]=[str(slot/"experiments/remote_h39_pilot"),str(slot/"experiments/remote_h39_credentials"),str(source/"experiments/remote_h39_credentials"),str(source/"tests")]
import montara_core
from persistent_issuer import PersistentIssuer
from lab import server_fixture,SERVICE
from test_oidc_http import TestIdP
from montara_core.api.authenticated import SESSION
assert Path(montara_core.__file__).resolve().is_relative_to(slot/"venv")
assert not (slot/"experiments/remote_h39_pilot/core_start.py").exists()
assert not (slot/"experiments/owner_h4_2").exists()
assert len(list((slot/"experiments/owner_h4_3").iterdir()))==5
def emit(s): print(s,flush=True)
def write(p,data):
    if isinstance(data,str): data=data.encode()
    with os.fdopen(os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),"wb") as f:f.write(data)
def mkdir(p):p.mkdir(mode=0o700);return p
def portpair():
    with socket.socket() as a,socket.socket() as b:
        a.bind(("127.0.0.1",0));b.bind(("127.0.0.1",0))
        return a.getsockname()[1],b.getsockname()[1]
browser,remote=portpair()
state=mkdir(root/"state");ip=mkdir(root/"idp")
db=state/"core.db";config=state/"core.toml";profile=state/"profile.json"
for n in ("media","work","artifacts"):mkdir(state/n)
issuer=PersistentIssuer.initialize(state/"authority",now=int(time.time()))
write(state/"client-ca.pem",issuer.ca_pem)
server_fixture(state/"server",int(time.time()))
ca_digest=hashlib.sha256((state/"authority/authority.json").read_bytes()).hexdigest()
idp=TestIdP(ip)
env={**os.environ,"SSL_CERT_FILE":str(ip/"test-ca.pem"),"PYTHONDONTWRITEBYTECODE":"1"}
cmd=[str(slot/"venv/bin/python"),"-I","-B",str(slot/"experiments/remote_h39_pilot/core_start_h43.py"),"--config",str(config),"--profile",str(profile)]
secret=state/"secret";write(secret,idp.secret)
settings=idp.settings(secret)
body="[http]\nport = "+str(browser)+"\n[storage]\n"
for k,v in {"sqlite_path":db,"media_root":state/"media","workspace_root":state/"work","artifact_root":state/"artifacts"}.items():body+=k+" = "+json.dumps(str(v))+"\n"
body+="[oidc]\n"
for k in ("issuer","authorization_endpoint","token_endpoint","jwks_uri","client_id","client_secret_file","public_origin"):body+=k+" = "+json.dumps(str(getattr(settings,k)))+"\n"
write(config,body)
pr={"environment":"h43-physical","allowed_subjects":["owner-a"],"authority_dir":str(state/"authority"),"ca_sha256":issuer.ca_sha256,"client_ca":str(state/"client-ca.pem"),"server_cert":str(state/"server/server.crt"),"server_key":str(state/"server/server.key"),"service_name":SERVICE,"service_port":443,"remote_port":remote,"db_identity":None,"close_at":int(time.time())+600}
def profile_write():
    temp=state/"next-profile";write(temp,json.dumps(pr));os.replace(temp,profile)
def call_cli(op):
    return subprocess.run(cmd+[op],env=env,capture_output=True,text=True,timeout=20)
def no_listeners():
    for port in (browser,remote):
        with socket.socket() as s:
            s.settimeout(.3);assert s.connect_ex(("127.0.0.1",port))!=0,"listener survived"
    for line in Path("/proc/net/tcp").read_text().splitlines()[1:]:
        a=line.split()
        assert not(a[3]=="0A" and int(a[1].split(":")[1],16) in (browser,remote)),"listener survived /proc"
def listeners():
    expected={f"0100007F:{p:04X}" for p in (browser,remote)}
    actual={x.split()[1] for x in Path("/proc/net/tcp").read_text().splitlines()[1:] if x.split()[3]=="0A" and int(x.split()[1].split(":")[1],16) in (browser,remote)}
    assert actual==expected,"listener binding"
    assert not any(x.split()[3]=="0A" and int(x.split()[1].split(":")[1],16) in (browser,remote) for x in Path("/proc/net/tcp6").read_text().splitlines()[1:])
def start():
    p=subprocess.Popen(cmd+["serve"],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    try:
        assert select.select([p.stdout],[],[],12)[0],"startup timeout"
        assert p.stdout.readline().strip()=="H43_CORE_READY","startup refused"
        listeners();return p
    except BaseException:
        if p.poll() is None:p.terminate()
        try:p.communicate(timeout=10)
        except subprocess.TimeoutExpired:p.kill();p.communicate()
        raise
def finish(p,signal_stop):
    if signal_stop and p.poll() is None:p.terminate()
    try:out,err=p.communicate(timeout=15)
    except subprocess.TimeoutExpired:p.kill();p.communicate();raise
    assert p.returncode==0 and "H43_CORE_STOP" not in err,"shutdown failed"
    no_listeners()
def req(method,path,cookie=None,body=None,status=200):
    headers={"Host":"montara.test"}
    if cookie:headers["Cookie"]=cookie
    if body is not None:headers.update({"Content-Type":"application/json","Origin":settings.public_origin});body=json.dumps(body).encode()
    with closing(HTTPConnection("127.0.0.1",browser,timeout=5)) as c:
        c.request(method,path,body,headers);r=c.getresponse();raw=r.read()
        assert r.status==status,"HTTP status "+str(r.status)+" expected "+str(status)
        return r.headers,raw
def get(path,cookie=None,status=200):return json.loads(req("GET",path,cookie,status=status)[1])
def login():
    h,_=req("GET","/auth/login",status=303)
    st,code=idp.issue(h["Location"],"owner-a")
    h,_=req("GET","/auth/callback?"+urlencode({"state":st,"code":code}),h["Set-Cookie"].split(";",1)[0],status=303)
    cookie=next(v.split(";",1)[0] for v in h.get_all("Set-Cookie") if v.startswith(SESSION+"="))
    return cookie,get("/api/me",cookie)
def uuid4(s):return str(UUID(s))==s and UUID(s).version==4
def inspect_db():
    with closing(sqlite3.connect(db.as_uri()+"?mode=ro",uri=True)) as c:
        assert c.execute("PRAGMA user_version").fetchone()==(12,)
        assert c.execute("PRAGMA quick_check").fetchall()==[("ok",)]
        assert c.execute("PRAGMA foreign_key_check").fetchall()==[]
        assert c.execute("SELECT origin,environment FROM pairing_scope").fetchall()==[(settings.public_origin,"h43-physical")]
        assert c.execute("SELECT count(*) FROM jobs").fetchone()==(0,)
        assert c.execute("SELECT count(*) FROM channel_devices").fetchone()==(0,)
    assert [db.stat().st_dev,db.stat().st_ino]==pr["db_identity"]
    assert hashlib.sha256((state/"authority/authority.json").read_bytes()).hexdigest()==ca_digest
    assert all(not any((state/n).iterdir()) for n in ("media","work","artifacts"))
try:
    profile_write();no_listeners()
    first=call_cli("initialize")
    assert first.returncode==0,"explicit initialize"
    identity=json.loads(first.stdout)["db_identity"]
    assert identity==[db.stat().st_dev,db.stat().st_ino]
    assert db.stat().st_mode & 0o777==0o600
    no_listeners()
    pr["db_identity"]=identity;profile_write();inspect_db()
    emit("H43_EXPLICIT_INIT_SCHEMA12_EXTERNAL_PIN_NO_LISTENERS=PASS")
    # Actual installed launcher, not monkeypatch. Provision once via authenticated HTTP owner API.
    p=start()
    try:
        assert get("/health")["status"]=="ok"
        cookie,me=login();owner=me["account_id"];assert uuid4(owner)
        assert get("/api/projects",cookie)==[]
        name="H4.3 Stage ensayo físico"
        _,raw=req("POST","/api/projects",cookie,{"name":name,"session_context":me["session_context"]},status=201)
        project=json.loads(raw);assert uuid4(project["id"]) and project["owner_id"]==owner and project["name"]==name
        assert get("/api/projects",cookie)==[project]
        assert get("/api/projects/"+project["id"]+"/recipe",cookie) is None
        # The exact project identity is held privately, never printed.
        emit("H43_INSTALLED_START_LOOPBACK_AND_AUTHENTICATED_PROJECT_PROVISION=PASS")
    finally:finish(p,True)
    inspect_db();emit("H43_SIGTERM_TEARDOWN_AND_STATE=PASS")
    # Reopen using identical external identity; deadline is independent of test harness signal.
    pr["close_at"]=int(time.time())+8;profile_write()
    p=start()
    try:
        cookie,me=login();assert me["account_id"]==owner and get("/api/projects",cookie)==[project]
        emit("H43_PROTECTED_REOPEN_OWNER_PROJECT=PASS")
    finally:finish(p,False)
    inspect_db();emit("H43_DEADLINE_TEARDOWN=PASS")
    # Startup guard across launcher boundary only, not repeat storage matrix.
    pr["close_at"]=int(time.time())+600;profile_write()
    saved=state/"preserved.db";db.rename(saved)
    before=hashlib.sha256(saved.read_bytes()).hexdigest()
    result=call_cli("serve")
    assert result.returncode==1 and result.stdout=="" and result.stderr.strip()=="H43_CORE_STOP"
    no_listeners();assert not db.exists() and hashlib.sha256(saved.read_bytes()).hexdigest()==before
    saved.rename(db);inspect_db()
    emit("H43_MISSING_PINNED_DB_START_STOP_NO_LISTENERS_NO_RECREATE=PASS")
finally:idp.close()
emit("H43_STARTUP_FOCAL_PASS AV=0 MIX=0 DEVICE_ENROLLMENTS=0 BROWSER_EDGE_NOT_RUN")
