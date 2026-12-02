"""One joint H3.10a installed Core/frontend gate. Synthetic, isolated runner only."""
from contextlib import closing,contextmanager
import hashlib,json,os
from pathlib import Path
import select,socket,sqlite3,stat,subprocess,sys,sysconfig,time,unittest
from uuid import uuid4

source=Path(sys.argv[1]).resolve();slot=Path(sys.argv[2]).resolve();stage=Path(sys.argv[3]).resolve()
nginx=Path(sys.argv[4]);module=Path(sys.argv[5])
sys.path[:0]=[str(source/p) for p in ("experiments/remote_h39_pilot","experiments/remote_h39_credentials",
    "experiments/companion_h3_3","experiments/companion_h3_2","tests")]
from test_core_start import Startup,write,port,TestIdP
from persistent_issuer import PersistentIssuer
from lab import server_fixture,SERVICE
from client import LifecycleClient,RemoteService,ChannelRejected
from credentials import CredentialProfile
from lifecycle import installation_lock
import montara_core

def need(ok,msg):
    if not ok:raise AssertionError(msg)

def sudo(*args,**kw):
    return subprocess.run(["sudo","-n",*map(str,args)],check=True,timeout=10,**kw)

def emit(name,data):
    print(name+"="+json.dumps(data,sort_keys=True,separators=(",",":")),flush=True)

def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def private(p):
    p.mkdir(mode=0o700);return p

@contextmanager
def frontend(root,core_port,browser_port):
    uid="65534";front=port()
    need(front not in (core_port,browser_port),"frontend port collision")
    runtime=stage/"relay-runtime";runtime.mkdir(mode=0o700)
    sudo("chown",uid+":"+uid,runtime)
    config=stage/"nginx.conf"
    text=(source/"release/wan-h3.10a/frontier/nginx.conf.in").read_text()
    for k,v in {"MODULE":module,"RUN_DIR":runtime,"LISTEN_IP":"127.0.0.1",
                "LISTEN_PORT":front,"CORE_PORT":core_port}.items():
        text=text.replace("@"+k+"@",str(v))
    need("@" not in text,"unresolved template")
    src=write(root/"nginx-rendered",text)
    sudo("install","-o","root","-g","root","-m","0444",src,config)
    need(config.stat().st_uid==0 and stat.S_IMODE(config.stat().st_mode)==0o444,"config custody")
    rules=[
      ["-m","owner","--uid-owner",uid,"-p","tcp","-d","127.0.0.1","--dport",str(core_port),
       "-m","conntrack","--ctstate","NEW,ESTABLISHED","-j","ACCEPT"],
      ["-m","owner","--uid-owner",uid,"-p","tcp","--sport",str(front),
       "-m","conntrack","--ctstate","ESTABLISHED","--ctdir","REPLY","-j","ACCEPT"],
      ["-m","owner","--uid-owner",uid,"-j","REJECT"]]
    for rule in rules:sudo("iptables","-A","OUTPUT",*rule)
    sudo("ip6tables","-A","OUTPUT","-m","owner","--uid-owner",uid,"-j","REJECT")
    priv=["sudo","-n","setpriv","--reuid="+uid,"--regid="+uid,"--clear-groups","--no-new-privs",
          "--bounding-set=-all","--inh-caps=-all","--ambient-caps=-all","/usr/bin/env","-i","PATH=/usr/bin:/bin"]
    cmd=priv+[str(nginx),"-e","stderr","-p",str(runtime),"-c",str(config)]
    subprocess.run(cmd+["-t"],check=True,timeout=10,capture_output=True)
    # Check actual protected Core DB/CA/keys and HTTP listener from relay UID,
    # rather than replay the echo/idle/cap matrix.
    code="""import os,socket,sys
for p in sys.argv[2:]:
    for mode in (os.O_RDONLY,os.O_WRONLY):
        try: fd=os.open(p,mode)
        except PermissionError: continue
        else: os.close(fd);raise SystemExit('private access allowed')
try: socket.create_connection(('127.0.0.1',int(sys.argv[1])),timeout=1)
except OSError: pass
else: raise SystemExit('browser upstream accessible')
print('ACTUAL_CORE_PRIVATE_AND_BROWSER_DENIED=PASS')
"""
    subprocess.run(priv+["/usr/bin/python3","-I","-B","-c",code,str(browser_port),
        str(root/"core.db"),str(root/"authority"/"authority.json"),str(root/"server"/"server.key"),str(root/"secret")],
        check=True,timeout=10)
    proc=subprocess.Popen(cmd,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True)
    pid=None
    try:
        until=time.monotonic()+6
        while time.monotonic()<until:
            need(proc.poll() is None,"frontend exited")
            try:
                raw=subprocess.check_output(["sudo","-n","cat",str(runtime/"relay.pid")],stderr=subprocess.DEVNULL,text=True,timeout=2)
                if raw.strip().isdigit():pid=int(raw.strip());break
            except subprocess.CalledProcessError:pass
            time.sleep(.05)
        need(pid is not None,"frontend ready")
        status=dict(l.split(":",1) for l in Path("/proc",str(pid),"status").read_text().splitlines() if ":" in l)
        need(status["Uid"].split()==[uid]*4 and status["Gid"].split()==[uid]*4 and not status["Groups"].strip(),"relay identity")
        need(status["NoNewPrivs"].strip()=="1" and all(int(status[k],16)==0 for k in ("CapEff","CapBnd","CapPrm","CapInh","CapAmb")),"relay privilege")
        print("NGINX_CONFIG_REAL_UID_NNP_CAP0=PASS; SYSTEMD_UNIT_NOT_EXECUTED",flush=True)
        yield front
    finally:
        if pid is not None and proc.poll() is None:sudo("kill","-TERM",pid)
        try:
            _,err=proc.communicate(timeout=8)
        except subprocess.TimeoutExpired:
            if pid is not None:sudo("kill","-KILL",pid)
            proc.communicate(timeout=5);raise
        need(proc.returncode==0,"NGINX exit")
        need(not Path("/proc",str(pid)).exists(),"relay remains")
        with socket.socket() as s:
            s.settimeout(.5);need(s.connect_ex(("127.0.0.1",front))!=0,"relay still listening")
        print("NGINX_TEARDOWN=PASS",flush=True)

class Joint(Startup):
    def test_installed_private_recipe(self):
        need(Path(montara_core.__file__).resolve().is_relative_to(Path(sysconfig.get_path("purelib")).resolve()),"installed Core required")
        need(Path(sys.prefix).resolve()==slot/"venv","slot interpreter")
        self.root=private(stage/"core");self.db=self.root/"core.db";self.idp=TestIdP(self.root)
        try:self.exercise()
        finally:self.idp.close()

    def exercise(self):
        root=self.root;now=int(time.time())
        issuer=PersistentIssuer.initialize(root/"authority",now=now)
        ca=write(root/"client-ca.pem",issuer.ca_pem);server_ca,cert,key=server_fixture(root/"server",now)
        secret=write(root/"secret",self.idp.secret);settings=self.idp.settings(secret)
        self.browser_port,self.remote_port=port(),port()
        while self.remote_port==self.browser_port:self.remote_port=port()
        roots={k:private(root/name) for k,name in (("media_root","media"),("workspace_root","workspace"),("artifact_root","artifact"))}
        conf="[http]\nport = "+str(self.browser_port)+"\n[storage]\nsqlite_path = "+json.dumps(str(self.db))+"\n"
        for k,v in roots.items():conf+=k+" = "+json.dumps(str(v))+"\n"
        conf+="[oidc]\n"
        for k in ("issuer","authorization_endpoint","token_endpoint","jwks_uri","client_id","client_secret_file","public_origin"):
            conf+=k+" = "+json.dumps(str(getattr(settings,k)))+"\n"
        config=write(root/"core.toml",conf)
        self.profile={"environment":"h310a-qa","allowed_subjects":["owner-a"],"authority_dir":str(root/"authority"),
          "ca_sha256":issuer.ca_sha256,"client_ca":str(ca),"server_cert":str(cert),"server_key":str(key),
          "service_name":SERVICE,"service_port":443,"remote_port":self.remote_port,"db_identity":None,"close_at":now+5400}
        self.profile_path=root/"pilot.json";self.save_profile()
        self.cmd=[sys.executable,"-I","-B",str(slot/"experiments/remote_h39_pilot/core_start.py"),
                  "--config",str(config),"--profile",str(self.profile_path)]
        self.env={**os.environ,"SSL_CERT_FILE":str(root/"test-ca.pem")}
        # Crucial Work-007 delta: actual installed recipe, valid saved identity,
        # missing DB, no creation and neither listener opens.
        result=self.run_cli("initialize");need(result.returncode==0,"explicit initialize")
        self.profile["db_identity"]=json.loads(result.stdout)["db_identity"];self.save_profile()
        self.assert_closed()
        ca_hash=sha(root/"authority"/"authority.json")
        saved=root/"saved.db";self.db.rename(saved);db_hash=sha(saved)
        self.refuse()
        need(not self.db.exists() and sha(saved)==db_hash and sha(root/"authority"/"authority.json")==ca_hash,"missing DB recreated or evidence changed")
        saved.rename(self.db)
        print("WORK007_ABSENT_DB_NO_CREATE_NO_LISTEN=PASS; EXPLICIT_INIT_ONLY=PASS",flush=True)
        start=time.monotonic()
        proc=subprocess.Popen(self.cmd+["serve"],env=self.env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            need(bool(select.select([proc.stdout],[],[],15)[0]),"Core ready timeout")
            need(proc.stdout.readline().strip()=="PILOT_CORE_READY","Core startup")
            emit("INSTALLED_CORE_START",{"ms":round((time.monotonic()-start)*1000,3),"schema":10,"empty_private_roots":True})
            with frontend(root,self.remote_port,self.browser_port) as front:
                self.assertEqual(self.login("unadmitted")[0],401)
                status,cookie,owner,context=self.login("owner-a");need(status==200,"OIDC admitted")
                self.cookie,self.context=cookie,context
                project=self.browser("POST","/api/projects",{"name":"synthetic","session_context":context},cookie,201)[1]["id"]
                self.post("invite",{"project_id":project,"rotate_device_id":None,"consent":False},403)
                invite=self.post("invite",{"project_id":project,"rotate_device_id":None,"consent":True})
                service=RemoteService(SERVICE,443)
                # Same managed modules as the accredited Windows package pin,
                # running here on Linux; not a new Windows packaging claim.
                profile=CredentialProfile(private(root/"profile"),private(root/"state"),server_ca,ca,service)
                t=time.monotonic()
                with installation_lock(profile.state):request=profile.prepare(invite)
                approved=self.post("invite-approve",{**request,"consent":True})
                with installation_lock(profile.state):
                    profile.install(approved)
                    profile.confirm(invite,"127.0.0.1",front,consent=True)
                    folder,scope=profile.selected()
                need(scope==invite["scope"],"managed scope")
                def peer(p):
                    return LifecycleClient("127.0.0.1",p,server_ca,folder/"device.crt",folder/"device.key",scope,timeout=5,remote_service=service)
                relay=peer(front);direct=peer(self.remote_port)
                need(relay.hello()["scope"]==direct.hello()["scope"]==scope and relay.discover()==[],"mTLS identity through frontend")
                emit("FRONTEND_MANAGED_LINK",{"ms":round((time.monotonic()-t)*1000,3),"same_scope_direct_relay":True,"separate_ca":server_ca.read_bytes()!=ca.read_bytes()})
                # One synthetic logical attempt tests the installed operator
                # cancellation seam; not a render and not evidence of process stop.
                camera=relay.register_original(str(uuid4()),"video","a"*64,1)
                master=relay.register_original(str(uuid4()),"audio","b"*64,1)
                recipe=self.post("save-recipe",{"project_id":project,"expected_revision":None,
                   "master":master["representation_id"],"shots":[{"representation_id":camera["representation_id"],"start_ms":0,"end_ms":1000}],"consent":True})
                job=self.post("create-job",{"project_id":project,"key":"qa-h310a","recipe_id":recipe["id"],"consent":True})
                ref=self.post("claim",{"job_id":job["id"],"consent":True})
                self.post("assign",{"device_id":scope["device"],"ref":ref,"request_id":"qa-h310a","consent":True})
                need(relay.discover()[0]["ref"]==ref and relay.status(ref)["state"]=="running","assignment identity")
                result=self.run_cli("cancel","--owner",owner,"--job",ref["job_id"],"--generation",str(ref["generation"]),"--attempt",ref["id"],"--consent")
                need(result.returncode==0 and json.loads(result.stdout)=={"state":"cancelled"},"installed cancel")
                need(relay.status(ref)["state"]=="cancelled" and direct.discover()==[],"terminal via both routes")
                print("INSTALLED_CORE_NGINX_OIDC_N1_MANAGED_MTLS_EXACT_CANCEL=PASS",flush=True)
        finally:
            proc.terminate();out,err=proc.communicate(timeout=20)
            need(proc.returncode==0,"Core clean shutdown")
        self.assert_closed()
        with closing(sqlite3.connect(self.db)) as db:
            need(db.execute("PRAGMA user_version").fetchone()==(10,),"schema")
            need(db.execute("SELECT count(*) FROM attempts").fetchone()==(1,),"attempt count")
            need(db.execute("SELECT count(*) FROM channel_devices").fetchone()==(1,),"device count")
            for table in ("media_locations","artifact_publications"):
                need(db.execute("SELECT count(*) FROM "+table).fetchone()==(0,),"media transfer")
        need(all(not list(p.iterdir()) for p in roots.values()),"unexpected media bytes")
        need(sha(root/"authority"/"authority.json")==ca_hash,"CA changed")
        print("H310A_JOINT=PASS; CORE_TEARDOWN=PASS; AV_RENDERS=0; PUBLIC_DIALS=0",flush=True)

if __name__=="__main__":
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted","runner only")
    need(os.geteuid()!=0 and {name for _,name in socket.if_nameindex()}=={"lo"},"private network")
    need(sys.flags.isolated and sys.flags.dont_write_bytecode,"isolated interpreter")
    case=Joint("test_installed_private_recipe")
    result=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([case]))
    need(result.wasSuccessful(),"joint gate failed")
