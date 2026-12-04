"""H3.12 delta gate: exact Core source, real API/RPC, no product install or AV."""
from contextlib import ExitStack,closing
import base64,hashlib,json,os
from pathlib import Path
import secrets,socket,sqlite3,ssl,stat,subprocess,sys,tempfile,threading,time
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

source=Path(sys.argv[1]).resolve();testdir=Path(__file__).resolve().parent
sys.path[:0]=[str(source/p) for p in ("src","qa/h312-automation","experiments/remote_h39_pilot",
 "experiments/remote_h39_credentials","experiments/companion_h3_3","experiments/companion_h3_2","tests")]
import bridge as b
import credentials as creds
import lifecycle as life
import client
from local import file_identity
from lab import server_fixture,SERVICE
from persistent_issuer import PersistentIssuer
from test_core_start import Startup,TestIdP,write,port
from montara_core.adapters.oidc import OIDCProvider
from montara_core.api.authenticated import create_authenticated_server
from montara_core.application.identity import AuthenticationService
from montara_core.bootstrap.config import Config
from montara_core.bootstrap.core import build_core
from montara_core.bootstrap.channel import create_remote_channel_server,RemoteLimits
from montara_core.domain.execution import EngineCandidate,ENGINE_VERSION,ENGINE_REVISION,stage_semantics
from montara_core.adapters import zucker_engine

def need(ok,msg):
    if not ok:raise AssertionError(msg)

def priv(p):
    p.mkdir(mode=0o700);return p

def put(p,raw):
    with p.open("xb") as f:f.write(raw)
    p.chmod(0o600);return p

def verify(p):
    s=p.lstat()
    need(p.resolve()==p and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==(0o700 if p.is_dir() else 0o600),"fixture custody")
    return p

def serve(stack,server):
    stack.enter_context(server)
    t=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.03});t.start()
    def close():
        server.shutdown();t.join(5);need(not t.is_alive(),"listener teardown")
    stack.callback(close)
    return server

def emit(name,data):
    print(name+"="+json.dumps(data,sort_keys=True,separators=(",",":")),flush=True)

def main(root):
    with ExitStack() as stack:
        idp=TestIdP(priv(root/"idp"));stack.callback(idp.close)
        secret=write(root/"secret",idp.secret);settings=idp.settings(secret)
        issuer=PersistentIssuer.initialize(root/"authority",now=int(time.time()))
        trust=priv(root/"trust")
        ca=write(trust/"client-ca.pem",issuer.ca_pem)
        server_ca,cert,key=server_fixture(root/"server",int(time.time()))
        (trust/"server-ca.pem").write_bytes(server_ca.read_bytes());(trust/"server-ca.pem").chmod(0o600)
        cfg=Config(sqlite_path=root/"core.db",oidc=settings)
        core=build_core(cfg,enable_companion=True,enable_channel=True,enable_lifecycle=True,
            pairing_environment=b.ENV,certificate_issuer=issuer)
        auth=AuthenticationService(core.identity,OIDCProvider(settings,idp.secret,ssl_context=idp.context),
            admitted={(settings.issuer,"owner-a")})
        browser=serve(stack,create_authenticated_server(0,settings.public_origin,core,auth))
        remote=serve(stack,create_remote_channel_server(core,cert,key,ca,service_name=SERVICE,
            limits=RemoteLimits(dispatch_wait=1)))
        # Setup only: equivalent H3.11 owner/project and already-revoked historical
        # device in a disposable DB, no physical historical control repeated.
        h=Startup();h.idp=idp;h.browser_port=browser.server_port
        status,cookie,owner,context=h.login("owner-a");need(status==200,"synthetic session")
        h.cookie,h.context=cookie,context
        project=h.browser("POST","/api/projects",{"name":"H3.11 Control WAN","session_context":context},cookie,201)[1]["id"]
        state=priv(root/"state");profiles=priv(root/"profiles")
        service=client.RemoteService(SERVICE,443)
        oldp=creds.CredentialProfile(priv(profiles/"h311-fer"),state,trust/"server-ca.pem",ca,service)
        oldiv=h.post("invite",{"project_id":project,"rotate_device_id":None,"consent":True})
        with life.installation_lock(oldp.state):
            csr=oldp.prepare(oldiv)
            approval=h.post("invite-approve",{**csr,"consent":True})
            oldp.install(approval);oldp.confirm(oldiv,"127.0.0.1",remote.server_port,consent=True)
            _,oldscope=oldp.selected()
        h.post("revoke",{"device_id":oldscope["device"],"consent":True})
        oldhash={str(p.relative_to(profiles/"h311-fer")):b.sha(p) for p in (profiles/"h311-fer").rglob("*") if p.is_file()}
        # Real bridge methods, explicit substitution only of Windows constructor
        # and physical tools (previously accepted), and AV adapter/ffprobe.
        physical=b.Physical.__new__(b.Physical)
        physical.root=root;physical.state=state;physical.profiles=profiles
        physical.folder=profiles/"h312-fer";physical.export=root/"h312-export"
        physical.trust=trust;physical.native=SimpleNamespace(verify_private=verify,make_private=priv)
        physical.creds=creds;physical.life=life;physical.client=client
        physical.service=service;physical.host="127.0.0.1";physical.port=remote.server_port
        physical.endpoint=f"127.0.0.1:{remote.server_port}";physical.origin=settings.public_origin
        physical.close_at=int(time.time())+1800;physical.old=oldscope
        physical.profile=physical.scope=physical.invite=physical.media=physical.avstate=physical.fixture=None
        bank=priv(priv(priv(root/"experiment")/("a"*32))/"originals")
        history={}
        for name,kind in b.FIXTURE:
            p=put(bank/name,("QA_BYTES_NOT_MEDIA_"+name).encode())
            with p.open("rb") as f:
                s=os.fstat(f.fileno());history[p.relative_to(root).as_posix()]={"identity":list(file_identity(f)),
                  "sha256":b.sha(p),"bytes":s.st_size,"mtime_ns":s.st_mtime_ns}
        m=put(bank/"fixture-manifest.json",b'{"synthetic":true}')
        history[m.relative_to(root).as_posix()]={"sha256":b.sha(m)}
        marker=put(state/"continuation-v1.json",b.canonical({"new_candidate":b.OLD_H38,"old_run":"a"*32,"history":history}))
        physical.record={"recovery":{"handoff_sha256":b.sha(marker)}}
        physical.verify_tools=lambda:None
        invocations=[]
        fake_bytes=b"H312 QA synthetic candidate bytes, NOT MP4"
        class FakeAdapter:
            def __init__(self,*args):pass
            def preflight_native(self):pass
            def execute(self,spec,*,stop_requested):
                need(not invocations and not stop_requested(),"duplicate execution or denied lease")
                invocations.append(spec.attempt_id)
                # Model duration only, no audiovisual work or executable.
                time.sleep(2)
                need(not stop_requested(),"lost synthetic authority")
                engine=priv(spec.workspace/"engine")
                p=put(engine/"candidate.mp4",fake_bytes)
                d=b.sha(p)
                manifest={"schema":2,"job_id":spec.job_id,"task_id":spec.task_id,"attempt_id":spec.attempt_id,
                   "generation":spec.generation,"recipe_revision_id":spec.recipe_revision_id,"snapshot_sha256":spec.snapshot_sha256,
                   "candidate":{"sha256":d,"size_bytes":len(fake_bytes),"engine_version":ENGINE_VERSION,"engine_revision":ENGINE_REVISION},
                   "stage_semantics":stage_semantics()}
                put(engine/"candidate-manifest.json",b.canonical(manifest))
                return EngineCandidate(p,d,len(fake_bytes),ENGINE_VERSION,ENGINE_REVISION)
        actual_check=subprocess.check_output
        def probe(args,*a,**kw):
            if Path(args[0])==root/"media/ffprobe.exe":
                need(Path(args[-1]).read_bytes()==fake_bytes,"probe stub wrong input")
                return b.canonical({"streams":[{"codec_type":"video","codec_name":"h264","width":1920,"height":1080,
                    "avg_frame_rate":"30/1","nb_read_frames":"180"},{"codec_type":"audio","codec_name":"aac"}],"format":{"duration":"6"}})
            return actual_check(args,*a,**kw)
        stack.enter_context(patch.object(zucker_engine,"ZuckerEngineAdapter",FakeAdapter))
        stack.enter_context(patch.object(b.subprocess,"check_output",probe))
        key=secrets.token_bytes(32);channel=secrets.token_hex(32)
        ceremony=b.Ceremony(physical,channel);events=[]
        def dispatch(packet):
            try:
                result=ceremony.dispatch(packet)
                events.append(packet["type"])
                print("JOINT_RPC="+packet["type"]+"->"+result["type"],flush=True)
                return result
            except Exception as exc:
                # Synthetic fixture only, do not print packet/key/cert/session/path.
                print("JOINT_RPC_FAILURE="+packet.get("type","?")+":"+type(exc).__name__+":"+str(exc)[:160],flush=True)
                raise
        rpc=b.Rpc(key,channel,dispatch)
        html=(source/"qa/h312-automation/local.html").read_bytes()
        script=(source/"qa/h312-automation/local.js").read_bytes()
        tag=b'<script src="/app.js" defer></script>'
        need(html.count(tag)==1 and b'</script' not in script.lower() and b'\r' not in script,"asset bounds")
        inline=html.replace(tag,b'<script>'+script+b'</script>')
        sh=base64.b64encode(hashlib.sha256(script).digest()).decode("ascii")
        server=serve(stack,b.ExclusiveHTTP(("127.0.0.1",0),b.handler(rpc,{'/':(inline,'text/html; charset=utf-8')},sh)))
        url=f"http://127.0.0.1:{server.server_port}/#{key.hex()}-{channel}"
        # The Node test receives synthetic cookie and capability through stdin,
        # not argv/logs. Cookie stays on owner-origin side in the browser model.
        data={"root":str(root),"source":str(source),"owner_origin":settings.public_origin,
              "core_port":browser.server_port,"local_url":url,"cookie":cookie}
        result=subprocess.run(["node",str(testdir/"h312_joint.mjs")],input=json.dumps(data),text=True,timeout=100)
        need(result.returncode==0,"combined browser/edge contract")
        need(events==["info","ready","invite","certificate","prepare-av","assignment","delivered"],"exact RPC order")
        need(ceremony.phase=="delivered" and not rpc.failed and rpc.seq==7,"handoff")
        need(len(invocations)==1 and physical.scope["device"]!=oldscope["device"] and b.correlated_scope(physical.scope,oldscope,physical.origin),"identity")
        need(oldhash=={str(p.relative_to(profiles/"h311-fer")):b.sha(p) for p in (profiles/"h311-fer").rglob("*") if p.is_file()},"old profile changed")
        need(physical.fixture_info()==physical.fixture,"originals changed")
        with closing(sqlite3.connect(cfg.sqlite_path)) as db:
            need(db.execute("SELECT count(*) FROM channel_devices WHERE revoked=1").fetchone()==(2,),"exact revocations")
            for table,count in (("projects",1),("jobs",1),("attempts",1),("lifecycle_originals",3),("media_locations",0),("artifact_publications",0)):
                need(db.execute("SELECT count(*) FROM "+table).fetchone()==(count,),"cardinality "+table)
            need(db.execute("SELECT count(*) FROM companion_deliveries WHERE receipt IS NOT NULL").fetchone()==(1,),"receipt count")
        need(physical.output.read_bytes()==fake_bytes,"publication changed")
        emit("H312_DELTA_JOINT",{"real_core_api":True,"real_rpc":True,"new_device_same_owner_project":True,
           "historical_revoked_preserved":True,"simulated_executions":1,"av_renders":0,"receipts":1,
           "exact_local_publication":True,"actual_format_probe":False,"public_dials":0,"product_installations":0})
    print("H312_JOINT_TEARDOWN=PASS",flush=True)

if __name__=="__main__":
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted","runner only")
    need(os.geteuid()!=0 and {name for _,name in socket.if_nameindex()}=={"lo"},"isolated namespace")
    need(sys.flags.isolated and sys.flags.dont_write_bytecode,"isolated interpreter")
    with tempfile.TemporaryDirectory(prefix="h312-joint-") as tmp:main(Path(tmp).resolve())
