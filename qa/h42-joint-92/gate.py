"""BRAIN #92 one integrated synthetic journey; no donor gate replay."""
import os,sys,json,hashlib,time,ssl,sqlite3,socket,subprocess,secrets,shutil,threading,traceback,wave
from pathlib import Path
from contextlib import ExitStack,closing
from collections import deque
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlsplit
from fractions import Fraction
from uuid import uuid4

source,root,renderer,engine,v1,mixer=map(lambda x:Path(x).resolve(strict=True),sys.argv[1:])
assert os.geteuid()!=0 and {x[1] for x in socket.if_nameindex()}=={"lo"}
assert sys.version.split()[0]=="3.12.10"
os.umask(0o077)
sys.path[:0]=[str(source/p) for p in ("experiments/companion_h4_2","experiments/av_h4_2","experiments/companion_h3_3","experiments/companion_h3_2","experiments/remote_h39_pilot","experiments/remote_h39_credentials","tests")]
import numpy as np
import soundfile as sf
from playwright.sync_api import sync_playwright, Error as PlaywrightError
from montara_core.bootstrap.core import build_core
from montara_core.bootstrap.config import Config
from montara_core.bootstrap.channel import create_remote_channel_server,RemoteLimits
from montara_core.api.authenticated import create_authenticated_server
from montara_core.application.identity import AuthenticationService
from montara_core.adapters.oidc import OIDCProvider,read_client_secret
from montara_core.domain.execution import snapshot_digest
from montara_core.adapters.pcm_wav import pcm_master_info
import montara_core
from test_oidc_http import TestIdP
from test_companion_channel import make_ca,make_cert
from persistent_issuer import PersistentIssuer
from lab import server_fixture,SERVICE
from client import RemoteService
from composition import (accepted_bridge,local_assets,LabPhysical,IntegratedCeremony,
    loopback_server,FrameAdapter,MixWorker,file_sha,git_blob)
from lifecycle import read,exact_record

assert Path(montara_core.__file__).resolve().is_relative_to(Path(sys.prefix).resolve())
ORIGIN="https://127.0.0.1:18443"
PROFILE=json.loads((root/"tools.json").read_text())
TOOLS={k:Path(v["path"]) for k,v in PROFILE.items()}
for k,p in TOOLS.items():
    assert p.resolve(strict=True)==p and file_sha(p)==PROFILE[k]["sha256"],"tool pin"
FF,FP,GIT,CHROME=(TOOLS[k] for k in ("ffmpeg","ffprobe","git","chrome"))
RATE=48000; N=180
stage="preflight"
def mark(s):print(s,flush=True)
def enter(s):
    global stage
    stage=s;mark("H42_PHASE="+s)
def directory(p):p.mkdir(mode=0o700);return p
def put(p,b):
    if isinstance(b,str):b=b.encode()
    with os.fdopen(os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),"wb") as f:f.write(b)
    return p
def call(args,**kw):return subprocess.check_output([str(x) for x in args],timeout=120,**kw)
def serve(stack,server):
    t=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.1})
    t.start()
    def close():
        server.shutdown();t.join(15);server.server_close();assert not t.is_alive(),"listener still running"
    stack.callback(close)
def rows(db,sql):
    with closing(sqlite3.connect(db.as_uri()+"?mode=ro",uri=True)) as c:return c.execute(sql).fetchall()
def make_video(p,cam):
    w,h=640,360
    raw=bytearray()
    for i in range(N):
        y=np.full((h,w),105,dtype=np.uint8)
        y[30:70,20+i:90+i]=170
        for bit in range(9):y[140:220,40+bit*62:80+bit*62]=220 if (i+cam*256)&(1<<bit) else 32
        raw.extend(y.tobytes());raw.extend(bytes([128])*(w*h//2))
    subprocess.run([str(FF),"-v","error","-nostdin","-n","-f","rawvideo","-pix_fmt","yuv420p","-s","640x360","-r","30","-i","pipe:0","-f","lavfi","-i",f"sine=frequency={443+cam*100}:sample_rate=48000:duration=6","-map","0:v:0","-map","1:a:0","-c:v","libx264","-threads","2","-g","60","-crf","17","-pix_fmt","yuv420p","-c:a","aac","-shortest","-movflags","+faststart",str(p)],input=bytes(raw),check=True,timeout=90)
def stem(p,hz,phase):
    t=np.arange(N*1600)/RATE
    envelope=.10+.07*(1+np.sin(2*np.pi*1.7*t+phase))
    samples=np.rint(32767*envelope*np.sin(2*np.pi*hz*t)).astype("<i2")
    with wave.open(str(p),"wb") as f:
        f.setparams((1,2,RATE,0,"NONE","not compressed"));f.writeframes(samples.tobytes())
def tone(data,hz):
    x=data[RATE*2:RATE*4].mean(axis=1)
    return float(abs(np.dot(x,np.exp(-2j*np.pi*hz*np.arange(len(x))/RATE)))/len(x))
def code(frame):
    return sum(1<<b for b in range(9) if float(frame[160:200,50+b*62:70+b*62].mean())>125)
def verify_mp4(p,master,expected_codes):
    probe=json.loads(call([FP,"-v","error","-show_streams","-of","json",p]))
    v=next(s for s in probe["streams"] if s["codec_type"]=="video")
    a=next(s for s in probe["streams"] if s["codec_type"]=="audio")
    assert v["codec_name"]=="h264" and (v["width"],v["height"])==(1920,1080)
    assert a["codec_name"]=="aac" and a["sample_rate"]=="48000"
    assert Fraction(a["duration_ts"])*Fraction(a["time_base"])==Fraction(N,30)
    assert Fraction(v["start_pts"])*Fraction(v["time_base"])==0 and Fraction(a["start_pts"])*Fraction(a["time_base"])==0
    f=json.loads(call([FP,"-v","error","-select_streams","v:0","-show_frames","-show_entries","frame=best_effort_timestamp","-of","json",p]))["frames"]
    assert len(f)==N and all(Fraction(x["best_effort_timestamp"])*Fraction(v["time_base"])==Fraction(i,30) for i,x in enumerate(f))
    raw=call([FF,"-v","error","-i",p,"-map","0:v:0","-vf","scale=640:360","-pix_fmt","gray","-f","rawvideo","pipe:1"])
    fs=np.frombuffer(raw,dtype=np.uint8).reshape(-1,360,640)
    assert len(fs)==N
    measured=[code(fs[i]) for i in (59,60,61,62,63)]
    assert measured==expected_codes,"decoded source frame mismatch"
    raw=call([FF,"-v","error","-i",p,"-map","0:a:0","-f","f32le","pipe:1"])
    dec=np.frombuffer(raw,dtype="<f4").reshape(-1,2)
    pcm,rate=sf.read(str(master),dtype="float64",always_2d=True)
    assert rate==RATE and len(pcm)==N*1600 and len(dec)>=N*1600
    central=dec[80000:110000,0]
    corr=float(np.corrcoef(central,pcm[80000:110000,0])[0,1])
    assert corr>.98,"AAC master correlation"
    assert tone(dec,181)>20*max(tone(dec,443),tone(dec,543)),"camera audio contamination"
    return dict(frames=N,pts_exact=N,cut_codes=measured,aac_timeline_samples=N*1600,decoded_samples=len(dec),correlation=corr,mp4_sha256=file_sha(p),mp4_bytes=p.stat().st_size)

# QA diagnostics only. Never print raw Playwright errors, URLs, payloads, page
# text, cookies, invitation material, console logs, traces or screenshots.
PHASES=frozenset(("idle info ready armed preparing csr confirming active registering media running result delivered stop opening handshake probing consent waiting linked choose mix-choice mix-preparing mix-assigning mix-running song-choice editing preview-requested preview-active preview-stopping export-preparing assigning complete revoking revoked").split())
LOCAL_CODES=frozenset(("HANDOFF_TIMEOUT WINDOW_CLOSED PROBE_WINDOW PROBE_EXPIRED PROBE_STATE PROBE_LOCK PROFILE_EXISTS INVITE_WINDOW INVITE_INVALID SCOPE_MISMATCH BEGIN_LOCK PROFILE_CREATE PROFILE_PREPARE RPC_PROTOCOL RPC_NETWORK RPC_HTTP RPC_MAC RPC_RESPONSE LOCAL_STATE OWNER_STOP POPUP_UNAVAILABLE UNEXPECTED").split())
OWNER_CODES=frozenset(("SESSION_PRE_PROBE PROBE_SEND PROBE_TIMEOUT PROBE_INVALID PROBE_EXPIRED SESSION_PRE_INVITE INVITE_HTTP_CONTEXT SESSION_POST_INVITE INVITE_RESPONSE INVITE_SEND CSR_TIMEOUT PEER_CLOSED LOCAL_STOP LOCAL_STOP_UNKNOWN UNEXPECTED").split())
SAFE_CODES=LOCAL_CODES|OWNER_CODES|{f"LOCAL_{p.upper()}_{c}" for p in PHASES for c in LOCAL_CODES}
def classify_browser_error(error):
    # Return fixed labels only, never the source text (which can contain URLs).
    msg=str(error).lower()
    for needle,code in (
        ("execution context was destroyed","NAVIGATION_CONTEXT_DESTROYED"),
        ("cannot find context with specified id","NAVIGATION_CONTEXT_MISSING"),
        ("target page, context or browser has been closed","TARGET_CLOSED"),
        ("target closed","TARGET_CLOSED"),
        ("frame was detached","FRAME_DETACHED"),
        ("phase is not defined","PHASE_UNDEFINED"),
        ("busy is not defined","BUSY_UNDEFINED"),
        ("cannot access 'phase' before initialization","PHASE_TDZ"),
        ("referenceerror","JS_REFERENCE_ERROR"),
        ("syntaxerror","JS_SYNTAX_ERROR"),
        ("typeerror","JS_TYPE_ERROR"),
        ("securityerror","JS_SECURITY_ERROR"),
        ("err_cert_","TLS_CERT_ERROR"),
        ("err_connection_refused","CONNECTION_REFUSED"),
        ("err_aborted","NAVIGATION_ABORTED"),
        ("err_blocked","RESOURCE_BLOCKED"),
        ("timeout","TIMEOUT"),
    ):
        if needle in msg:return code
    return "OTHER_ERROR"
class BrowserGateStop(RuntimeError):
    """Fixed diagnostic category, no product mutation or recovery attempt."""
    def __init__(self,code):
        super().__init__(code);self.code=code
def safe_stop_code(text):
    # Existing owner/local STOP UI has fixed code grammar. No free text escapes.
    if not isinstance(text,str):return None
    if text.startswith("STOP ("):
        parts=text[6:].split(").",1)[0].split(" / ")
        if len(parts)==2 and parts[0] in PHASES and parts[1] in LOCAL_CODES:
            return f"LOCAL_{parts[0].upper()}_{parts[1]}"
    elif text.startswith("STOP "):
        code=text[5:].split(".",1)[0]
        if code in SAFE_CODES:return code
    return None

class BrowserDiagnostics:
    """Bounded, passive diagnostics; snapshot before closing context/services."""
    def __init__(self,context,local,local_base):
        self.context=context;self.local=local;self.local_base=local_base
        self.owner=None;self.events=deque(maxlen=32)
    def route(self,url):
        try:
            u=urlsplit(url)
            origin=u.scheme+"://"+u.netloc
            if url=="about:blank":return "blank"
            if origin==self.local_base:
                return {"/":"local_document","/rpc":"local_rpc"}.get(u.path,"local_other")
            if origin==ORIGIN:
                return {"/h42/":"owner_document","/h42/owner.js":"owner_js",
                    "/h42/frame-editor.js":"frame_editor_js","/h42/mix-levels.js":"mix_levels_js",
                    "/h42/montara.css":"owner_css","/api/me":"api_me",
                    "/api/projects":"api_projects","/auth/login":"auth_login",
                    "/auth/callback":"auth_callback"}.get(u.path,"owner_other")
            return "other"
        except (ValueError,TypeError):return "invalid"
    def event(self,*items):self.events.append(items)
    def attach(self,page,role):
        page.on("pageerror",lambda e:self.event(role,"pageerror",classify_browser_error(e)))
        page.on("framenavigated",lambda f:self.event(role,"navigation",self.route(f.url)) if f==page.main_frame else None)
        page.on("close",lambda *_:self.event(role,"closed"))
        page.on("crash",lambda *_:self.event(role,"crash"))
    def popup(self,page):
        # Record the actual child of local, not an arbitrary context page.
        if self.owner is None:self.owner=page;self.attach(page,"owner")
        else:self.event("owner","unexpected_extra_popup")
    def response(self,res):
        route=self.route(res.url)
        if route not in ("other","invalid"):self.event("http",route,int(res.status))
    def request_failed(self,req):
        self.event("request_failed",self.route(req.url),classify_browser_error(req.failure or ""))
    def __enter__(self):
        self.attach(self.local,"local")
        self.local.on("popup",self.popup)
        self.context.on("response",self.response)
        self.context.on("requestfailed",self.request_failed)
        return self
    def snapshot(self,page):
        if page is None:return {"page":"not_created"}
        if page.is_closed():return {"page":"closed"}
        route=self.route(page.url)
        result={"page":route}
        # Never inspect a document outside the two exact expected pages.
        if route not in ("local_document","owner_document"):return result
        try:
            data=page.evaluate("""() => ({
                ready:document.readyState,
                phase:typeof phase==="undefined"?null:phase,
                busy:typeof busy==="undefined"?null:busy,
                opener:!!window.opener,
                status:document.getElementById("status")?.textContent||""
            })""")
            result.update(ready=data["ready"] if data["ready"] in ("loading","interactive","complete") else "unknown",
                phase=data["phase"] if isinstance(data["phase"],str) and data["phase"] in PHASES else "unavailable",
                busy=data["busy"] if type(data["busy"]) is bool else None,
                opener=data["opener"] is True,stop_code=safe_stop_code(data["status"]))
        except PlaywrightError as error:
            result["probe_error"]=classify_browser_error(error)
        return result
    def __exit__(self,kind,error,tb):
        if kind is not None:
            # Do not let a diagnostic failure mask the original exception.
            try:
                record={"stage":stage,"error":classify_browser_error(error),
                    "gate_code":error.code if isinstance(error,BrowserGateStop) else None,
                    "local":self.snapshot(self.local),"owner":self.snapshot(self.owner),
                    "events":list(self.events)}
                mark("H42_BROWSER_DIAGNOSTIC="+json.dumps(record,sort_keys=True))
            except Exception:
                mark("H42_BROWSER_DIAGNOSTIC=UNAVAILABLE")
        return False

def wait(page,expression,timeout=20000,*,expected_url=None):
    until=time.monotonic()+timeout/1000
    state="boot"
    # Guard lexical globals during initial script loading. Never retry a
    # Playwright transport/evaluation error or reissue a click/RPC.
    predicate='() => { if(typeof phase==="undefined"||typeof busy==="undefined")return "boot"; if(phase==="stop")return "stop"; return ('+expression+')?"ready":"wait"; }'
    while time.monotonic()<until:
        if page.is_closed():raise BrowserGateStop("PAGE_CLOSED")
        if expected_url is not None and page.url!=expected_url:
            raise BrowserGateStop("UNEXPECTED_DOCUMENT")
        state=page.evaluate(predicate)
        if state=="ready":return
        if state=="stop":raise BrowserGateStop("PRODUCT_STOP")
        if state not in ("boot","wait"):raise BrowserGateStop("INVALID_WAIT_RESULT")
        page.wait_for_timeout(min(50,max(1,int((until-time.monotonic())*1000))))
    raise BrowserGateStop("BROWSER_GLOBALS_UNAVAILABLE" if state=="boot" else "BROWSER_CONDITION_TIMEOUT")
def owner_phase(page,value,timeout=20000):
    wait(page,"phase==="+json.dumps(value)+"&&!busy",timeout,expected_url=ORIGIN+"/h42/")
def click(page,selector,timeout=20000):page.locator(selector).click(timeout=timeout)
def value(page,name):return page.evaluate("JSON.parse(JSON.stringify("+name+"))")
def source_origin(page,index,start,cam=None):
    if cam is not None:
        page.get_by_label(f"Cámara plano {index}",exact=True).select_option(index=cam)
    page.get_by_label(f"Fotograma de origen plano {index}",exact=True).fill(str(start))
    page.locator("#frameGrid .box").nth(index-1).get_by_role("button",name="Aplicar cámara/origen").click()

class AuditedMix(MixWorker):
    def __init__(self,**kw):super().__init__(**kw);self.executions=[]
    def execute(self,root,worker,paths,record,*,stop_requested):
        assert len(self.executions)<2
        self.executions.append({"started":True})
        mark("H42_MIX_WORKER_STARTED="+str(len(self.executions)))
        manifest=super().execute(root,worker,paths,record,stop_requested=stop_requested)
        self.executions[-1].update(manifest=manifest,path=worker.path/"master.wav")
        mark("H42_MIX_WORKER_COMPLETE="+str(len(self.executions))+" CODEC="+manifest["master"]["codec"])
        return manifest
class AuditedFrame(FrameAdapter):
    def __init__(self,*args,**kw):super().__init__(*args,**kw);self.calls=[]
    def execute(self,spec,*,stop_requested):
        assert not self.calls
        master=next(i for i in spec.inputs if i.representation_id==spec.master_representation_id)
        assert file_sha(master.path)==master.sha256
        self.calls.append(dict(master=master.sha256,snapshot=spec.snapshot_sha256))
        mark("H42_FRAME_ADAPTER_STARTED=1")
        result=super().execute(spec,stop_requested=stop_requested)
        mark("H42_FRAME_ADAPTER_COMPLETE=1")
        return result

def main():
    enter("setup")
    h41=source/"release/companion-h4.1";h42=source/"experiments/companion_h4_2"
    accepted=accepted_bridge(h41)
    local,script_hash=local_assets(h41,h42,ORIGIN)
    html=local["/"][0]
    js=html.split(b"<script>",1)[1].split(b"</script>",1)[0]
    jsfile=put(root/"local-composed.js",js)
    subprocess.run(["node","--check",str(jsfile)],check=True,capture_output=True,timeout=10)
    for name in ("owner.js","frame-editor.js","mix-levels.js"):
        subprocess.run(["node","--check",str(source/"experiments/owner_h4_2"/name)],check=True,capture_output=True,timeout=10)
    worker=source/"experiments/av_h4_2/mix_pcm.py"
    assert git_blob(worker.read_bytes())=="99d32413c947f904584183a5c9bd4d554e2a110d"
    adapter=AuditedFrame(renderer,engine,FF,FP,module_blobs={"zucker_engine":"69a9763191bea81f29de35e50384e59d053e5b97","frame_export":"83816757b2b1cec93414ad9ad6ffc8df323206a1","pcm_wav":"ce12e039bc7a984b15017df8bd5af13665202058"},tool_sha256={k:PROFILE[k]["sha256"] for k in ("ffmpeg","ffprobe")})
    mix=AuditedMix(worker=worker,v1=v1,mixer=mixer,ffmpeg=FF,ffprobe=FP,git=GIT,worker_sha256=file_sha(worker),tool_sha256={k:PROFILE[k]["sha256"] for k in ("ffmpeg","ffprobe","git")})
    assert adapter.admit()=="export.stage-frame-v1" and mix.admit()=="mix.pcm.v1"
    originals=directory(root/"originals")
    pa,pb,sa,sb=(originals/n for n in ("camera-a.mp4","camera-b.mp4","stem-a.wav","stem-b.wav"))
    make_video(pa,0);make_video(pb,1);stem(sa,181,0);stem(sb,739,1)
    files=(pa,pb,sa,sb)
    sources=[(p,k,file_sha(p),p.stat().st_size) for p,k in zip(files,("video","video","audio","audio"))]
    for p,k,d,n in sources:assert n<=8*1024**2
    assert sum(x[3] for x in sources[:2])<=12*1024**2
    mark("H42_PINNED_COMPOSITION_AND_FIXTURE=PASS")
    core_dir=directory(root/"core");client_dir=directory(root/"client");trust=directory(root/"trust")
    for p in ("media","work","artifacts"):directory(core_dir/p)
    db=core_dir/"core.db"
    browser_ca=make_ca(core_dir,"browser-ca");browser_cert,browser_key,_=make_cert(core_dir,"browser",browser_ca,server=True)
    now=int(time.time())
    issuer=PersistentIssuer.initialize(core_dir/"authority",now=now)
    client_ca=put(trust/"client-ca.pem",issuer.ca_pem)
    server_ca,server_cert,server_key=server_fixture(core_dir/"server",now)
    put(trust/"server-ca.pem",server_ca.read_bytes())
    with ExitStack() as stack:
        provider=TestIdP(directory(root/"idp"));stack.callback(provider.close)
        provider.origin=ORIGIN;provider.browser_enabled=True
        secret=put(core_dir/"secret",provider.secret)
        settings=provider.settings(secret)
        core=build_core(Config(sqlite_path=db,oidc=settings,media_root=core_dir/"media",workspace_root=core_dir/"work",artifact_root=core_dir/"artifacts"),enable_companion=True,enable_channel=True,pairing_environment="h42-lab",enable_lifecycle=True,certificate_issuer=issuer,enable_frame_recipes=True,enable_mix=True)
        assert rows(db,"PRAGMA user_version")==[(12,)]
        auth=AuthenticationService(core.identity,OIDCProvider(settings,read_client_secret(secret),ssl_context=provider.context),admitted={(settings.issuer,"owner-a")})
        remote=create_remote_channel_server(core,server_cert,server_key,client_ca,service_name=SERVICE,service_port=443,bind_host="127.0.0.1",port=0,limits=RemoteLimits(dispatch_wait=1))
        serve(stack,remote)
        browser_server=create_authenticated_server(18443,ORIGIN,core,auth)
        base=browser_server.RequestHandlerClass
        assetroot=source/"experiments/owner_h4_2"
        paths={"/h42/":("index.html","text/html"),"/h42/montara.css":("montara.css","text/css"),"/h42/mix-levels.js":("mix-levels.js","application/javascript"),"/h42/frame-editor.js":("frame-editor.js","application/javascript"),"/h42/owner.js":("owner.js","application/javascript")}
        assets={route:((assetroot/f).read_bytes(),mime) for route,(f,mime) in paths.items()}
        class OwnerHandler(base):
            def do_GET(self):
                if self.path not in assets:return super().do_GET()
                if self.headers.get_all("Host")!=[urlsplit(ORIGIN).netloc]:self.send_error(403);return
                data,mime=assets[self.path]
                self.send_response(200);self.send_header("Content-Type",mime+"; charset=utf-8");self.send_header("Content-Length",str(len(data)))
                self.send_header("Cache-Control","no-store");self.send_header("X-Content-Type-Options","nosniff")
                self.send_header("Referrer-Policy","no-referrer");self.send_header("X-Frame-Options","DENY")
                self.send_header("Content-Security-Policy","default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
                BaseHTTPRequestHandler.end_headers(self);self.wfile.write(data)
        browser_server.RequestHandlerClass=OwnerHandler
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(browser_cert,browser_key)
        browser_server.socket=tls.wrap_socket(browser_server.socket,server_side=True)
        serve(stack,browser_server)
        nss=Path(os.environ["HOME"])/".pki/nssdb";nss.mkdir(mode=0o700,parents=True)
        subprocess.run(["certutil","-N","--empty-password","-d","sql:"+str(nss)],check=True,capture_output=True,timeout=10)
        for label,cert in (("h42-browser",browser_ca[2]),("h42-idp",root/"idp/test-ca.pem")):
            subprocess.run(["certutil","-A","-d","sql:"+str(nss),"-n",label,"-t","C,,","-i",str(cert)],check=True,capture_output=True,timeout=10)
        enter("oidc_browser")
        pw=stack.enter_context(sync_playwright())
        if True:
            context=pw.chromium.launch_persistent_context(str(root/"chrome-profile"),executable_path=str(CHROME),headless=True,ignore_https_errors=False,args=["--no-proxy-server","--disable-background-networking","--disable-component-update","--disable-sync","--no-first-run"])
            stack.callback(context.close)
            requests=[]
            context.on("request",lambda req:requests.append((req.url.split("#",1)[0],req.method)))
            context.add_cookies([{"name":"fixture-subject","value":"owner-a","url":provider.issuer,"secure":True}])
            login=context.pages[0] if context.pages else context.new_page()
            login.goto(ORIGIN+"/auth/login",timeout=20000)
            login.wait_for_url(ORIGIN+"/api/me",timeout=20000)
            me=login.evaluate("JSON.parse(document.body.innerText)")
            assert provider.exchanges==1 and isinstance(me["account_id"],str)
            mark("H42_REAL_OIDC_HTTPS=PASS")
            key=secrets.token_bytes(32);channel=secrets.token_hex(32)
            p=LabPhysical(accepted,root=client_dir,origin=ORIGIN,approved_owner=me["account_id"],trust=trust,service=RemoteService(SERVICE),port=remote.server_port,close_at=int(time.time())+1800,lab_only=True)
            ceremony=IntegratedCeremony(accepted,accepted.Ceremony(p,channel),sources=sources,frame_adapter=adapter,mix_worker=mix)
            loop=loopback_server(accepted,ceremony,h41,h42,key=key,origin=ORIGIN)
            loop.timeout=.2
            stopped=threading.Event()
            def looprun():
                deadline=time.monotonic()+180
                while not stopped.is_set() and ceremony.phase not in ("stop","delivered") and not ceremony.waiting_stop(deadline):
                    loop.handle_request()
            lt=threading.Thread(target=looprun);lt.start()
            def closeloop():
                stopped.set();lt.join(30);loop.server_close();assert not lt.is_alive(),"local server still running"
            stack.callback(closeloop)
            local=context.new_page()
            dialogs=[]
            def dialog(d):
                # Only expected explicit consent dialogs; never accept an arbitrary alert.
                if d.type=="confirm" and d.message.startswith(("Autorizar esta previa local","Autorizar esta revisión de mezcla local","Autorizar el montaje local")):
                    dialogs.append(d.message);d.accept()
                else:d.dismiss()
            local.on("dialog",dialog)
            local_base="http://127.0.0.1:"+str(loop.server_port)
            diagnostics=stack.enter_context(BrowserDiagnostics(context,local,local_base))
            enter("pair_and_consent")
            local.goto(local_base+"/#"+key.hex()+"-"+channel,timeout=20000)
            wait(local,'phase==="info"')
            assert local.url==local_base+"/","local fragment not retired"
            mark("H42_LOCAL_DOCUMENT_READY=PASS")
            # One click; capture the popup from the actual local opener.
            with local.expect_popup(timeout=20000) as ev:click(local,"#open")
            owner=ev.value
            if diagnostics.owner is not owner or owner.opener() is not local:
                raise BrowserGateStop("OWNER_POPUP_MISMATCH")
            # DOMContentLoaded alone may describe about:blank. Require the exact
            # committed HTTPS document before reading the owner's lexical phase.
            owner.wait_for_url(ORIGIN+"/h42/",wait_until="domcontentloaded",timeout=20000)
            if owner.url!=ORIGIN+"/h42/" or not owner.evaluate("!!window.opener&&!window.opener.closed"):
                raise BrowserGateStop("OWNER_DOCUMENT_OR_OPENER_MISMATCH")
            mark("H42_OWNER_DOCUMENT_AND_OPENER=PASS")
            owner_phase(owner,"choose")
            mark("H42_OWNER_PREFLIGHT_CHOOSE=PASS")
            click(owner,"#choose-project");owner_phase(owner,"ready")
            click(owner,"#link");owner_phase(owner,"active",30000)
            assert p.scope["owner"]==me["account_id"] and p.scope["environment"]=="h42-lab"
            click(owner,"#mount");wait(local,'phase==="consent"')
            click(local,"#consent");owner_phase(owner,"mix-choice")
            assert rows(db,"SELECT count(*) FROM lifecycle_originals")==[(4,)]
            mark("H42_REAL_MTLS_FOUR_ORIGINALS=PASS")
            enter("mix_r1")
            click(owner,"#useMix");owner_phase(owner,"song-choice",240000)
            m1=value(owner,"mixRevision");assert m1["revision"]==1 and len(mix.executions)==1
            click(owner,"#continueCameras");owner_phase(owner,"editing")
            owner.get_by_label("Mover corte 1",exact=True).press("ArrowRight")
            assert value(owner,"draft")[1]["song_start_frame"]==61
            owner.get_by_label("Fotograma de división plano 2",exact=True).fill("62")
            owner.locator("#frameGrid .box").nth(1).get_by_role("button",name="Dividir").click()
            source_origin(owner,1,5);source_origin(owner,2,62);source_origin(owner,3,62,cam=0)
            click(owner,"#save");wait(owner,'saved&&saved.revision===1&&!dirty&&!busy')
            r1=value(owner,"saved");click(owner,"#reopen");owner_phase(owner,"editing");assert value(owner,"saved")==r1
            mark("H42_R1_MIX_AND_RECIPE_REOPEN=PASS")
            enter("mix_r2")
            click(owner,"#changeMix");owner_phase(owner,"mix-choice")
            owner.locator("#mix-fader-0").press("ArrowLeft");owner.locator("#mix-fader-0").press("ArrowLeft");owner.locator("#mix-fader-0").press("ArrowLeft")
            owner.locator("#mix-mute-1").check()
            click(owner,"#useMix");owner_phase(owner,"song-choice",240000)
            m2=value(owner,"mixRevision")
            assert m2["revision"]==2 and m2["parent_id"]==m1["id"] and m2["binding"]["sha256"]!=m1["binding"]["sha256"] and len(mix.executions)==2
            assert sorted((t["fader_db"],t["mute"]) for t in m2["plan"]["tracks"])==[(-3,False),(0,True)]
            click(owner,"#continueCameras");owner_phase(owner,"editing");assert value(owner,"draft")==r1["shots"]
            source_origin(owner,3,61)
            click(owner,"#save");wait(owner,'saved&&saved.revision===2&&!dirty&&!busy')
            r2=value(owner,"saved");click(owner,"#reopen");owner_phase(owner,"editing");assert value(owner,"saved")==r2
            assert r2["parent_id"]==r1["id"] and r2["master_representation_id"]==m2["binding"]["representation_id"]
            orig=value(owner,"originals")
            expected=[(orig[0]["representation_id"],0,5,61),(orig[1]["representation_id"],61,62,1),(orig[0]["representation_id"],62,61,118)]
            assert [(s["representation_id"],s["song_start_frame"],s["source_start_frame"],s["frame_count"]) for s in r2["shots"]]==expected
            for n,m in enumerate((m1,m2)):
                assert file_sha(mix.executions[n]["path"])==m["binding"]["sha256"]
            data1,rate1=sf.read(str(mix.executions[0]["path"]),dtype="float64",always_2d=True)
            data2,rate2=sf.read(str(mix.executions[1]["path"]),dtype="float64",always_2d=True)
            assert rate1==rate2==RATE and data1.shape==data2.shape==(N*1600,2)
            a1,b1,a2,b2=tone(data1,181),tone(data1,739),tone(data2,181),tone(data2,739)
            assert min(a1,b1,a2)>1e-4 and b2/a2<.1*b1/a1,"mix control not audible"
            mark("H42_R2_CONTROLS_CUTS_REOPEN=PASS")
            # One material new cross-revision negative; no render and no new job.
            enter("stale_master_negative")
            neg=owner.evaluate("""async ({r1,r2})=>{const res=await fetch('/api/companion/save-frame-recipe',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({session_context:session.session_context,project_id:project.id,expected_revision:r2.id,master:r1.master_representation_id,shots:r2.shots,consent:true})});return res.status}""",{"r1":r1,"r2":r2})
            assert neg in (400,403,409),"old derived master accepted for new revision"
            old=owner.evaluate("""async id=>await (await fetch('/api/recipes/'+id,{cache:'no-store'})).json()""",r1["id"])
            assert old==r1
            mark("H42_OLD_MASTER_NEW_REVISION_DENIED_HISTORY_READABLE=PASS")
            enter("preview_r2")
            click(owner,"#preview");owner_phase(owner,"preview-active",25000)
            wait(local,'localPlayer&&localPlayer.ready&&localPlayer.audio.readyState>=2&&localPlayer.video.readyState>=2')
            ps=ceremony.slice.preview
            snap=value(local,"localPlayer.snapshot")
            assert snap["recipe_revision_id"]==r2["id"] and snap["master_representation_id"]==m2["binding"]["representation_id"]
            assert snapshot_digest(snap)==ps._active["authority"]["snapshot_sha256"]
            master_id=m2["binding"]["representation_id"]
            assert hashlib.sha256(ps._active["blobs"][master_id]).hexdigest()==m2["binding"]["sha256"]
            assert local.evaluate("localPlayer.urls.size===localPlayer.snapshot.inputs.length&&localPlayer.audio.src.startsWith('blob:')&&localPlayer.video.src.startsWith('blob:')")
            for frame,rid,sfidx in ((61,orig[1]["representation_id"],62),(62,orig[0]["representation_id"],61)):
                local.locator("#preview-seek").evaluate("(el,n)=>{el.value=String(n);el.dispatchEvent(new Event('change',{bubbles:true}));}",frame)
                wait(local,"!localPlayer.mediaBusy&&localPlayer.current==="+json.dumps(rid)+"&&Math.abs(localPlayer.audio.currentTime-"+str(frame/30)+")<.005&&Math.abs(localPlayer.video.currentTime-"+str(sfidx/30)+")<.005")
            click(local,"#preview-play");wait(local,"localPlayer.playing&&localPlayer.audio.currentTime>2.1",6000)
            click(local,"#preview-pause");assert local.evaluate("localPlayer.audio.paused")
            click(owner,"#preview-stop");owner_phase(owner,"editing")
            assert ps.closed and ps.last_authorized and ps.last_authorized["snapshot"]==snap
            assert local.evaluate("localPlayer.closed&&localPlayer.urls.size===0&&!localPlayer.audio.getAttribute('src')&&!localPlayer.video.getAttribute('src')")
            mark("H42_REAL_BROWSER_PREVIEW_DECODE_PLAY_SEEK_CLOSE=PASS CODEC="+pcm_master_info(mix.executions[1]["path"])["codec"])
            enter("export_r2")
            click(owner,"#renderFrames");owner_phase(owner,"complete",300000)
            assert len(adapter.calls)==1 and adapter.calls[0]=={"master":m2["binding"]["sha256"],"snapshot":snapshot_digest(snap)}
            state=ceremony.slice.frame.state
            attempts=list(state.attempts.path.glob("*.json"));assert len(attempts)==1
            rec=exact_record(state,attempts[0].stem)
            assert rec["envelope"]["snapshot"]==snap and rec["envelope"]["sources"]==ps.last_authorized["sources"]
            outputs=list(p.export.glob("*.mp4"));assert len(outputs)==1
            enter("av_oracle")
            evidence=verify_mp4(outputs[0],mix.executions[1]["path"],[64,65,318,61,62])
            assert all(file_sha(path)==digest and path.stat().st_size==size for path,kind,digest,size in sources)
            assert file_sha(mix.executions[0]["path"])==m1["binding"]["sha256"] and file_sha(mix.executions[1]["path"])==m2["binding"]["sha256"]
            # Exact durable receipt count and same-attempt independent read, not another render.
            assert rows(db,"SELECT count(*) FROM companion_deliveries WHERE receipt IS NOT NULL")==[(3,)]
            peer=ceremony.slice.frame.client
            receipt=peer.read_receipt(rec["ref"],peer.issue_receipt(rec["ref"],rec["request_id"]))
            assert receipt==peer.read_receipt(rec["ref"],peer.issue_receipt(rec["ref"],rec["request_id"]))
            assert receipt["snapshot_sha256"]==snapshot_digest(snap) and receipt["sha256"]==evidence["mp4_sha256"]
            assert rows(db,"SELECT state,count(*) FROM attempts GROUP BY state")==[("succeeded",3)]
            assert rows(db,"SELECT count(*) FROM lifecycle_originals")==[(4,)]
            assert rows(db,"SELECT count(*) FROM media_locations")==[(0,)]
            assert all(read(state.reservations,f.stem+".released")=={"reason":"published"} for f in state.reservations.path.glob("*.json"))
            enter("revoke_teardown")
            click(owner,"#revoke");owner_phase(owner,"revoked")
            assert rows(db,"SELECT count(*) FROM channel_credentials WHERE revoked=0")==[(0,)]
            assert rows(db,"SELECT count(*) FROM companion_grants WHERE revoked=0")==[(0,)]
            assert all(u.startswith((ORIGIN+"/",provider.issuer+"/",local_base+"/","blob:"+local_base+"/")) for u,m in requests)
            assert all(not any((core_dir/n).iterdir()) for n in ("media","work","artifacts"))
            assert len(dialogs)==4 # MIX1/MIX2/preview/export
            evidence.update(master_sha256=m2["binding"]["sha256"],master_codec=pcm_master_info(mix.executions[1]["path"])["codec"],mute_ratio_before=b1/a1,mute_ratio_after=b2/a2,mixes=2,exports=1,receipts=3,originals_intact=True)
            mark("H42_INTEGRATED_RESULT="+json.dumps(evidence,sort_keys=True))
    mark("H42_JOINT_TEARDOWN=PASS")
    mark("H42_INTEGRATED_GATE=PASS MIX_EXECUTIONS=2 EXPORTS=1 LEGACY_REPEATS=0")

if __name__=="__main__":
    try:main()
    except BaseException as e:
        category=e.code if isinstance(e,BrowserGateStop) else classify_browser_error(e) if isinstance(e,PlaywrightError) else "NON_BROWSER_ERROR"
        print("H42_GATE_STOP phase="+stage+" error="+type(e).__name__+" category="+category,flush=True)
        for f in traceback.extract_tb(e.__traceback__):
            print("TRACE="+Path(f.filename).name+":"+str(f.lineno)+":"+f.name,flush=True)
        raise SystemExit(1) from None
