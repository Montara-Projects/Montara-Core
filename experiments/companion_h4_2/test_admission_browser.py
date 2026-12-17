"""Only the new admission browser boundary, using actual HMAC/owner JS.
Core admission/credentials are modeled; no mTLS, media, render or Brave.
The legacy Windows parser is loaded from its accredited exact commit.
"""
from test_work009_browser import *
from contextlib import contextmanager
from unittest.mock import patch
OLD="18c462d711ea9d9a8c2a870affbd4c4bf66ef76c"

def main():
    owner_id,project_id,device_id,window_id,association_id=[uid() for _ in range(5)]
    ctx="x"*43;project={"id":project_id,"owner_id":owner_id,"name":"Fixture admission"}
    history=[];calls=[];mode=["initial"];flag=[True];mismatch=[False];deny=[False]
    token="a"*43;csr="-----BEGIN CERTIFICATE REQUEST-----\nfixture\n-----END CERTIFICATE REQUEST-----\n"
    cert="-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----\n"
    scope={}
    def plan():
        return {"schema":1,"window_id":window_id,"project_id":project_id,"association_id":association_id,
                "mode":mode[0],"device_id":None if mode[0]=="initial" else device_id}
    def local_projection():
        return {"window_id":uid() if mismatch[0] else window_id,"owner":owner_id,"project":project_id,
                "association_id":association_id,"mode":mode[0],"device_id":plan()["device_id"]}
    class Owner(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def respond(self,status,data,mime):
            self.send_response(status);self.send_header("Content-Type",mime);self.send_header("Content-Length",str(len(data)))
            self.send_header("X-Montara-Session-Context",ctx);self.end_headers();self.wfile.write(data)
        def json(self,row):self.respond(200,json.dumps(row).encode(),"application/json")
        def do_GET(self):
            if self.path=="/h42/":
                raw=(OWNER/"index.html").read_bytes()
                if flag[0]:raw=raw.replace(b"<body>",b'<body data-admission="admission-v1">')
                return self.respond(200,raw,"text/html; charset=utf-8")
            if self.path in ["/h42/"+p for p in ("owner.js","frame-editor.js","mix-levels.js","montara.css")]:
                p=OWNER/self.path.rsplit("/",1)[1]
                return self.respond(200,p.read_bytes(),"text/css" if p.suffix==".css" else "text/javascript")
            if self.path=="/api/me":return self.json({"account_id":owner_id,"session_context":ctx})
            if self.path=="/api/projects":return self.json([project])
            if self.path=="/api/projects/"+project_id+"/recipe":return self.json(None)
            return self.respond(404,b"fixture","text/plain")
        def do_POST(self):
            data=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            assert data.pop("session_context")==ctx
            op=self.path.rsplit("/",1)[1];history.append(op)
            if op=="admission-context":
                assert flag[0] and data=={"project_id":project_id}
                return self.json(plan())
            if op=="invite":
                assert mode[0]=="initial" and data=={"project_id":project_id,"rotate_device_id":None,"consent":True}
                return self.json({"invitation":token,"expires_at":int(time.time())+230,"scope":scope})
            if op=="invite-approve":
                assert data["invitation"]==token and data["csr"]==csr and data["consent"] is True
                return self.json({"certificate":cert,"certificate_sha256":"b"*64,"expires_at":int(time.time())+500,"scope":scope})
            if op=="admission":
                expected={**plan(),"device_id":device_id,"consent":True}
                challenge=data.pop("challenge")
                assert isinstance(challenge,str) and len(challenge)==64 and all(c in "0123456789abcdef" for c in challenge)
                assert data==expected and "admission-context" in history
                assert mode[0]=="existing" or "invite-approve" in history
                if deny[0]:return self.respond(403,b"denied","text/plain")
                return self.json({"schema":1,"status":"pending"})
            raise AssertionError("unexpected mutation")
    with tempfile.TemporaryDirectory() as d:
        folder=Path(d);page=folder/"page";page.mkdir();h41=folder/"h41";h41.mkdir()
        (h41/"bridge.py").write_bytes((REPO/"release/companion-h4.1/bridge.py").read_bytes())
        (page/"local-bundle.js").write_bytes(build_local_bundle(H42))
        (page/"local-page.html").write_bytes((H42/"local-page.html").read_bytes())
        old=folder/"windows";old.mkdir()
        def historical(path):return subprocess.check_output(["git","-C",str(REPO),"cat-file","blob",OLD+":"+path])
        (old/"local-bundle.js").write_bytes(b"\n".join(historical("experiments/companion_h4_2/"+name) for name in
             ("preview-player.js","owner-bridge.js","local-app.js")))
        (old/"local-page.html").write_bytes(historical("experiments/companion_h4_2/local-page.html"))
        accepted=accepted_bridge(h41)
        owner=ThreadingHTTPServer(("127.0.0.1",0),Owner);owner.daemon_threads=True;tls(folder,owner)
        origin="https://localhost:"+str(owner.server_port)
        scope.update(owner=owner_id,project=project_id,device=device_id,origin=origin,environment="h43-physical")
        ot=threading.Thread(target=owner.serve_forever,daemon=True);ot.start()
        class Ceremony:
            def __init__(self,windows):self.channel=secrets.token_hex(32);self.phase="idle";self.song_enabled=False;self.windows=windows
            def dispatch(self,p):
                kind,b=p["type"],p["body"];calls.append(kind)
                def reply(t,v):return accepted.message(self.channel,t,v)
                if kind=="info":
                    self.phase="info";until=int(time.time())+240
                    out={"origin":origin,"destination":"synthetic","mode":mode[0],"link_until":until,"operation_until":until+325,
                         "device_label":"Companion Windows" if self.windows else "Companion Mac"}
                    if not self.windows:out["admission_context"]=local_projection()
                    return reply("info",out)
                if kind=="ready" and self.phase=="info":self.phase="ready";return reply("ready",{})
                if kind=="probe" and self.phase=="ready":
                    assert mode[0]=="initial" and history==["admission-context"]
                    self.phase="armed";return reply("probe-ok",b)
                if kind=="invite" and self.phase=="armed":
                    self.phase="csr";return reply("csr",{"invitation":token,"csr":csr,"csr_sha256":hashlib.sha256(csr.encode()).hexdigest(),"confirmation_sha256":"c"*64})
                if kind=="certificate" and self.phase=="csr":
                    assert history==["admission-context","invite","invite-approve","admission"] and not deny[0]
                    self.phase="active";return reply("active",scope)
                if kind=="resume" and self.phase=="ready":
                    assert history==(["admission-context","admission"] if flag[0] else []) and not deny[0]
                    assert b=={"owner":owner_id,"project":project_id}
                    self.phase="active";return reply("active",scope)
                if kind=="stop":self.phase="stop";return reply("stop",{"reason":"STOP"})
                raise AssertionError("no AV or further effects in admission fixture")
        @contextmanager
        def session(browser,*,windows=False,initial=False,beta=True,wrong=False,denied=False):
            calls.clear();history.clear();mode[0]="initial" if initial else "existing"
            flag[0]=beta;mismatch[0]=wrong;deny[0]=denied
            ceremony=Ceremony(windows);key=secrets.token_bytes(32)
            platform="win32" if windows else "darwin"
            # Select the actual native HTML artifact for each platform in
            # this Linux fixture, without claiming native execution.
            with patch.object(sys,"platform",platform):
                local=loopback_server(accepted,ceremony,h41,old if windows else page,key=key,origin=origin,
                                      native_platform=platform,source_labels=("a.mp4","b.mp4","c.wav","d.wav"))
            with local:
                thread=threading.Thread(target=local.serve_forever,daemon=True);thread.start()
                context=browser.new_context(ignore_https_errors=True)
                lp=context.new_page()
                try:
                    lp.goto("http://127.0.0.1:"+str(local.server_port)+"/#"+key.hex()+"-"+ceremony.channel)
                    lp.locator("#open:enabled").wait_for(timeout=15000)
                    with context.expect_page(timeout=15000) as opened:lp.locator("#open").click(no_wait_after=True)
                    stage=opened.value
                    if not beta and not windows:
                        stage.wait_for_function("fault",timeout=15000)
                        yield stage,lp,ceremony
                        return
                    stage.locator("#choose-project:enabled").wait_for(timeout=15000)
                    lp.wait_for_function("phase==='ready'",timeout=15000)
                    stage.bring_to_front();stage.locator("#choose-project:enabled").click()
                    if wrong:
                        stage.wait_for_function("fault",timeout=15000)
                    else:
                        stage.locator("#link:enabled").wait_for(timeout=15000)
                        stage.bring_to_front();stage.locator("#link:enabled").click()
                        stage.wait_for_function("fault" if denied else "phase==='active'",timeout=15000)
                    yield stage,lp,ceremony
                finally:
                    context.close();local.shutdown();thread.join(5)
        try:
            with sync_playwright() as pw:
                browser=pw.chromium.launch(headless=True)
                try:
                    with session(browser,initial=True) as (s,l,c):
                        assert c.phase=="active" and history==["admission-context","invite","invite-approve","admission"]
                        assert calls==["info","ready","probe","invite","certificate"]
                    with session(browser) as (s,l,c):
                        assert c.phase=="active" and history==["admission-context","admission"] and calls==["info","ready","resume"]
                    with session(browser,windows=True) as (s,l,c):
                        assert c.phase=="active" and history==["admission-context","admission"] and calls==["info","ready","resume"]
                    with session(browser,wrong=True) as (s,l,c):
                        assert history==["admission-context"] and not any(x in calls for x in ("resume","probe","invite","certificate"))
                    with session(browser,denied=True,initial=True) as (s,l,c):
                        assert history==["admission-context","invite","invite-approve","admission"] and "certificate" not in calls
                    with session(browser,windows=True,denied=True) as (s,l,c):
                        assert history==["admission-context","admission"] and "resume" not in calls
                    with session(browser,beta=False) as (s,l,c):
                        assert not history and not any(x in calls for x in ("resume","probe","invite","certificate"))
                    with session(browser,windows=True,beta=False) as (s,l,c):
                        assert c.phase=="active" and not history and calls==["info","ready","resume"]
                finally:browser.close()
            print("H44_ADMISSION_BROWSER=PASS MAC_INITIAL_EXISTING WINDOWS_EXACT_LEGACY_CLIENT WRONG_PROJECTION_DENIED PENDING_BEFORE_CERT_OR_RESUME ACK_DENIED_NO_REPLAY NO_DOWNGRADE LEGACY_UNCHANGED NO_AV NO_REAL_MTLS",flush=True)
        finally:owner.shutdown();owner.server_close();ot.join(5)

if __name__=="__main__":main()
