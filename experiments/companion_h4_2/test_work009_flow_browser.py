"""V2 existing browser: real owner, built local bundle, HMAC, player open/close.
Only remote Core, source custody/open admission and media decode are modeled.
No DSP, FFmpeg, real pairing, physical installation, WAN or actual MP4.
"""
from test_work009_browser import *
from contextlib import contextmanager
from preview import PreviewSession
BASE="d31c955df128c49a5afff6dbb280eddd3030a536"
def historical(path):
    return subprocess.check_output(["git","-C",str(REPO),"cat-file","blob",BASE+":"+path])
def main(brave_path=None):
    owner_id,project_id,device_id,mix_id,recipe_id=map(lambda _:uid(),range(5))
    ctx="x"*43;project={"id":project_id,"owner_id":owner_id,"name":"Proyecto existente"}
    raw=[bytes([i+1])*(10+i) for i in range(4)]
    rows=[{"kind":kind,"representation_id":uid(),"revision":1,"sha256":hashlib.sha256(raw[i]).hexdigest(),"size_bytes":len(raw[i])}
          for i,kind in enumerate(("video","video","audio","audio"))]
    master_raw=b"M"*100
    master={"representation_id":uid(),"mix_revision_id":mix_id,"mix_plan_sha256":"a"*64,"sha256":hashlib.sha256(master_raw).hexdigest(),"size_bytes":len(master_raw)}
    blobs={r["representation_id"]:v for r,v in zip(rows,raw)}
    blobs[master["representation_id"]]=master_raw
    tracks=[{**{k:r[k] for k in ("representation_id","sha256","size_bytes")},"role":role,"offset_samples":0,"fader_db":0,"mute":False}
            for r,role in zip(rows[2:],("bass","keys"))]
    history={"id":mix_id,"project_id":project_id,"revision":1,"parent_id":None,"device_id":device_id,
             "plan":{"mix_revision_id":mix_id,"sample_rate":48000,"song_start_sample":0,"sample_count":288000,"tracks":tracks},
             "mix_plan_sha256":"a"*64,"binding":master}
    # A later unbound MIX must not replace the exact master used by recipe.
    newer=uid()
    later={**history,"id":newer,"revision":2,"parent_id":mix_id,"binding":None,
           "mix_plan_sha256":"c"*64,"plan":{**history["plan"],"mix_revision_id":newer}}
    current=[history]
    recipe={"id":recipe_id,"project_id":project_id,"revision":1,"parent_id":None,"schema":2,
            "master_representation_id":master["representation_id"],
            "shots":[{"representation_id":rows[0]["representation_id"],"song_start_frame":0,"source_start_frame":0,"frame_count":61},
                     {"representation_id":rows[1]["representation_id"],"song_start_frame":61,"source_start_frame":61,"frame_count":119}],
            "profile":{"width":1920,"height":1080,"fps":30,"video_codec":"h264","audio_codec":"aac","container":"mp4"}}
    ref={"job_id":uid(),"task_id":uid(),"id":uid(),"generation":1}
    calls=[];mutations=[];records=[];assigned=[None]
    legacy_owner=[False];fail_me=[False];lose_close=[False];clock=[0.0]
    original_owner=historical("experiments/owner_h4_3/owner.js")
    class Owner(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def respond(self,status,data,mime):
            self.send_response(status);self.send_header("Content-Type",mime);self.send_header("Content-Length",str(len(data)))
            self.send_header("X-Montara-Session-Context",ctx);self.end_headers();self.wfile.write(data)
        def json(self,row):self.respond(200,json.dumps(row).encode(),"application/json")
        def do_GET(self):
            if self.path=="/h42/":return self.respond(200,(OWNER/"index.html").read_bytes(),"text/html; charset=utf-8")
            if self.path=="/h42/montara.css":return self.respond(200,(OWNER/"montara.css").read_bytes(),"text/css")
            if self.path in ["/h42/"+p for p in ("owner.js","frame-editor.js","mix-levels.js")]:
                name=self.path.rsplit("/",1)[1]
                return self.respond(200,original_owner if legacy_owner[0] and name=="owner.js" else (OWNER/name).read_bytes(),"text/javascript")
            if self.path=="/api/me":
                if fail_me[0]:return self.respond(401,b"denied","text/plain")
                return self.json({"account_id":owner_id,"session_context":ctx})
            if self.path=="/api/projects":return self.json([project])
            if self.path in ("/api/projects/"+project_id+"/recipe","/api/recipes/"+recipe_id):return self.json(recipe)
            return self.respond(404,b"fixture","text/plain")
        def do_POST(self):
            data=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            assert data.pop("session_context")==ctx
            if self.path=="/api/companion/get-mix-recipe":
                assert data["project_id"]==project_id
                assert data["mix_revision_id"] in (None,current[0]["id"],mix_id)
                return self.json(history if data["mix_revision_id"]==mix_id else current[0])
            op=self.path.rsplit("/",1)[1];mutations.append(op)
            if op=="create-job":
                assert len(records)==1 and records[0]["step"]=="intent" and records[0]["request_id"]==data["key"]
                assert data["recipe_id"]==recipe_id
                return self.json({"id":ref["job_id"],"project_id":project_id,"state":"queued","generation":0,
                                  "result":None,"attempt_id":None,"task_id":ref["task_id"]})
            if op=="claim":
                assert records[-1]["step"]=="job" and records[-1]["value"]==ref["job_id"]
                return self.json(ref)
            if op=="assign":
                assert records[-1]["step"]=="ref" and records[-1]["value"]==ref and data["ref"]==ref
                assert data["device_id"]==device_id
                assigned[0]={"ref":ref,"request_id":data["request_id"],"state":"running","journal":False}
                return self.json({"assigned":True})
            return self.respond(403,b"denied","text/plain")
    with tempfile.TemporaryDirectory() as d:
        folder=Path(d);page=folder/"page";page.mkdir();h41=folder/"h41";h41.mkdir()
        (h41/"bridge.py").write_bytes(subprocess.check_output(["git","-C",str(REPO),"cat-file","blob","HEAD:release/companion-h4.1/bridge.py"]))
        (page/"local-bundle.js").write_bytes(build_local_bundle(H42))
        (page/"local-page.html").write_bytes((H42/"local-page.html").read_bytes())
        old_page=folder/"old-page";old_page.mkdir()
        (old_page/"local-bundle.js").write_bytes(b"\n".join(historical("experiments/companion_h4_2/"+name) for name in
            ("preview-player.js","owner-bridge.js","local-app.js")))
        (old_page/"local-page.html").write_bytes(historical("experiments/companion_h4_2/local-page.html"))
        accepted=accepted_bridge(h41)
        owner=ThreadingHTTPServer(("127.0.0.1",0),Owner);owner.daemon_threads=True;tls(folder,owner)
        origin="https://localhost:"+str(owner.server_port)
        scope={"owner":owner_id,"project":project_id,"device":device_id,"origin":origin,"environment":"h43-physical"}
        ot=threading.Thread(target=owner.serve_forever,daemon=True);ot.start()
        class Ceremony:
            def __init__(self):
                self.channel=secrets.token_hex(32);self.phase="idle";self.song_enabled=False
                self.preview=PreviewSession.__new__(PreviewSession)
                self.preview.clock=lambda:clock[0]
                self.preview.integrated=True;self.preview.last_authorized=None
                self.preview._active=None;self.preview._last_closed=None
                self.preview.authority=lambda request:self.preview._active["authority"]
            def dispatch(self,p):
                kind,b=p["type"],p["body"];calls.append(kind)
                def reply(t,v):return accepted.message(self.channel,t,v)
                if kind=="info":
                    self.phase="info";until=int(time.time())+240
                    return reply("info",{"origin":origin,"destination":"synthetic","device_label":"Companion Mac" if sys.platform=="darwin" else "Companion Windows","mode":"existing","link_until":until,"operation_until":until+325})
                if kind=="ready" and self.phase=="info":self.phase="ready";return reply("ready",{})
                if kind=="resume" and self.phase=="ready":
                    assert b=={"owner":owner_id,"project":project_id};self.phase="active";return reply("active",scope)
                if kind=="prepare-av" and self.phase=="active":
                    assert b=={"scope":scope};self.phase="media";return reply("media",{"scope":scope,"representations":rows,"recovery":assigned[0]})
                if kind=="restore-master" and self.phase=="media":
                    assert b=={"scope":scope,"representation_id":master["representation_id"]}
                    return reply("mix-restored",{"scope":scope,"mix_revision_id":mix_id,"mix_plan_sha256":"a"*64,"binding":master})
                if kind=="preview-open" and self.phase=="media":
                    assert b["consent"] is True and self.preview.closed
                    req=b["request"];snap=req["snapshot"]
                    assert req["scope"]==scope and req["recipe_revision_id"]==recipe_id
                    assert snap["shots"]==recipe["shots"] and snap["master_representation_id"]==master["representation_id"]
                    chosen={x["representation_id"]:blobs[x["representation_id"]] for x in snap["inputs"]}
                    meta=[{**x,"kind":"audio" if x["representation_id"]==master["representation_id"] else "video",
                           "mime":"audio/wav" if x["representation_id"]==master["representation_id"] else "video/mp4"} for x in snap["inputs"]]
                    auth={"scope":scope,"snapshot":snap,"sources":meta}
                    sid=secrets.token_hex(32)
                    self.preview.last_authorized=None
                    self.preview._active={"id":sid,"deadline":clock[0]+90,"checked":clock[0],"blobs":chosen,
                        "offsets":{k:0 for k in chosen},"authority":auth,"request":req}
                    return reply("preview-opened",{"session":sid,"remaining_ms":90000,"sources":meta,"frames":180})
                if kind in ("preview-read","preview-check","preview-close") and self.phase=="media":
                    typ,body=self.preview.dispatch(kind,b)
                    if kind=="preview-close" and lose_close[0]:raise RuntimeError("modeled lost close ACK")
                    return reply(typ,body)
                if kind=="prepare-export" and self.phase=="media":
                    assert b.pop("local_consent") is True
                    assert b["scope"]==scope and b["recipe_revision_id"]==recipe_id
                    assert self.preview.closed and self.preview.last_authorized is not None
                    self.phase="export-ready";return reply("export-ready",b)
                if kind=="work-record" and self.phase=="export-ready":
                    records.append(b);return reply("work-recorded",b)
                if kind=="assignment" and self.phase=="export-ready":
                    assert assigned[0] and b["ref"]==ref and b["request_id"]==assigned[0]["request_id"]
                    assert b["recipe_revision_id"]==recipe_id and b["scope"]==scope
                    self.phase="result"
                    return reply("result",{"scope":scope,"ref":ref,"receipt_sha256":"f"*64,
                        "output_sha256":"e"*64,"output_bytes":100,"status":"succeeded"})
                if kind=="delivered" and self.phase=="result":return reply("delivered",{})
                raise AssertionError("fixture permits no pairing/execution")
        @contextmanager
        def session(browser,*,old_local=False,old_owner=False,handshake_only=False):
            legacy_owner[0]=old_owner;fail_me[0]=False;lose_close[0]=False;clock[0]=0
            context=browser.new_context(ignore_https_errors=True)
            ceremony=Ceremony();key=secrets.token_bytes(32)
            with loopback_server(accepted,ceremony,h41,old_page if old_local else page,key=key,origin=origin,native_platform=sys.platform,
                                 source_labels=("a.mp4","b.mp4","c.wav","d.wav")) as local:
                thread=threading.Thread(target=local.serve_forever,daemon=True);thread.start()
                local_page=context.new_page()
                try:
                    local_page.clock.install()
                    local_page.goto("http://127.0.0.1:"+str(local.server_port)+"/#"+key.hex()+"-"+ceremony.channel)
                    local_page.locator("#open:enabled").wait_for(timeout=15000)
                    with context.expect_page(timeout=15000) as opened:local_page.locator("#open").click(no_wait_after=True)
                    stage=opened.value
                    stage.locator("#choose-project:enabled").wait_for(timeout=15000)
                    local_page.wait_for_function("phase==='ready'")
                    expected=not(old_local or old_owner)
                    assert stage.evaluate("typeof flowV2!=='undefined' && flowV2")==expected
                    assert local_page.evaluate("typeof flowV2!=='undefined' && flowV2")==expected
                    if not handshake_only:
                        stage.locator("#choose-project:enabled").click(timeout=15000)
                        stage.locator("#link:enabled").click(timeout=15000)
                        stage.locator("#mount:enabled").click(timeout=15000)
                        local_page.bring_to_front();local_page.locator("#consent:enabled").click(timeout=15000)
                        stage.locator("#continueCameras:enabled").click(timeout=15000)
                        stage.locator("#preview:enabled").wait_for(timeout=15000)
                        assert stage.evaluate("saved.id")==recipe_id and stage.evaluate("inviteStep===null")
                        # Only media decoding/seek is modeled. Real player open,
                        # hash/chunks, consent, stop, cleanup and wire run.
                        local_page.evaluate("""() => {
                            localPlayer.load=async()=>{};
                            localPlayer.seekFrame=async()=>{};
                            for(const el of [localPlayer.audio,localPlayer.video])
                                Object.defineProperty(el,"duration",{configurable:true,value:6.5});
                        }""")
                    yield local_page,stage,ceremony
                finally:
                    context.close();local.shutdown();thread.join(5)
        def ask(local,stage,kind):
            stage.locator("#preview:enabled" if kind=="preview" else "#renderFrames:enabled").click(timeout=15000)
            local.bring_to_front();local.locator("#mix-local-approve:enabled").wait_for(timeout=15000)
        def approve(local,stage):
            local.locator("#mix-local-approve:enabled").click(timeout=15000)
            stage.locator("#preview-stop:enabled").wait_for(timeout=15000)
            assert local.evaluate("localPlayer.ready&&!localPlayer.closed")
        def close_local(local,stage):
            local.bring_to_front();local.locator("#preview-close:visible").click(timeout=15000)
            stage.locator("#preview:enabled").wait_for(timeout=15000)
            assert local.evaluate("localPlayer.closed&&!localPlayer.ready&&localPlayer.urls.size===0")
        try:
            with sync_playwright() as pw:
                if brave_path is not None:
                    # Focal Brave-only compatibility, no rerun of historical
                    # negotiation matrix or AV. Use the genuine current assets.
                    assert sys.platform=="darwin" and Path(brave_path).is_file()
                    browser=pw.chromium.launch(headless=True,executable_path=brave_path,
                        ignore_default_args=["--disable-popup-blocking"])
                    try:
                        with session(browser) as (local,stage,ceremony):
                            ask(local,stage,"preview");approve(local,stage);close_local(local,stage)
                            assert stage.locator("#renderFrames:enabled").is_visible()
                            assert ceremony.preview.last_authorized is not None
                            assert calls.count("preview-close")==1 and not mutations and not records
                            # No export execution: the already accredited guard
                            # is enough to confirm the qualified close reached Stage.
                            print("MAC_BRAVE_FLOW=PASS REAL_BRAVE CURRENT_INIT_READY USER_POPUP HMAC LOCAL_CONSENT QUALIFIED_CLOSE EXPORT_ENABLED NO_INTENT NO_AV",flush=True)
                    finally:browser.close()
                    return
                browser=pw.chromium.launch(headless=True)
                for ol,oo in [(True,True),(True,False),(False,True),(False,False)]:
                    calls.clear()
                    with session(browser,old_local=ol,old_owner=oo,handshake_only=True):
                        assert calls==["info","ready"] and not mutations
                print("WORK009_FLOW_NEGOTIATION=PASS FOUR_REAL_PARSERS NO_EFFECTS",flush=True)
                calls.clear()
                with session(browser) as (local,stage,ceremony):
                    ask(local,stage,"preview")
                    old_choice=stage.evaluate("flowRequest.choice")
                    local.clock.fast_forward(25000)
                    assert local.locator("#mix-local-approve:enabled").is_visible()
                    assert stage.evaluate("phase==='preview-consent'&&!fault")
                    assert "preview-open" not in calls
                    local.locator("#mix-local-deny:enabled").click()
                    stage.locator("#preview:enabled").wait_for(timeout=15000)
                    assert stage.locator("#renderFrames").is_disabled() and "preview-open" not in calls
                    ask(local,stage,"preview")
                    # An authentic peer's stale approval cannot advance a new serial.
                    local.evaluate("(q)=>send(message('preview-decision-v2',{...q,decision:'approved'}))",old_choice)
                    assert stage.evaluate("phase==='preview-consent'")
                    approve(local,stage)
                    assert local.evaluate("localPlayer.snapshot.shots")==recipe["shots"]
                    closed_choice=stage.evaluate("flowRequest.choice")
                    close_local(local,stage)
                    assert stage.locator("#renderFrames:enabled").is_visible()
                    assert ceremony.preview.last_authorized is not None
                    local.evaluate("(q)=>send(message('preview-stopped-v2',{...q,outcome:'qualified'}))",closed_choice)
                    assert stage.evaluate("phase==='editing'&&!fault")
                    assert calls.count("preview-close")==1
                    # A second preview expires before explicit close; no eligibility.
                    ask(local,stage,"preview");approve(local,stage)
                    clock[0]=90.1
                    local.evaluate("localPlayer.clock=()=>performance.now()+91000")
                    local.evaluate("localPlayer.autoStop('PREVIEW_EXPIRED')")
                    stage.locator("#preview:enabled").wait_for(timeout=15000)
                    assert local.evaluate("localPlayer.closed&&localPlayer.urls.size===0")
                    assert ceremony.preview.last_authorized is None
                    assert stage.locator("#renderFrames").is_disabled()
                    local.evaluate("localPlayer.clock=()=>performance.now()")
                    # New explicit view, not a replay of the expired serial.
                    ask(local,stage,"preview");approve(local,stage);close_local(local,stage)
                    ask(local,stage,"export")
                    local.clock.fast_forward(65000)
                    assert local.locator("#mix-local-approve:enabled").is_visible()
                    assert stage.evaluate("phase==='export-consent'&&!fault")
                    assert "prepare-export" not in calls and not mutations and not records
                    local.locator("#mix-local-deny:enabled").click()
                    stage.locator("#renderFrames:enabled").wait_for(timeout=15000)
                    assert not mutations and not records
                    print("WORK009_FLOW_HUMAN=PASS PREVIEW25S EXPORT65S CANCEL_ZERO_RPC STALE_IGNORED EXPIRY_NO_EXPORT",flush=True)
                    ask(local,stage,"export")
                    local.locator("#mix-local-approve:enabled").click()
                    stage.wait_for_function("phase==='complete'",timeout=15000)
                    assert mutations==["create-job","claim","assign"]
                    assert [x["step"] for x in records]==["intent","job","ref"]
                    assert calls.count("assignment")==1 and calls.count("prepare-export")==1
                    assert stage.evaluate("saved.id")==recipe_id and stage.evaluate("draft")==recipe["shots"]
                    print("WORK009_FLOW_INTEGRATED=PASS LOCAL_CLOSE EXACT_RECIPE ONE_MODELED_EXPORT DURABLE_ORDER DSP=0",flush=True)
                assigned[0]=None;calls.clear();mutations.clear();records.clear()
                with session(browser) as (local,stage,ceremony):
                    ask(local,stage,"preview");approve(local,stage)
                    fail_me[0]=True
                    # Stage alternative still sends cleanup BEFORE any GET.
                    stage.locator("#preview-stop:enabled").click()
                    stage.get_by_text("STOP PREVIEW_STOP_SESSION_POST",exact=False).wait_for(timeout=15000)
                    assert local.evaluate("localPlayer.closed&&localPlayer.urls.size===0")
                    assert calls.count("preview-close")==1 and not mutations and not records
                    assert stage.locator("#renderFrames").is_disabled()
                calls.clear()
                with session(browser) as (local,stage,ceremony):
                    ask(local,stage,"preview");approve(local,stage)
                    lose_close[0]=True
                    local.bring_to_front();local.locator("#preview-close:visible").click()
                    stage.get_by_text("STOP PREVIEW_CLOSE_UNCERTAIN",exact=False).wait_for(timeout=15000)
                    assert calls.count("preview-close")==1 and not mutations and not records
                    assert stage.locator("#renderFrames").is_disabled()
                calls.clear()
                with session(browser) as (local,stage,ceremony):
                    ask(local,stage,"preview");approve(local,stage)
                    # Model an indefinitely lost response without starting a
                    # second native request. Actual player clears media first.
                    local.evaluate("""() => {
                        const rpc=localPlayer.rpc;
                        localPlayer.rpc=(kind,body)=>kind==="preview-close"?new Promise(()=>{}):rpc(kind,body);
                    }""")
                    # A timer-driven close must be bounded too, even if its
                    # native close response never settles. Do not await it.
                    local.evaluate("() => { void localPlayer.autoStop('PREVIEW_EXPIRED'); }")
                    local.clock.fast_forward(21000)
                    stage.get_by_text("STOP PREVIEW_CLOSE_UNCERTAIN",exact=False).wait_for(timeout=15000)
                    assert local.evaluate("localPlayer.closed&&localPlayer.urls.size===0")
                    assert not mutations and not records
                calls.clear()
                with session(browser) as (local,stage,ceremony):
                    ask(local,stage,"preview")
                    stage.close()
                    local.clock.fast_forward(2000)
                    local.wait_for_function("phase==='stop'",timeout=15000)
                    assert "preview-open" not in calls and not mutations
                calls.clear()
                with session(browser) as (local,stage,ceremony):
                    ask(local,stage,"preview")
                    local.clock.fast_forward(600000)
                    stage.wait_for_function("fault",timeout=15000)
                    assert "preview-open" not in calls and not mutations and not records
                calls.clear()
                with session(browser) as (local,stage,ceremony):
                    ask(local,stage,"preview")
                    q=stage.evaluate("flowRequest.choice")
                    q["scope"]["device"]=uid()
                    local.evaluate("(q)=>send(message('preview-decision-v2',{...q,decision:'approved'}))",q)
                    stage.get_by_text("STOP FLOW_PROTOCOL",exact=False).wait_for(timeout=15000)
                    assert "preview-open" not in calls and not mutations
                calls.clear()
                with session(browser) as (local,stage,ceremony):
                    ask(local,stage,"preview");approve(local,stage);close_local(local,stage)
                    ask(local,stage,"export")
                    current[0]=later
                    local.locator("#mix-local-approve:enabled").click()
                    stage.get_by_text("STOP MASTER_NOT_CURRENT",exact=False).wait_for(timeout=15000)
                    assert calls.count("prepare-export")==1 and not mutations and not records
                    assert stage.evaluate("saved.id")==recipe_id and stage.evaluate("draft")==recipe["shots"]
                current[0]=history
                print("WORK009_FLOW_NEGATIVE=PASS SESSION_POST_CLOSE ACK_LOST CLOSE_TIMEOUT PEER_LOST CUTOFF WRONG_SCOPE HISTORIC_RACE NO_REPLAY NO_INTENT",flush=True)
                browser.close()
        finally:owner.shutdown();owner.server_close();ot.join(5)
if __name__=="__main__":
    if len(sys.argv)==3 and sys.argv[1]=="--brave-focal":main(sys.argv[2])
    elif len(sys.argv)==1:main()
    else:raise SystemExit("unsupported test invocation")
