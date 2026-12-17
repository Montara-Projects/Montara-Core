"""Chromium/real loopback HMAC and ordinary bundle, exact existing UI path.
Only remote Core and local effects modeled. No real pairing or DSP.
"""
from test_work009_browser import *
from contextlib import contextmanager
def main():
    owner_id,project_id,device_id,mix_id,recipe_id=map(lambda _:uid(),range(5))
    ctx="x"*43;project={"id":project_id,"owner_id":owner_id,"name":"Proyecto existente"}
    rows=[{"kind":kind,"representation_id":uid(),"revision":1,"sha256":str(i+1)*64,"size_bytes":10+i}
          for i,kind in enumerate(("video","video","audio","audio"))]
    master={"representation_id":uid(),"mix_revision_id":mix_id,"mix_plan_sha256":"a"*64,"sha256":"e"*64,"size_bytes":100}
    tracks=[{**{k:r[k] for k in ("representation_id","sha256","size_bytes")},"role":role,"offset_samples":0,"fader_db":0,"mute":False}
            for r,role in zip(rows[2:],("bass","keys"))]
    history={"id":mix_id,"project_id":project_id,"revision":1,"parent_id":None,"device_id":device_id,
             "plan":{"mix_revision_id":mix_id,"sample_rate":48000,"song_start_sample":0,"sample_count":288000,"tracks":tracks},
             "mix_plan_sha256":"a"*64,"binding":master}
    # A later unbound MIX must not replace the exact master used by recipe.
    newer=uid()
    later={**history,"id":newer,"revision":2,"parent_id":mix_id,"binding":None,
           "mix_plan_sha256":"c"*64,"plan":{**history["plan"],"mix_revision_id":newer}}
    current=[later]
    recipe={"id":recipe_id,"project_id":project_id,"revision":1,"parent_id":None,"schema":2,
            "master_representation_id":master["representation_id"],
            "shots":[{"representation_id":rows[0]["representation_id"],"song_start_frame":0,"source_start_frame":0,"frame_count":61},
                     {"representation_id":rows[1]["representation_id"],"song_start_frame":61,"source_start_frame":61,"frame_count":119}],
            "profile":{"width":1920,"height":1080,"fps":30,"video_codec":"h264","audio_codec":"aac","container":"mp4"}}
    ref={"job_id":uid(),"task_id":uid(),"id":uid(),"generation":1}
    calls=[];mutations=[];records=[];assigned=[None]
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
                return self.respond(200,(OWNER/self.path.rsplit("/",1)[1]).read_bytes(),"text/javascript")
            if self.path=="/api/me":return self.json({"account_id":owner_id,"session_context":ctx})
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
            if op=="save-mix-recipe":
                assert data["expected_revision"]==newer and data["device_id"]==device_id
                ident=uid()
                current[0]={**history,"id":ident,"revision":3,"parent_id":newer,"binding":None,
                            "mix_plan_sha256":"b"*64,"plan":{**history["plan"],"mix_revision_id":ident,
                            "tracks":[{**t,**{k:r[k] for k in ("sha256","size_bytes")}} for t in data["tracks"]
                                      for r in rows if r["representation_id"]==t["representation_id"]]}}
                return self.json(current[0])
            if op=="create-mix-job":
                assert len(records)==1 and records[0]["step"]=="intent" and records[0]["request_id"]==data["key"]
                return self.json({"id":ref["job_id"],"project_id":project_id,"state":"queued","generation":0,
                                  "result":None,"attempt_id":None,"task_id":ref["task_id"]})
            if op=="claim":
                assert records[-1]["step"]=="job" and records[-1]["value"]==ref["job_id"]
                return self.json(ref)
            if op=="assign":
                assert records[-1]["step"]=="ref" and records[-1]["value"]==ref and data["ref"]==ref
                assigned[0]={"ref":ref,"request_id":data["request_id"],"state":"running","journal":False}
                # Mutation happened; owner lost successful ACK. Do not retry.
                self.close_connection=True
                return
            return self.respond(403,b"denied","text/plain")
    with tempfile.TemporaryDirectory() as d:
        folder=Path(d);page=folder/"page";page.mkdir();h41=folder/"h41";h41.mkdir()
        (h41/"bridge.py").write_bytes(subprocess.check_output(["git","-C",str(REPO),"cat-file","blob","HEAD:release/companion-h4.1/bridge.py"]))
        (page/"local-bundle.js").write_bytes(build_local_bundle(H42))
        (page/"local-page.html").write_bytes((H42/"local-page.html").read_bytes())
        accepted=accepted_bridge(h41)
        owner=ThreadingHTTPServer(("127.0.0.1",0),Owner);owner.daemon_threads=True;tls(folder,owner)
        origin="https://localhost:"+str(owner.server_port)
        scope={"owner":owner_id,"project":project_id,"device":device_id,"origin":origin,"environment":"h43-physical"}
        ot=threading.Thread(target=owner.serve_forever,daemon=True);ot.start()
        class Ceremony:
            def __init__(self):self.channel=secrets.token_hex(32);self.phase="idle";self.song_enabled=False
            def dispatch(self,p):
                kind,b=p["type"],p["body"];calls.append(kind)
                def reply(t,v):return accepted.message(self.channel,t,v)
                if kind=="info":
                    self.phase="info";return reply("info",{"origin":origin,"destination":"synthetic","device_label":"Companion Windows","mode":"existing","link_until":int(time.time())+240})
                if kind=="ready" and self.phase=="info":self.phase="ready";return reply("ready",{})
                if kind=="resume" and self.phase=="ready":
                    assert b=={"owner":owner_id,"project":project_id};self.phase="active";return reply("active",scope)
                if kind=="prepare-av" and self.phase=="active":
                    assert b=={"scope":scope};self.phase="media";return reply("media",{"scope":scope,"representations":rows,"recovery":assigned[0]})
                if kind=="restore-master" and self.phase=="media":
                    assert b=={"scope":scope,"representation_id":master["representation_id"]}
                    return reply("mix-restored",{"scope":scope,"mix_revision_id":mix_id,"mix_plan_sha256":"a"*64,"binding":master})
                if kind=="prepare-mix" and self.phase=="media":
                    assert b.pop("local_consent") is True
                    assert b=={"scope":scope,"mix_revision_id":current[0]["id"],"mix_plan_sha256":"b"*64}
                    self.phase="mix-ready";return reply("mix-ready",b)
                if kind=="prepare-export" and self.phase=="media":
                    assert b.pop("local_consent") is True
                    assert b["scope"]==scope and b["recipe_revision_id"]==recipe_id
                    self.phase="export-ready";return reply("export-ready",b)
                if kind=="work-record" and self.phase in ("mix-ready","export-ready"):
                    records.append(b);return reply("work-recorded",b)
                raise AssertionError("fixture permits no pairing/execution")
        @contextmanager
        def session(context):
            ceremony=Ceremony();key=secrets.token_bytes(32)
            with loopback_server(accepted,ceremony,h41,page,key=key,origin=origin,native_platform=sys.platform,
                                 source_labels=("a.mp4","b.mp4","c.wav","d.wav")) as local:
                thread=threading.Thread(target=local.serve_forever,daemon=True);thread.start()
                local_page=context.new_page()
                try:
                    local_page.goto("http://127.0.0.1:"+str(local.server_port)+"/#"+key.hex()+"-"+ceremony.channel)
                    local_page.locator("#open:enabled").wait_for(timeout=15000)
                    with context.expect_page(timeout=15000) as opened:local_page.locator("#open").click(no_wait_after=True)
                    stage=opened.value
                    stage.locator("#choose-project:enabled").click(timeout=15000)
                    stage.locator("#link:enabled").click(timeout=15000)
                    stage.locator("#mount:enabled").click(timeout=15000)
                    local_page.bring_to_front();local_page.locator("#consent:enabled").click(timeout=15000)
                    yield local_page,stage
                    stage.close()
                finally:
                    local_page.close();local.shutdown();thread.join(5)
        def open_and_close_preview(local_page,stage):
            # Model only the player/AV effects: exercise real owner request,
            # exact snapshot, native consent, bridge and correlated stop.
            local_page.evaluate("""() => {
                localPlayer.open=async function(request,consent){
                    if(!consent||!this.closed||!this.alive())throw Error("fixture preview consent");
                    this.choice={scope:request.scope,recipe_revision_id:request.recipe_revision_id,
                                 snapshot_sha256:request.snapshot_sha256};
                    this.snapshot=request.snapshot;this.closed=false;this.frames=180;
                    this.signal("preview-ready");
                };
                localPlayer.stop=async function(){this.closed=true;return true;};
            }""")
            stage.locator("#preview:enabled").click(timeout=15000)
            local_page.bring_to_front();local_page.locator("#mix-local-approve:enabled").click(timeout=15000)
            stage.locator("#preview-stop:enabled").wait_for(timeout=15000)
            snapshot=local_page.evaluate("localPlayer.snapshot")
            assert snapshot["recipe_revision_id"]==recipe_id
            assert snapshot["master_representation_id"]==master["representation_id"] and snapshot["shots"]==recipe["shots"]
            stage.locator("#preview-stop:enabled").click(timeout=15000)
            stage.locator("#preview:enabled").wait_for(timeout=15000)
            assert stage.evaluate("closedPreview.recipe_revision_id")==recipe_id
        try:
            with sync_playwright() as pw:
                browser=pw.chromium.launch(headless=True);context=browser.new_context(ignore_https_errors=True)
                # A current master becomes historical only after prepare-export
                # (while the user is deciding on local consent). No intent/create.
                current[0]=history
                with session(context) as (local_page,stage):
                    stage.locator("#continueCameras:enabled").click(timeout=15000)
                    open_and_close_preview(local_page,stage)
                    stage.locator("#renderFrames:enabled").click(timeout=15000)
                    local_page.bring_to_front();local_page.locator("#mix-local-approve:enabled").wait_for(timeout=15000)
                    current[0]=later
                    local_page.locator("#mix-local-approve:enabled").click(timeout=15000)
                    stage.get_by_text("STOP MASTER_NOT_CURRENT",exact=False).wait_for(timeout=15000)
                    assert stage.evaluate("!workAuthorized && requestId===null && saved.id") == recipe_id
                    assert stage.evaluate("draft")==recipe["shots"] and not mutations and not records
                    assert calls.count("prepare-export")==1 and "work-record" not in calls
                    print("WORK009_MASTER_RACE=PASS STOP_BEFORE_INTENT_CREATE ZERO_MUTATIONS",flush=True)
                calls.clear()
                with session(context) as (local_page,stage):
                    stage.locator("#continueCameras:enabled").click(timeout=15000)
                    stage.locator("#reopen:enabled").click(timeout=15000)
                    stage.get_by_text("Revisión 1 reabierta desde Core.",exact=True).wait_for(timeout=15000)
                    assert stage.evaluate("saved.id")==recipe_id and stage.evaluate("draft[0].frame_count")==61 and stage.evaluate("mixRevision.id")==mix_id and stage.evaluate("mixParent.id")==newer
                    assert mutations==[] and calls==["info","ready","resume","prepare-av","restore-master"]
                    print("WORK009_BROWSER_EXISTING=PASS SAME_DEVICE_FOUR_REFS_HISTORIC_MASTER_RECIPE ZERO_MUTATIONS",flush=True)
                    assert stage.locator("#framesHint").is_visible() and "Máster histórico" in stage.locator("#framesHint").text_content()
                    open_and_close_preview(local_page,stage)
                    assert stage.locator("#renderFrames").is_disabled()
                    stage.locator("#renderFrames").dispatch_event("click")  # bypass UI disabled attribute
                    stage.get_by_role("slider",name="Mover corte 1").press("ArrowRight")
                    assert stage.evaluate("dirty && draft[0].frame_count===62") is True
                    assert stage.locator("#save").is_disabled()
                    stage.locator("#save").dispatch_event("click")
                    stage.wait_for_function("!busy")
                    assert mutations==[] and records==[] and "prepare-export" not in calls
                    assert stage.evaluate("saved.id")==recipe_id
                    stage.locator("#changeMix:enabled").click(timeout=15000)
                    assert stage.evaluate("draft[0].frame_count")==62 and stage.evaluate("mixRevision.id")==mix_id
                    assert not mutations and not records
                    print("WORK009_HISTORIC_MASTER=PASS PREVIEW_ALLOWED SAVE_EXPORT_DENIED ZERO_INTENT CUTS_PRESERVED EXPLICIT_MIX",flush=True)
                    stage.locator("#useMix:enabled").click(timeout=15000)
                    local_page.bring_to_front();local_page.locator("#mix-local-approve:enabled").click(timeout=15000)
                    stage.get_by_text("STOP",exact=False).first.wait_for(timeout=15000)
                    assert assigned[0] and [x["step"] for x in records]==["intent","job","ref"]
                    assert mutations==["save-mix-recipe","create-mix-job","claim","assign"]
                    assert "mix-assignment" not in calls
                with session(context) as (_,stage):
                    stage.locator("#recovery:visible").wait_for(timeout=15000)
                    assert ref["id"] in stage.locator("#recovery").text_content()
                    assert stage.locator("#useMix").is_disabled()
                    assert mutations==["save-mix-recipe","create-mix-job","claim","assign"]
                    assert "mix-assignment" not in calls
                    print("WORK009_BROWSER_ASSIGN_ACK_LOST=PASS SAME_REF_REOPEN STOP NO_SECOND_JOB",flush=True)
                browser.close()
        finally:owner.shutdown();owner.server_close();ot.join(5)
if __name__=="__main__":main()
