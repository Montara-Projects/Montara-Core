"""New focal local browser playback (not HQ render or owner/physical gate).
Two tiny synthetic source clips, existing HMAC RPC, actual browser decoding.
No internet, no real data, no mTLS proof (peer fixture only).
"""
import base64
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time
from unittest.mock import patch
from playwright.sync_api import sync_playwright
import client as c
from test_local_delta import Lab,Wire,accepted,ROOT
from preview import PreviewSession,preview_handler
from slice import FrameSlice
from frame_session import FrameSession

class MediaLab(Lab):
    def register(self,n,kind,name,data=None):
        if kind!="video":return super().register(n,kind,name,data)
        path=self.originals/name
        color="red" if n==10 else "blue"
        subprocess.run(["ffmpeg","-v","error","-nostdin","-f","lavfi","-i",
            f"color={color}:s=64x64:r=30:d=3","-c:v","libx264","-pix_fmt","yuv420p",
            "-movflags","+faststart",str(path)],check=True,timeout=20)
        return self.register_path(n,kind,path)

def wait(page,expression,timeout=20000):
    # Test-only CDP polling; strict CSP remains unchanged.
    deadline=time.monotonic()+timeout/1000
    while time.monotonic()<deadline:
        if page.evaluate(expression):return
        time.sleep(.05)
    raise AssertionError("browser condition not reached: "+expression)

def main():
    with tempfile.TemporaryDirectory() as td:
        lab=MediaLab(td);wire=Wire(lab)
        with patch.object(c.TLSMetadataTransport,"_exchange",lambda peer,op,payload,**kw:wire.exchange(op,payload,**kw)):
            preview=PreviewSession(lab.state,lab.peer(),lab.media)
            frame=FrameSession(lab.state,lab.peer(True),lab.media,admit_adapter=lambda:None,
                               execute=lambda *_a,**_k:None,preview_closed=lambda:preview.closed)
            key=b"q"*32;channel="a"*64
            dispatch=FrameSlice(channel,frame,preview,export_consent=lambda:False)
            rpc=accepted.Rpc(key,channel,dispatch.dispatch)
            original=(ROOT/"release/companion-h4.1/local.js").read_text()
            prefix=original[:original.index("function send(")]
            player=(Path(__file__).parent/"preview-player.js").read_text()
            boot=r"""
(async()=>{
 const parts=location.hash.slice(1).split("-");
 history.replaceState(null,"",location.pathname);
 channel=parts[1];
 key=await crypto.subtle.importKey("raw",Uint8Array.from(parts[0].match(/../g),v=>parseInt(v,16)),
    {name:"HMAC",hash:"SHA-256"},false,["sign"]);
 const request=REQUEST;
 const reports=[];
 const local=new LocalPreview({rpc,audio:document.querySelector("audio"),video:document.querySelector("video"),
    alive:()=>true,report:(kind,body)=>{reports.push({kind,body});}});
 window.qa={local,reports};
 document.getElementById("approve").onclick=()=>local.open(request,true).catch(()=>{window.qa.failed=true;});
 document.getElementById("play").onclick=()=>local.play().catch(()=>{window.qa.failed=true;});
 document.getElementById("pause").onclick=()=>local.pause();
 document.getElementById("stop").onclick=async()=>{window.qa.close=await local.stop();};
})().catch(()=>{window.qa={failed:true};});
"""
            script=prefix+"\n"+player+"\n"+boot.replace("REQUEST",json.dumps(lab.preview_request(),separators=(",",":")))
            raw=script.encode();assert b"</script" not in raw.lower()
            html=b'<!doctype html><meta charset="utf-8"><button id="approve">Local preview</button><button id="play">Play</button><button id="pause">Pause</button><button id="stop">Stop</button><video muted preload="auto"></video><audio preload="auto"></audio><script>'+raw+b'</script>'
            h=base64.b64encode(hashlib.sha256(raw).digest()).decode()
            server=accepted.ExclusiveHTTP(("127.0.0.1",0),preview_handler(accepted.handler(rpc,{"/":(html,"text/html; charset=utf-8")},h)))
            thread=threading.Thread(target=server.serve_forever);thread.start()
            base="http://127.0.0.1:"+str(server.server_port)
            try:
                chrome=shutil.which("google-chrome") or shutil.which("chromium")
                with sync_playwright() as pw:
                    browser=pw.chromium.launch(**({"executable_path":chrome} if chrome else {}))
                    context=browser.new_context()
                    page=context.new_page()
                    requests=[]
                    page.on("request",lambda req:requests.append(req.url))
                    page.goto(base+"/#"+key.hex()+"-"+channel)
                    wait(page,"window.qa && window.qa.local")
                    assert page.evaluate("location.hash")=="" 
                    page.locator("#approve").click()
                    wait(page,"window.qa.failed || window.qa.reports.some(r=>r.kind==='preview-ready')",timeout=20000)
                    assert not page.evaluate("Boolean(window.qa.failed)")
                    ready=page.evaluate("window.qa.reports.find(r=>r.kind==='preview-ready').body")
                    assert ready==lab.choice
                    assert page.evaluate("document.querySelector('audio').readyState>=2 && document.querySelector('video').readyState>=2")
                    assert page.evaluate("document.querySelector('audio').src.startsWith('blob:') && document.querySelector('video').src.startsWith('blob:')")
                    page.evaluate("window.qa.local.seekFrame(61)")
                    assert page.evaluate("window.qa.local.current")==lab.b
                    times=page.evaluate("[document.querySelector('audio').currentTime,document.querySelector('video').currentTime]")
                    assert abs(times[0]-61/30)<.005 and abs(times[1]-9/30)<.005,times
                    page.evaluate("window.qa.local.seekFrame(0)")
                    page.locator("#play").click()
                    wait(page,"window.qa.failed || document.querySelector('audio').currentTime>.15",timeout=6000)
                    assert not page.evaluate("Boolean(window.qa.failed)")
                    page.locator("#pause").click()
                    assert page.evaluate("document.querySelector('audio').paused")
                    page.locator("#stop").click()
                    wait(page,"window.qa.close===true")
                    assert preview.closed
                    assert page.evaluate("window.qa.local.urls.size===0 && !document.querySelector('audio').getAttribute('src') && !document.querySelector('video').getAttribute('src')")
                    reports=page.evaluate("window.qa.reports")
                    for report in reports:
                        assert set(report["body"])<=set(lab.choice)|{"frame","state"}
                        assert {k:report["body"][k] for k in lab.choice}==lab.choice
                    assert all(url.startswith(base+"/") or url.startswith("blob:"+base+"/") for url in requests),requests
                    context.close();browser.close()
                assert all(op=="hello" and c.FRAME_CAPABILITY not in payload["capabilities"] for op,payload in wire.calls)
                assert not list(lab.state.attempts.path.iterdir())
                print("H42_PREVIEW_BROWSER_DECODE_PLAY_SEEK61_LOCAL_BLOBS_CLOSE=PASS; SYNTHETIC_SOURCE_CLIPS=2; MONTAGE_RENDERS=0; MTLS_STUB")
            finally:
                server.shutdown();thread.join();server.server_close()
if __name__=="__main__":main()
