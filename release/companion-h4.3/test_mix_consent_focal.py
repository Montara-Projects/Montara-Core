"""Only native local MIX consent/diagnostic after the accredited media state.
Real Chrome postMessage/DOM; isolated synthetic RPC boundary; no pairing,
Core, credentials, worker, media or audiovisual execution.
"""
import base64, hashlib, json, os, ssl, subprocess, sys, tempfile, threading, time
from pathlib import Path
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from unittest.mock import patch
from playwright.sync_api import sync_playwright,expect
ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/x) for x in ("src","experiments/companion_h3_2","experiments/companion_h3_3","experiments/companion_h4_2","experiments/av_h4_2")]
from composition import local_assets
H41=ROOT/"release/companion-h4.1";H42=ROOT/"experiments/companion_h4_2"
def check(ok,label):
    if not ok:raise AssertionError(label)
def main():
    with tempfile.TemporaryDirectory() as d:
        tmp=Path(d)
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",str(tmp/"key.pem"),"-out",str(tmp/"cert.pem"),"-days","1","-subj","/CN=127.0.0.1"],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        class Owner(BaseHTTPRequestHandler):
            def log_message(self,*a):pass
            def do_GET(self):
                raw=b"<!doctype html><title>Fixture owner</title><p>Owner</p>"
                self.send_response(200);self.send_header("Content-Type","text/html");self.send_header("Content-Length",str(len(raw)));self.end_headers();self.wfile.write(raw)
            def do_POST(self):raise AssertionError("unexpected network mutation")
        owner=ThreadingHTTPServer(("127.0.0.1",0),Owner)
        origin=f"https://127.0.0.1:{owner.server_port}"
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(tmp/"cert.pem",tmp/"key.pem")
        owner.socket=tls.wrap_socket(owner.socket,server_side=True)
        ot=threading.Thread(target=owner.serve_forever,daemon=True);ot.start()
        with patch("sys.platform","win32"):
            assets,digest=local_assets(H41,H42,origin,native_platform="win32",source_labels=("a.mp4","b.mp4","a.wav","b.wav"))
        lab,_=local_assets(H41,H42,"https://montara.test")
        raw,ctype=assets["/"];prefix,tail=raw.split(b"<script>");script,suffix=tail.split(b"</script>")
        check(base64.b64encode(hashlib.sha256(script).digest()).decode()==digest,"native CSP")
        check(b'askMix:b=>localMixConsent.ask(b)' in script and b'id="mix-local-consent"' in prefix,"native wiring")
        check(b'askMix:async()=>window.confirm' in lab["/"][0] and b'id="mix-local-consent"' not in lab["/"][0],"legacy opt-in")
        # Only bypass boot and seed the accredited media boundary. The exact
        # derived integrated constructor is reached through actual consent click.
        check(script.endswith(b"boot();\n\n") or script.rstrip().endswith(b"boot();"),"exact boot seam")
        at=script.rfind(b"boot();")
        script=script[:at]+script[at+len(b"boot();"):]
        digest=base64.b64encode(hashlib.sha256(script).digest()).decode()
        raw=prefix+b"<script>"+script+b"</script>"+suffix
        class Local(BaseHTTPRequestHandler):
            def log_message(self,*a):pass
            def do_GET(self):
                if self.path!="/":self.send_error(404);return
                self.send_response(200);self.send_header("Content-Type",ctype);self.send_header("Content-Length",str(len(raw)))
                self.send_header("Content-Security-Policy","default-src 'none'; script-src 'sha256-"+digest+"'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; media-src blob:")
                self.end_headers();self.wfile.write(raw)
            def do_POST(self):raise AssertionError("unexpected network mutation")
        local=ThreadingHTTPServer(("127.0.0.1",0),Local)
        lt=threading.Thread(target=local.serve_forever,daemon=True);lt.start()
        base=f"http://127.0.0.1:{local.server_port}"
        scope={"owner":"00000000-0000-4000-8000-000000000001","project":"00000000-0000-4000-8000-000000000002","device":"00000000-0000-4000-8000-000000000003","origin":origin,"environment":"h43-physical"}
        choice={"scope":scope,"mix_revision_id":"00000000-0000-4000-8000-000000000004","mix_plan_sha256":"a"*64}
        envelope={"v":1,"channel":"b"*64,"type":"prepare-mix","body":choice}
        with sync_playwright() as pw:
            browser=pw.chromium.launch(executable_path=os.environ["CHROME"],headless=True,args=["--no-sandbox","--disable-background-networking"])
            try:
                for mode in ("approved","denied","expired","remote-stop","rpc-error","bad-scope","legacy-modal-denied"):
                    ctx=browser.new_context(ignore_https_errors=True)
                    try:
                        page=ctx.new_page();page.goto(base+"/")
                        with page.expect_popup() as pop:
                            page.evaluate("(o)=>{popup=window.open(o+'/','_blank');}",origin)
                        stage=pop.value;stage.wait_for_load_state("domcontentloaded")
                        page.evaluate("""({scope,originValue,mode})=>{
                            origin=originValue;channel="b".repeat(64);phase="consent";pending={scope};
                            window.calls=[];window.output=[];
                            rpc=async(type,body)=>{
                                calls.push({type,body});
                                if(type==="prepare-av")return message("media",{scope,representations:[]});
                                if(type==="prepare-mix"){
                                    if(mode==="rpc-error")throw Error("fixture");
                                    const {local_consent,...correlation}=body;
                                    return message("mix-ready",correlation);
                                }
                                throw Error("unexpected RPC");
                            };
                            $("av").hidden=false;$("consent").disabled=false;
                        }""",{"scope":scope,"originValue":origin,"mode":mode})
                        page.bring_to_front();page.locator("#consent").click()
                        expect(page.locator("#status")).to_contain_text("Cuatro originales registrados")
                        check(page.evaluate("integrated.phase==='media' && localPlayer.closed"),"media boundary")
                        if mode=="legacy-modal-denied":
                            # Force the old consent result, as if a modal were
                            # refused/suppressed. No claim about physical Chrome.
                            page.evaluate("integrated.askMix=async()=>false")
                        stage.bring_to_front()
                        if mode=="bad-scope":
                            bad=json.loads(json.dumps(envelope));bad["body"]["scope"]["device"]="00000000-0000-4000-8000-000000000005"
                            stage.evaluate("([p,o])=>window.opener.postMessage(p,o)",[bad,base])
                            expect(page.locator("#status")).to_contain_text("MIX_REQUEST")
                        else:
                            # Foreign source must be ignored, even with exact
                            # envelope and origin. Use real postMessage from self.
                            page.evaluate("(p)=>window.postMessage(p,location.origin)",envelope)
                            page.wait_for_timeout(150)
                            check(page.evaluate("integrated.phase==='media' && calls.length===1"),"foreign rejected")
                            stage.evaluate("([p,o])=>window.opener.postMessage(p,o)",[envelope,base])
                            if mode=="legacy-modal-denied":
                                expect(page.locator("#status")).to_contain_text("MIX_CONSENT")
                            else:
                                expect(page.locator("#mix-local-consent")).to_be_visible(timeout=5000)
                                check(page.evaluate("calls.length===1 && integrated.phase==='mix-preparing'"),"no prepare before explicit consent")
                                # Programmatic click cannot authorize, even in
                                # foreground with a valid pending choice.
                                page.bring_to_front()
                                page.evaluate("$('mix-local-approve').click()")
                                page.wait_for_timeout(100)
                                check(page.evaluate("calls.length===1 && !!localMixConsent.pending"),"synthetic click denied")
                                if mode=="approved" or mode=="rpc-error":
                                    page.locator("#mix-local-approve").click()
                                    if mode=="approved":
                                        expect(page.locator("#mix-local-consent")).to_be_hidden()
                                        check(page.evaluate("integrated.phase==='mix-ready' && calls.length===2 && calls[1].type==='prepare-mix' && calls[1].body.local_consent===true"),"one authorized RPC")
                                        check(page.evaluate("JSON.stringify(calls[1].body.scope)===JSON.stringify(integrated.scope)"),"scope")
                                    else:expect(page.locator("#status")).to_contain_text("MIX_PREPARE_RPC")
                                elif mode=="denied":
                                    page.locator("#mix-local-deny").click()
                                    expect(page.locator("#status")).to_contain_text("MIX_CONSENT")
                                elif mode=="expired":
                                    page.evaluate("localMixConsent.pending.until=performance.now()-1")
                                    page.locator("#mix-local-approve").click()
                                    expect(page.locator("#status")).to_contain_text("MIX_CONSENT")
                                else:
                                    stage.evaluate("([p,o])=>window.opener.postMessage(p,o)",[{"v":1,"channel":"b"*64,"type":"stop","body":{"reason":"STOP"}},base])
                                    expect(page.locator("#mix-local-consent")).to_be_hidden()
                                    expect(page.locator("#status")).to_contain_text("STOP")
                        if mode not in ("approved","rpc-error"):
                            check(page.evaluate("calls.length===1 && integrated.phase==='stop'"),"no effect after denial")
                        if mode!="approved":
                            expect(page.locator("#mix-local-consent")).to_be_hidden()
                        print("H43_MIX_"+mode.upper().replace("-","_")+"=PASS",flush=True)
                    finally:ctx.close()
            finally:browser.close()
        local.shutdown();local.server_close();owner.shutdown();owner.server_close();lt.join(5);ot.join(5)
    print("H43_MIX_CONSENT_FOCAL=PASS RPC_SIMULATED=1 PAIRING=0 DSP=0 AV=0 WAN=0",flush=True)
if __name__=="__main__":main()
