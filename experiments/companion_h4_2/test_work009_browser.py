"""Focal ordinary installed-page artifact, real Chromium, no pairing/AV.
Only owner HTTP and local RPC effects are modeled, not a physical installation.
"""
import base64
import datetime
import hashlib
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from uuid import uuid4
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from playwright.sync_api import sync_playwright

REPO=Path(__file__).resolve().parents[2]
H42=REPO/"experiments/companion_h4_2"
OWNER=REPO/"experiments/owner_h4_3"
for folder in ("companion_h3_2","companion_h3_3","companion_h4_2","av_h4_2"):
    sys.path.insert(0,str(REPO/"experiments"/folder))
from local_page import build_local_bundle
from composition import accepted_bridge,loopback_server

def uid():return str(uuid4())
def tls(folder,server):
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"localhost")])
    now=datetime.datetime.now(datetime.timezone.utc)
    cert=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(
        x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=1)).not_valid_after(
        now+datetime.timedelta(minutes=10)).add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]),critical=False).sign(key,hashes.SHA256())
    c=folder/"cert.pem";k=folder/"key.pem"
    c.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(c,k);server.socket=ctx.wrap_socket(server.socket,server_side=True)
def main():
    owner_id,project_id,device_id,mix_id=uid(),uid(),uid(),uid()
    ctx="x"*43;project={"id":project_id,"owner_id":owner_id,"name":"Proyecto normal"}
    historical={"id":mix_id,"project_id":project_id,"revision":1,"parent_id":None,"device_id":device_id,
                "plan":{"mix_revision_id":mix_id,"sample_rate":48000,"song_start_sample":0,"sample_count":288000,
                        "tracks":[{},{}]},"mix_plan_sha256":"a"*64,"binding":None}
    css_started=threading.Event();css_release=threading.Event();reads=[];changed=[False];mutations=[]
    class Owner(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def respond(self,status,data,mime):
            self.send_response(status);self.send_header("Content-Type",mime);self.send_header("Content-Length",str(len(data)))
            self.send_header("X-Montara-Session-Context",ctx);self.end_headers();self.wfile.write(data)
        def json(self,row):self.respond(200,json.dumps(row).encode(),"application/json")
        def do_GET(self):
            if self.path=="/h42/":return self.respond(200,(OWNER/"index.html").read_bytes(),"text/html; charset=utf-8")
            if self.path=="/h42/montara.css":
                css_started.set();css_release.wait(20)
                return self.respond(200,(OWNER/"montara.css").read_bytes(),"text/css")
            if self.path in ["/h42/"+p for p in ("owner.js","frame-editor.js","mix-levels.js")]:
                return self.respond(200,(OWNER/self.path.rsplit("/",1)[1]).read_bytes(),"text/javascript")
            if self.path=="/api/me":return self.json({"account_id":owner_id,"session_context":ctx})
            if self.path=="/api/projects":return self.json([project])
            if self.path=="/api/projects/"+project_id+"/recipe":return self.json(None)
            return self.respond(404,b"fixture","text/plain")
        def do_POST(self):
            data=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if self.path=="/api/companion/get-mix-recipe" and data.get("session_context")==ctx and data.get("project_id")==project_id:
                reads.append(data["mix_revision_id"])
                return self.json({**historical,"mix_plan_sha256":"b"*64} if changed[0] and data["mix_revision_id"] else historical)
            mutations.append(self.path);return self.respond(403,b"denied","text/plain")
    with tempfile.TemporaryDirectory() as d:
        folder=Path(d);page=folder/"page";page.mkdir();h41=folder/"h41";h41.mkdir()
        (h41/"bridge.py").write_bytes(subprocess.check_output(["git","-C",str(REPO),"cat-file","blob","HEAD:release/companion-h4.1/bridge.py"]))
        bundle=build_local_bundle(H42)
        (page/"local-bundle.js").write_bytes(bundle);(page/"local-page.html").write_bytes((H42/"local-page.html").read_bytes())
        accepted=accepted_bridge(h41)
        owner=ThreadingHTTPServer(("127.0.0.1",0),Owner);owner.daemon_threads=True;tls(folder,owner)
        origin="https://localhost:"+str(owner.server_port)
        ot=threading.Thread(target=owner.serve_forever,daemon=True);ot.start()
        key=secrets.token_bytes(32);channel=secrets.token_hex(32);calls=[]
        class Ceremony:
            def __init__(self):self.channel=channel;self.phase="idle";self.song_enabled=False
            def dispatch(self,p):
                calls.append(p["type"])
                if p["type"]=="info":
                    self.phase="info"
                    return accepted.message(channel,"info",{"origin":origin,"destination":"synthetic","device_label":"Companion Windows","mode":"initial","link_until":int(time.time())+240})
                if p["type"]=="ready" and self.phase=="info":
                    self.phase="ready";return accepted.message(channel,"ready",{})
                raise AssertionError("fixture permits no pairing")
        ceremony=Ceremony()
        try:
            # Native branch only: the exact generated bundle, no source-tree
            # fallback, and the actual authenticated local HTTP/RPC handler.
            with loopback_server(accepted,ceremony,h41,page,key=key,origin=origin,native_platform=sys.platform,
                                 source_labels=("a.mp4","b.mp4","c.wav","d.wav")) as local:
                thread=threading.Thread(target=local.serve_forever,daemon=True);thread.start()
                try:
                    with sync_playwright() as pw:
                        browser=pw.chromium.launch(headless=True)
                        context=browser.new_context(ignore_https_errors=True)
                        local_page=context.new_page()
                        local_page.goto("http://127.0.0.1:"+str(local.server_port)+"/#"+key.hex()+"-"+channel)
                        local_page.locator("#open:enabled").wait_for(timeout=15000)
                        body=local_page.locator("script").text_content()
                        assert hashlib.sha256(body.encode()).digest()==hashlib.sha256(bundle).digest()
                        assert local_page.locator("body").get_attribute("data-profile")=="native"
                        with context.expect_page(timeout=15000) as opened:
                            local_page.locator("#open").click(no_wait_after=True)
                        stage=opened.value
                        local_page.get_by_text("Autoriza el vínculo en Montara cuando estés listo.",exact=False).wait_for(timeout=15000)
                        assert css_started.wait(3) and not css_release.is_set()
                        assert calls==["info","ready"]
                        # No project name special case, authenticated history
                        # read by latest and exact ID, no old device adoption.
                        css_release.set()
                        stage.locator("#choose-project").click(timeout=15000)
                        stage.locator("#link:enabled").wait_for(timeout=15000)
                        assert stage.evaluate("project.name")=="Proyecto normal"
                        assert stage.evaluate("latestMix()")["id"]==mix_id
                        assert reads==[None,mix_id]
                        changed[0]=True
                        assert stage.evaluate("latestMix().then(()=>false,()=>true)") is True
                        assert mutations==[] and calls==["info","ready"]
                        browser.close()
                    print("WORK009_BUILT_NATIVE_BROWSER=PASS SAME_BUNDLE=PASS READY_BEFORE_CSS=PASS")
                    print("WORK009_HISTORY_CAS=PASS GENERIC_PROJECT=PASS STALE_DENIED=PASS INVITES=0 DSP=0")
                finally:
                    css_release.set();local.shutdown();thread.join(5)
        finally:
            css_release.set();owner.shutdown();owner.server_close();ot.join(5)
if __name__=="__main__":main()
