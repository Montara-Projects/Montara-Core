"""Planning and route contract fixture only. Never builds or deploys a release."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

P=Path(__file__).with_name("release-plan.json")
plan=json.loads(P.read_text())
repo=Path(sys.argv[1]).resolve()
base=plan["integrated_base"]["commit"];old=plan["installed_core"]["commit"]
def git(*a):
    return subprocess.check_output(["git","-C",str(repo),*a])
def txt(*a):return git(*a).decode().strip()
def need(x,msg):
    if not x:raise AssertionError(msg)
need(os.geteuid()!=0,"not ordinary UID")
need({name for _,name in socket.if_nameindex()}=={"lo"},"network not isolated")
need(txt("rev-parse",base+"^{tree}")==plan["integrated_base"]["tree"],"base")
need(txt("rev-parse",old+"^{tree}")==plan["installed_core"]["tree"],"installed baseline")
need(plan["status"]=="NOT_APPROVED_FOR_BUILD_OR_DEPLOY" and all(v is None for v in plan["pending"].values()),"must not build")
def blob(commit,path,sha):
    need(txt("rev-parse",commit+":"+path)==sha,"blob "+path)
    raw=git("show",commit+":"+path)
    need(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==sha,"bytes "+path)
    return raw
for path,sha in plan["unchanged"].items():
    need(blob(base,path,sha)==blob(old,path,sha),"unapproved dependency drift")
paths=set(txt("diff","--name-only",old,base,"--","src/").splitlines())
need(paths==set(plan["runtime_delta"]),"runtime delta")
for path,sha in plan["runtime_delta"].items():blob(base,path,sha)
for path,sha in plan["companion_overlay"].items():blob(base,path,sha)
assets={url:blob(base,v["path"],v["blob"]) for url,v in plan["owner_assets"].items()}
need(not txt("diff","--name-only",old,base,"--","pyproject.toml","experiments/remote_h39_pilot","experiments/companion_h3_2","experiments/companion_h3_3","release/wan-h3.10a","release/manifests"),"unexpected runtime/custody change")
print("H41_RUNTIME_4_EXACT_LOCK_AND_CLIENT_RUNTIME_UNCHANGED=PASS",flush=True)
# Decision matrix is a planning check, not an installer or authority.
def actions(changes,approved=False,closure=False):
    allowed={"web","edge","core","bridge","client-wire","mixer"}
    need(set(changes)<=allowed,"unknown component")
    out=set()
    if "web" in changes:out.add("assets")
    if "edge" in changes:out.add("edge-review")
    if "core" in changes:out.add("core-slot")
    if "bridge" in changes:out.add("bridge-overlay")
    if "client-wire" in changes:out.add("client-slot")
    if "mixer" in changes:out.add("mixer-capability")
    return out, not approved or bool(set(changes)&{"client-wire","mixer"}) and not closure
need(actions({"web"},True)==({"assets"},False),"web triggers runtime")
need(actions({"web","edge"},True)==({"assets","edge-review"},False),"edge triggers runtime")
need(actions({"core"},True)==({"core-slot"},False),"Core triggers client")
need(actions({"bridge"},True)==({"bridge-overlay"},False),"overlay triggers slot")
need(actions({"client-wire","mixer"},True,False)[1],"missing closure")
need(actions({"mixer"},False,True)[1],"missing approval")
try:actions({"unknown"},True,True)
except AssertionError:pass
else:raise AssertionError("unknown accepted")
print("RELEASE_DELTA_SELECTION_7_CASES=PASS BUILD_AUTHORITY=NONE",flush=True)
r=plan["route_contract"]
U=r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
def route(method,target,admitted):
    # Test-only function; admitted denotes already-validated provider context,
    # never a browser request header. Alfred remains sole writer of the edge.
    if not admitted:return 403
    if len(target)>8192 or not target.startswith("/") or target.startswith("//") or "%" in target.split("?",1)[0] or "\\" in target or "#" in target:return 400
    p=urlsplit(target)
    if p.scheme or p.netloc or (p.query and p.path!=r["query_only"]):return 400
    if p.path in assets:return 200 if method=="GET" and "?" not in target else 405
    if method=="GET" and (p.path in r["get"] or any(re.fullmatch(x.replace("{uuid}",U),p.path) for x in r["get_uuid_templates"])):return 200
    if method=="POST" and p.path in r["post"]:return 200
    return 404
u="00000000-0000-4000-8000-000000000001"
reads=["/api/recipes/"+u,"/api/projects/"+u+"/recipe"]
for path in reads:need(route("GET",path,True)==200,"new owner read")
need(route("GET","/api/projects",True)==200 and route("POST","/api/projects",True)==200,"explicit project")
need(route("GET","/auth/callback?state=synthetic&code=synthetic",True)==200,"callback")
bad=[("POST",reads[0]),("GET",reads[0]+"?x=1"),("GET",reads[0]+"/"),("GET","/api/recipes/not-an-id"),
("GET","/api/jobs/"+u+"/artifact"),("POST","/api/upload"),("POST","/rpc"),("GET","/api/representations/"+u),
("POST","/api/companion/save-frame-recipe"),("GET","/api/projects/"+u),("GET","//api/me"),("GET","/api%2fme"),
("GET","/pairing-auto.js?x=1"),("POST","/pairing-auto"),("GET","/api/recipes/"+u+"#x")]
for method,path in bad:need(route(method,path,True)!=200,"unexpected route")
for path in reads+list(assets):need(route("GET",path,False)==403,"access bypass")
print("OWNER_ROUTE_CONTRACT_2_READS_15_NEGATIVES=PASS ACCESS_CONTEXT_FIXTURE_ONLY",flush=True)
# Disposable loopback fixture: exact asset bytes and a simulated upstream,
# NOT the deployed Worker/HAProxy, Core authority or functional web.
# No production origin, cookie, secret, media or credentials.
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*a):pass
    def do_GET(self):
        status=route("GET",self.path,True)
        self.send_response(status)
        self.send_header("Cache-Control","private, no-store")
        self.send_header("X-Content-Type-Options","nosniff")
        if status==200 and self.path in assets:
            payload=assets[self.path]
            self.send_header("Content-Type",plan["owner_assets"][self.path]["type"])
        elif status==200 and self.path in reads:
            payload=b'{"fixture_only":true}'
            self.send_header("Content-Type","application/json")
            self.send_header("X-Montara-Session-Context","synthetic-context")
            self.send_header("Set-Cookie","__Host-montara-login=; Secure; HttpOnly; Path=/")
            self.send_header("Set-Cookie","__Host-montara-session=synthetic; Secure; HttpOnly; Path=/")
        else:payload=b"Unavailable"
        self.send_header("Content-Length",str(len(payload)));self.end_headers();self.wfile.write(payload)
server=HTTPServer(("127.0.0.1",0),Handler)
thread=threading.Thread(target=server.serve_forever);thread.start()
try:
    def get(path):
        c=http.client.HTTPConnection("127.0.0.1",server.server_port,timeout=3)
        try:
            c.request("GET",path);res=c.getresponse()
            return res.status,res.read(),res.headers
        finally:c.close()
    for path,raw in assets.items():
        status,body,h=get(path)
        need(status==200 and raw==body and h.get("Cache-Control")=="private, no-store","asset bytes")
        need(h.get("X-Montara-Session-Context") is None,"context on asset")
    for path in reads:
        status,body,h=get(path)
        need(status==200 and json.loads(body)=={"fixture_only":True},"stub")
        need(h.get("X-Montara-Session-Context")=="synthetic-context" and len(h.get_all("Set-Cookie"))==2,"header shape")
    need(get("/api/jobs/"+u+"/artifact")[0]==404,"legacy")
finally:
    server.shutdown();server.server_close();thread.join(5);need(not thread.is_alive(),"teardown")
print("ISOLATED_ASSET_AND_HEADER_SHAPE_FIXTURE=PASS CORE=NOT_RUN EDGE=NOT_RUN MIX=NOT_RUN BUNDLE_BUILD=0",flush=True)
