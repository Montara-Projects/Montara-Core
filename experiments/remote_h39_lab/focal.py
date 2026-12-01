"""Focal real mTLS transport/relay calibration, NOT the combined Core gate.

Run only in disposable CI's isolated namespace. No Core, media or public
egress. The TLS echo fixture and relay share a process/UID; this is not
a demonstration of OS-level custody isolation.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager,closing
import hashlib
import json
import os
from pathlib import Path
import socket
import socketserver
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time

from metrics import Metrics,connection_factory,idle_estimate,active_estimate
from relay import TcpRelay
from route_lab import SERVICE,route_lab,run_burst

PAYLOAD=b"synthetic-control-echo-32-bytes!!"
def need(ok,message):
    if not ok:raise RuntimeError(message)

def emit(key,obj):
    print(key+"="+json.dumps(obj,sort_keys=True,separators=(",",":")),flush=True)

def certs(root):
    def openssl(*args):
        subprocess.run(["openssl",*args],cwd=root,check=True,timeout=10,
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    for ca in ("ca","foreign"):
        openssl("req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1",
            "-nodes","-sha256","-days","1","-subj","/CN="+ca,
            "-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",ca+".key","-out",ca+".pem")
    for label,usage in (("server","serverAuth"),("client","clientAuth")):
        openssl("req","-new","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1",
            "-nodes","-subj","/CN="+label,"-keyout",label+".key","-out",label+".csr")
        ext=root/(label+".ext")
        ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage="+usage+"\n"
            +("subjectAltName=DNS:"+SERVICE+"\n" if label=="server" else ""),encoding="ascii")
        openssl("x509","-req","-in",label+".csr","-CA","ca.pem","-CAkey","ca.key","-CAcreateserial",
            "-sha256","-days","1","-extfile",ext.name,"-out",label+".crt")
    for p in root.glob("*.key"):need(p.stat().st_mode&0o077==0,"private synthetic key mode")
    return root

def fingerprint(root,label):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert((root/(label+".crt")).read_text())).digest()

def client_context(root,foreign=False):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    ctx.hostname_checks_common_name=False
    ctx.load_verify_locations(cafile=str(root/("foreign.pem" if foreign else "ca.pem")))
    ctx.load_cert_chain(root/"client.crt",root/"client.key")
    need(ctx.verify_mode==ssl.CERT_REQUIRED and ctx.check_hostname,"trust configuration")
    return ctx

def read_exact(sock,size):
    data=b""
    while len(data)<size:
        chunk=sock.recv(size-len(data))
        if not chunk:raise EOFError("short echo")
        data+=chunk
    return data

class EchoServer(socketserver.ThreadingTCPServer):
    daemon_threads=False
    block_on_close=True
    allow_reuse_address=False
    request_queue_size=16
    def __init__(self,root):
        self.ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        self.ctx.verify_mode=ssl.CERT_REQUIRED
        self.ctx.load_cert_chain(root/"server.crt",root/"server.key")
        self.ctx.load_verify_locations(cafile=str(root/"ca.pem"))
        self.expected=fingerprint(root,"client")
        self.lock=threading.Lock();self.slots=threading.BoundedSemaphore(16)
        self.counts={"tls_attempts":0,"tls_successes":0,"tls_failures":0,"echoes":0,"peer_mismatch":0,"rejected":0}
        super().__init__(("127.0.0.1",0),EchoHandler)
    def count(self,key):
        with self.lock:self.counts[key]+=1
    def snapshot(self):
        with self.lock:return dict(self.counts)
    def process_request(self,request,address):
        if not self.slots.acquire(False):
            self.count("rejected");self.shutdown_request(request);return
        try:super().process_request(request,address)
        except BaseException:self.slots.release();raise
    def process_request_thread(self,*args):
        try:super().process_request_thread(*args)
        finally:self.slots.release()
    def handle_error(self,*args):
        # Unexpected exceptions are a test failure, not a raw trace or body.
        self.count("peer_mismatch")

class EchoHandler(socketserver.BaseRequestHandler):
    def handle(self):
        server=self.server;self.request.settimeout(4);server.count("tls_attempts")
        try:
            tls=server.ctx.wrap_socket(self.request,server_side=True)
        except (OSError,ssl.SSLError):
            server.count("tls_failures");return
        with tls:
            server.count("tls_successes")
            if hashlib.sha256(tls.getpeercert(binary_form=True)).digest()!=server.expected:
                server.count("peer_mismatch");return
            try:
                raw=read_exact(tls,len(PAYLOAD))
                if raw!=PAYLOAD:server.count("peer_mismatch");return
                tls.sendall(raw);server.count("echoes")
            except (OSError,EOFError):
                return

@contextmanager
def echo(root):
    server=EchoServer(root);thread=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.05})
    thread.start()
    try:yield server
    finally:
        server.shutdown();server.server_close();thread.join(5)
        need(not thread.is_alive(),"echo teardown")

def tls_connect(route,ctx,metrics,expected,hostname=None):
    with metrics.measure("tcp_connect"):
        raw=socket.create_connection((route.host,route.port),timeout=4)
    tls=None
    try:
        tls=ctx.wrap_socket(raw,server_hostname=hostname or route.service_name,do_handshake_on_connect=False)
        with metrics.measure("tls_handshake"):
            tls.do_handshake()
            need(hashlib.sha256(tls.getpeercert(binary_form=True)).digest()==expected,"server identity changed")
        return tls
    except BaseException:
        if tls is not None:tls.close()
        else:raw.close()
        raise

def worker_factory(root):
    expected=fingerprint(root,"server")
    def make(route,metrics,index):
        ctx=client_context(root)
        def request():
            with metrics.measure("request"):
                with tls_connect(route,ctx,metrics,expected) as tls:
                    tls.sendall(PAYLOAD)
                    metrics.add_traffic({"metadata_tx":len(PAYLOAD),"requests_sent":1})
                    need(read_exact(tls,len(PAYLOAD))==PAYLOAD,"echo mismatch")
                    metrics.add_traffic({"metadata_rx":len(PAYLOAD),"responses_read":1})
        return request
    return make

def drain(relay):
    end=time.monotonic()+3
    while relay.snapshot()["active"] and time.monotonic()<end:time.sleep(.01)
    need(relay.snapshot()["active"]==0,"relay did not drain")

def delta(before,after):
    return {k:after[k]-before[k] for k in before}

def bursts(root,server,workers_values=(1,4,12),include_delay=True):
    results=[]
    for workers in workers_values:
        for mode in ("direct","relay"):
            with route_lab(server.server_address,max_connections=16) as (direct,relayed,relay):
                route=direct if mode=="direct" else relayed
                before=server.snapshot()
                result=run_burst(route,worker_factory(root),workers=workers,requests_per_worker=4)
                drain(relay)
                sd=delta(before,server.snapshot())
                n=workers*4
                need(sd["echoes"]==sd["tls_successes"]==n and not sd["peer_mismatch"],"peer identity or count")
                need(result["operations"]["tls_handshake"]["ok"]==n and result["operations"]["request"]["ok"]==n,"request count")
            rs=relay.snapshot()
            if mode=="relay":
                need(rs["connected"]==rs["closed"]==n and rs["device_to_core_bytes"]>n*len(PAYLOAD)
                    and rs["core_to_device_bytes"]>n*len(PAYLOAD) and not rs["rejected"],"opaque relay traffic")
            else:need(rs["accepted"]==0,"direct route used relay")
            result.update(mode=mode,echo_server=sd,relay=rs if mode=="relay" else None,
                scope="synthetic echo; CPU whole process; TCP bytes relay only; not Core capacity")
            results.append(result)
    if not include_delay:return results
    with route_lab(server.server_address,delay_ms=25) as (_,route,relay):
        before=server.snapshot()
        result=run_burst(route,worker_factory(root),workers=4,requests_per_worker=4)
        drain(relay)
        sd=delta(before,server.snapshot())
        need(sd["echoes"]==16 and not sd["peer_mismatch"],"delayed relay echo")
    result.update(mode="relay-delay25",relay=relay.snapshot(),echo_server=sd,
        scope="25 ms per chunk per direction; not WAN RTT emulator")
    results.append(result)
    return results

def boundaries(root,server):
    expected=fingerprint(root,"server")
    ctx=client_context(root)
    with route_lab(server.server_address,max_connections=1,idle_timeout=2,lifetime=8) as (direct,route,relay):
        for bad in ("foreign_ca","wrong_name"):
            metrics=Metrics()
            try:
                with tls_connect(route,client_context(root,foreign=bad=="foreign_ca"),metrics,expected,
                    hostname="wrong.montara.test" if bad=="wrong_name" else None):
                    raise RuntimeError("foreign identity admitted")
            except ssl.SSLCertVerificationError:pass
            need(metrics.snapshot()["operations"]["tls_handshake"]["error"]==1,"TLS negative count")
            drain(relay)
        with tls_connect(route,ctx,Metrics(),expected) as active:
            # One held authenticated connection; extra raw TCP rejected before upstream.
            with socket.create_connection((route.host,route.port),timeout=2) as excess:
                excess.settimeout(2)
                try:denied=excess.recv(1)==b""
                except ConnectionResetError:denied=True
                need(denied,"relay admitted beyond bound")
            need(relay.snapshot()["rejected"]==1 and relay.snapshot()["active"]==1,"relay limit")
            need(relay.disconnect_all()==1,"controlled disconnect")
            try:
                active.sendall(PAYLOAD)
                read_exact(active,len(PAYLOAD))
                raise RuntimeError("cut connection delivered echo")
            except (OSError,EOFError):pass
        drain(relay)
        # Explicit new connection only; the relay never retries a request.
        worker_factory(root)(route,Metrics(),0)()
        drain(relay)
    counts=relay.snapshot()
    need(counts["forced"]==1 and counts["rejected"]==1 and counts["active"]==0,"teardown counters")
    with TcpRelay(server.server_address,max_connections=1,idle_timeout=.2,lifetime=2) as idle:
        with socket.create_connection(idle.address,timeout=2) as stalled:
            stalled.settimeout(2)
            need(stalled.recv(1)==b"","idle did not close")
        drain(idle)
    need(idle.snapshot()["idle"]==1,"idle expiry")
    for upstream in (("0.0.0.0",443),("192.0.2.1",443),("localhost",443)):
        try:TcpRelay(upstream)
        except ValueError:pass
        else:raise RuntimeError("non-loopback upstream accepted")
    return {"same_server_and_client_identity":True,"wrong_ca_and_name_rejected":True,
        "max_connections_rejected_before_upstream":True,"disconnect_no_implicit_retry":True,
        "explicit_reconnect":True,"idle_expiry":True,"nonloopback_rejected":True,
        "relay_teardown":True}

def sqlite_probe(root):
    metrics=Metrics();db=root/"timing.sqlite";ready=threading.Event()
    with closing(sqlite3.connect(db,timeout=2)) as holder:
        holder.execute("CREATE TABLE sample (n INTEGER)");holder.commit()
        holder.execute("BEGIN IMMEDIATE")
        def writer():
            with closing(sqlite3.connect(db,timeout=2,factory=connection_factory(metrics))) as conn:
                with conn:
                    ready.set()
                    conn.execute("BEGIN IMMEDIATE")
                    conn.execute("INSERT INTO sample VALUES (1)")
        with ThreadPoolExecutor(max_workers=1) as pool:
            f=pool.submit(writer)
            need(ready.wait(2),"SQLite probe did not start")
            time.sleep(.10)
            holder.commit()
            f.result(timeout=3)
        need(holder.execute("SELECT COUNT(*) FROM sample").fetchone()==(1,),"SQLite probe result")
    value=metrics.snapshot()["operations"]
    begin=value["sqlite_begin_immediate"];tx=value["sqlite_transaction"]
    need(begin["ok"]==tx["ok"]==1 and begin["successful"]["p95_ms"]>=50,"SQLite contention instrumentation")
    return {"scope":"synthetic DB only; BEGIN IMMEDIATE includes wait+execution, not pure lock wait",
        "begin_immediate":begin,"transaction":tx,"commit":value["sqlite_commit"]}

def main():
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
        and os.environ.get("RUNNER_OS")=="Linux" and os.geteuid()!=0,"hosted unprivileged Linux only")
    need(sys.argv[1:] in ([],["--capacity12"]),"explicit focal scope")
    capacity_only=sys.argv[1:]==["--capacity12"]
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="h39-transport-") as d:
        root=certs(Path(d))
        with echo(root) as server:
            emit("H39_BACKLOG_JSON",{"socketserver_default":socketserver.TCPServer.request_queue_size,"echo":server.request_queue_size,"relay":16,"scope":"synthetic fixture only"})
            for result in bursts(root,server,(12,) if capacity_only else (1,4,12),not capacity_only):emit("H39_BURST_JSON",result)
            if capacity_only:
                need(not server.snapshot()["peer_mismatch"],"unexpected peer/echo")
                print("H39_CAPACITY12_PASS; CORE_STARTS=0; AV_RENDERS=0; PUBLIC_PORTS=0; HOST_ACTIONS=0",flush=True)
                return
            emit("H39_BOUNDARY_JSON",boundaries(root,server))
            need(not server.snapshot()["peer_mismatch"],"unexpected peer/echo")
        emit("H39_SQLITE_CALIBRATION_JSON",sqlite_probe(root))
    emit("H39_ESTIMATES_JSON",{"idle":[idle_estimate(n,h,lo,hi) for n,h in ((2,8),(12,24)) for lo,hi in ((5,15),(12,18))],
        "active":active_estimate(1),"scope":"modeled, not observed cadence"})
    print("H39_TRANSPORT_FOCAL_PASS; CORE_STARTS=0; AV_RENDERS=0; PUBLIC_PORTS=0; HOST_ACTIONS=0",flush=True)

if __name__=="__main__":main()
