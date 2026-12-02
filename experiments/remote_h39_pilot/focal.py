"""Focal only: persistent synthetic CA restart/copy, real relay boundary,
65s TLS traffic and controlled outage. No Core domain or AV execution.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager,closing
from hashlib import sha256
import json
import os
from pathlib import Path
import socket
import socketserver
import sqlite3
import ssl
import stat
import subprocess
import sys
import threading
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/"remote_h39_credentials"))
sys.path.insert(0,str(HERE.parent/"remote_h39_lab"))
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from issuer import IssuerError
from lab import private_write,server_fixture,SERVICE
from persistent_issuer import PersistentIssuer,copy_authority,FILE
from isolated import IsolatedRelay,lab_environment,UPSTREAM,FORBIDDEN
from route_lab import Route
from metrics import Metrics,resource_sample,resource_delta

def need(ok,message):
    if not ok:raise RuntimeError(message)

def emit(key,obj):
    print(key+"="+json.dumps(obj,sort_keys=True,separators=(",",":")),flush=True)

def refused(action):
    try:action()
    except IssuerError:return
    raise RuntimeError("custody negative admitted")

def write_json(path,value):
    return private_write(path,(json.dumps(value,sort_keys=True,separators=(",",":"))+"\n").encode("ascii"))

def device(root,issuer,index,now):
    folder=root/("device-"+str(index));folder.mkdir(mode=0o700)
    key=ec.generate_private_key(ec.SECP256R1())
    csr=x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).sign(key,hashes.SHA256())
    result=issuer.issue(csr.public_bytes(serialization.Encoding.PEM).decode("ascii"),now=now,expires_at=now+86400)
    cert=private_write(folder/"client.crt",result["certificate"].encode("ascii"))
    k=private_write(folder/"client.key",key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    return cert,k,result["certificate_sha256"]

def initial_process(root):
    now=int(time.time())
    issuer=PersistentIssuer.initialize(root/"authority",now=now)
    cert,key,fp=device(root,issuer,0,now)
    # This is explicitly a synthetic SQLite sentinel, NOT Core DB.
    with closing(sqlite3.connect(root/"sentinel.sqlite")) as db:
        db.execute("CREATE TABLE sample (fingerprint TEXT, receipt TEXT)")
        db.execute("INSERT INTO sample VALUES (?,?)",(fp,"synthetic-receipt"))
        db.commit()
    server_fixture(root/"server",now)
    private_write(root/"client-ca.pem",issuer.ca_pem.encode("ascii"))
    write_json(root/"external-pin.json",{"ca_sha256":issuer.ca_sha256,"old_leaf":fp,"initial_pid":os.getpid()})
    print("H39C_INITIAL_PROCESS_EXIT=PASS",flush=True)

def restart_and_restore(root):
    subprocess.run([sys.executable,"-I","-B","-c",
        "import runpy,sys; from pathlib import Path; p=Path(sys.argv.pop(1)); sys.path.insert(0,str(p.parent)); runpy.run_path(str(p),run_name='__main__')",
        str(HERE/"focal.py"),"--init"],check=True,timeout=20,cwd=root)
    pin=json.loads((root/"external-pin.json").read_text())
    need(pin["initial_pid"]!=os.getpid(),"restart not separate process")
    now=int(time.time());expected=pin["ca_sha256"]
    source=root/"authority"
    raw=(source/FILE).read_bytes()
    db_hash=sha256((root/"sentinel.sqlite").read_bytes()).digest()
    issuer=PersistentIssuer.load(source,expected_ca_sha256=expected,now=now)
    need(issuer.ca_sha256==expected and issuer.ca_pem==(root/"client-ca.pem").read_text(),"CA changed")
    old=x509.load_pem_x509_certificate((root/"device-0/client.crt").read_bytes())
    ca=x509.load_pem_x509_certificate(issuer.ca_pem.encode("ascii"))
    old.verify_directly_issued_by(ca)
    need(old.fingerprint(hashes.SHA256()).hex()==pin["old_leaf"],"old leaf identity")
    with closing(sqlite3.connect((root/"sentinel.sqlite").as_uri()+"?mode=ro",uri=True)) as db:
        need(db.execute("SELECT fingerprint,receipt FROM sample").fetchall()==[(pin["old_leaf"],"synthetic-receipt")],"sentinel changed")
    backup=root/"backup";restored=root/"restored"
    copy_authority(source,backup,expected_ca_sha256=expected,now=now)
    recovered=copy_authority(backup,restored,expected_ca_sha256=expected,now=now)
    need(recovered.ca_sha256==issuer.ca_sha256 and (backup/FILE).read_bytes()==(restored/FILE).read_bytes()==raw,"copy changed CA")
    # New key and certificate issued by the recovered authority; the original
    # device leaf remains cryptographically usable after both processes exit/start.
    devices=[(root/"device-0/client.crt",root/"device-0/client.key",pin["old_leaf"])]
    for i in range(1,12):devices.append(device(root,recovered,i,now))
    # Test only private scratch negatives, never alter the source authority.
    missing=root/"missing"
    refused(lambda:PersistentIssuer.load(missing,expected_ca_sha256=expected,now=now))
    need(not missing.exists(),"missing load generated CA")
    refused(lambda:PersistentIssuer.load(source,expected_ca_sha256="0"*64,now=now))
    refused(lambda:PersistentIssuer.initialize(source,now=now))
    refused(lambda:copy_authority(source,backup,expected_ca_sha256=expected,now=now))
    refused(lambda:PersistentIssuer.load(source,expected_ca_sha256=expected,now=issuer.ca_expires_at))
    empty=root/"empty";empty.mkdir(mode=0o700)
    refused(lambda:PersistentIssuer.load(empty,expected_ca_sha256=expected,now=now))
    link=root/"symlink";link.symlink_to(source,target_is_directory=True)
    refused(lambda:PersistentIssuer.load(link,expected_ca_sha256=expected,now=now))
    loose=root/"loose";loose.mkdir(mode=0o700);private_write(loose/FILE,raw);(loose/FILE).chmod(0o644)
    refused(lambda:PersistentIssuer.load(loose,expected_ca_sha256=expected,now=now))
    (loose/FILE).chmod(0o600)
    os.link(loose/FILE,root/"hardlink")
    refused(lambda:PersistentIssuer.load(loose,expected_ca_sha256=expected,now=now))
    mismatch=root/"mismatch";mismatch.mkdir(mode=0o700)
    obj=json.loads(raw);obj["private_key"]=ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()).decode("ascii")
    write_json(mismatch/FILE,obj)
    refused(lambda:PersistentIssuer.load(mismatch,expected_ca_sha256=expected,now=now))
    broken=root/"broken";broken.mkdir(mode=0o700);private_write(broken/FILE,b"{}\n")
    refused(lambda:PersistentIssuer.load(broken,expected_ca_sha256=expected,now=now))
    need((source/FILE).read_bytes()==raw and sha256((root/"sentinel.sqlite").read_bytes()).digest()==db_hash,"historical state changed")
    emit("H39C_CUSTODY",{"separate_process_restart":True,"same_ca_and_old_leaf":True,"new_leaf_after_restore":True,
         "exclusive_backup_restore_exact":True,"original_and_synthetic_db_unchanged":True,
         "negative_load_init_copy_cases":11,"ca_validity_days":7,"leaf_validity_hours":24,"scope":"synthetic CA and SQLite sentinel; not Core recovery"})
    return devices

class EchoServer(socketserver.ThreadingTCPServer):
    daemon_threads=False
    block_on_close=True
    request_queue_size=16
    allow_reuse_address=True
    def __init__(self,root,devices):
        self.ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);self.ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        self.ctx.verify_mode=ssl.CERT_REQUIRED
        self.ctx.load_cert_chain(root/"server/server.crt",root/"server/server.key")
        self.ctx.load_verify_locations(cafile=str(root/"client-ca.pem"))
        self.peers={fp for _,_,fp in devices}
        self.lock=threading.Lock();self.slots=threading.BoundedSemaphore(16)
        self.counts={"tls_attempts":0,"tls_successes":0,"tls_failures":0,"echoes":0,"peer_mismatch":0,"rejected":0}
        super().__init__(("127.0.0.1",UPSTREAM),EchoHandler)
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
    def handle_error(self,*args):self.count("peer_mismatch")

class EchoHandler(socketserver.BaseRequestHandler):
    def handle(self):
        s=self.server;self.request.settimeout(5);s.count("tls_attempts")
        try:tls=s.ctx.wrap_socket(self.request,server_side=True)
        except OSError:s.count("tls_failures");return
        with tls:
            s.count("tls_successes")
            if sha256(tls.getpeercert(binary_form=True)).hexdigest() not in s.peers:
                s.count("peer_mismatch");return
            try:
                raw=tls.recv(1)
                if not raw:return
                if raw!=b"C":s.count("peer_mismatch");return
                tls.sendall(b"A");s.count("echoes")
            except OSError:return

@contextmanager
def servers(root,devices):
    srv=EchoServer(root,devices)
    thread=threading.Thread(target=srv.serve_forever,kwargs={"poll_interval":.05});thread.start()
    try:
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as other:
            other.bind(("127.0.0.1",FORBIDDEN));other.listen(4);other.settimeout(2)
            # Prove the forbidden target actually listens before UID probe.
            with socket.create_connection(other.getsockname(),timeout=2):
                c,_=other.accept();c.close()
            yield srv
    finally:
        srv.shutdown();srv.server_close();thread.join(5)
        need(not thread.is_alive(),"server teardown")

def client_context(root,device):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    ctx.hostname_checks_common_name=False;ctx.load_verify_locations(cafile=str(root/"server/server-ca.pem"))
    ctx.load_cert_chain(device[0],device[1]);return ctx

def connect(route,ctx,metrics):
    with metrics.measure("tcp_connect"):
        raw=socket.create_connection((route.host,route.port),timeout=4)
    tls=None
    try:
        tls=ctx.wrap_socket(raw,server_hostname=route.service_name,do_handshake_on_connect=False)
        with metrics.measure("tls_handshake"):tls.do_handshake()
        return tls
    except BaseException:
        if tls is not None:tls.close()
        else:raw.close()
        raise

def request(route,ctx,metrics):
    with metrics.measure("request"):
        with connect(route,ctx,metrics) as tls:
            tls.sendall(b"C");metrics.add_traffic({"requests_sent":1,"metadata_tx":1})
            if tls.recv(1)!=b"A":raise EOFError("no response")
            metrics.add_traffic({"responses_read":1,"metadata_rx":1})

def sleep_until(t):
    while time.monotonic()<t:time.sleep(min(.1,max(0,t-time.monotonic())))

def sustained(root,devices,relay):
    route=Route(*relay.address,SERVICE,443)
    direct=Route("127.0.0.1",UPSTREAM,SERVICE,443)
    # Existing leaf from first process and restored issuer's new leaf.
    proof=Metrics()
    request(direct,client_context(root,devices[0]),proof)
    request(route,client_context(root,devices[1]),proof)
    emit("H39C_RESTART_TLS",{"old_leaf_direct":True,"new_leaf_relay_after_restore":True})
    contexts=[client_context(root,d) for d in devices]
    metrics=Metrics();start=time.monotonic()+.2;before=resource_sample()
    def worker(i):
        # One synthetic active link: 3 calls per 30s cycle; 11 idle links:
        # 15s cadence, staggered. No retries or authority inference.
        offsets=[c for c in (0,30,60) for _ in range(3)] if i==0 else [i*1.1+k*15 for k in range(5) if i*1.1+k*15<65]
        rows=[]
        for offset in offsets:
            sleep_until(start+offset)
            t=time.monotonic();ok=False
            try:request(route,contexts[i],metrics);ok=True
            except (OSError,EOFError):pass
            rows.append((t,ok))
        return rows
    with ThreadPoolExecutor(max_workers=12) as pool:
        futures=[pool.submit(worker,i) for i in range(12)]
        sleep_until(start+20)
        held=connect(route,contexts[0],Metrics())
        try:
            blocked_start=time.monotonic()
            with relay.blocked() as cut:
                need(cut>=1,"no live connection cut")
                try:held.sendall(b"C");need(held.recv(1)==b"","cut returned application response")
                except OSError:pass
                try:request(route,contexts[0],Metrics())
                except (OSError,EOFError):pass
                else:raise RuntimeError("new request succeeded during block")
                sleep_until(start+25)
            blocked_end=time.monotonic()
        finally:held.close()
        request(route,contexts[0],Metrics()) # explicit new connection, not retry
        rows=[row for f in futures for row in f.result(timeout=70)]
        sleep_until(start+65)
    errors=[t for t,ok in rows if not ok]
    need(errors and all(blocked_start-1<=t<=blocked_end+1 for t in errors),"unexpected sustained failure")
    need(any(ok and t>blocked_end for t,ok in rows),"no scheduled recovery")
    result=resource_delta(before,resource_sample())
    result.update(metrics.snapshot())
    result.update(devices=12,active_links=1,duration_s=round(time.monotonic()-start,3),scheduled=len(rows),
        successful=sum(ok for _,ok in rows),expected_outage_errors=len(errors),
        outage_s=round(blocked_end-blocked_start,3),forced_cut_connections=cut,
        delay_ms_per_chunk_direction=40,scope="synthetic control traffic; NOT Core renewal or stop authority")
    emit("H39C_SUSTAINED",result)

def main():
    stage,_=lab_environment();root=stage/"core"
    os.umask(0o077)
    if sys.argv[1:]==["--init"]:
        initial_process(root);return
    need(sys.argv[1:] in ([],[str(HERE/"focal.py")]),"focal args")
    devices=restart_and_restore(root)
    private_paths=[root/"authority"/FILE,root/"backup"/FILE,root/"restored"/FILE,root/"sentinel.sqlite",
                   root/"server/server.key",root/"device-0/client.key"]
    need(all(p.is_file() and stat.S_IMODE(p.stat().st_mode)==0o600 for p in private_paths),"private files not sealed")
    with servers(root,devices) as server:
        with IsolatedRelay(private_paths=private_paths,delay_ms=40) as relay:
            emit("H39C_ISOLATION",relay.isolation)
            sustained(root,devices,relay)
        need(relay.final["relay"]["max_active"]<=16 and not relay.final["relay"]["active"],"relay limit/teardown")
        need(not server.snapshot()["peer_mismatch"] and not server.snapshot()["rejected"],"synthetic server errors")
        emit("H39C_RELAY_FINAL",relay.final)
        emit("H39C_SERVER",server.snapshot())
    print("H39C_FOCAL_PASS; CORE_STARTS=0; AV_RENDERS=0; PUBLIC_PORTS=0; HOST_ACTIONS=0",flush=True)

if __name__=="__main__":main()
