"""Focal exclusivo: proxy NGINX real, sin Core, AV, WAN ni claves reales."""
import argparse, os, pathlib, pwd, shutil, socket, ssl, subprocess, tempfile, threading, time

def run(*a, **kw):
    return subprocess.run(a, check=True, text=True, **kw)

def wait_for(pred, seconds=4):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        if pred(): return
        time.sleep(.025)
    raise AssertionError("wait timeout")

def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        return s.getsockname()[1]

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--nginx",required=True);p.add_argument("--module",required=True)
    a=p.parse_args()
    assert os.geteuid()==0, "runner setup only"
    assert {name for _,name in socket.if_nameindex()}=={"lo"}, "isolated namespace required"
    uid=pwd.getpwnam("nobody").pw_uid; gid=pwd.getpwnam("nobody").pw_gid
    priv=("setpriv",f"--reuid={uid}",f"--regid={gid}","--clear-groups","--no-new-privs","--bounding-set=-all")
    with tempfile.TemporaryDirectory(prefix="h310a-focal-") as root:
        r=pathlib.Path(root);r.chmod(0o755)
        secret=r/"private";secret.mkdir(mode=0o700)
        runtime=r/"runtime";runtime.mkdir(mode=0o700);os.chown(runtime,uid,gid)
        marker=secret/"sentinel";marker.write_text("synthetic");marker.chmod(0o600)
        # One synthetic CA / server / client solely for proving opaque TLS transport.
        run("openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1","-nodes","-subj","/CN=LabCA","-days","1","-keyout",str(secret/"ca.key"),"-out",str(secret/"ca.pem"),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        for label in ("server","client"):
            ext=secret/(label+".ext")
            ext.write_text("subjectAltName=DNS:pilot.example.test\nextendedKeyUsage=serverAuth\n" if label=="server" else "extendedKeyUsage=clientAuth\n")
            run("openssl","req","-new","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1","-nodes","-subj","/CN="+label,"-keyout",str(secret/(label+".key")),"-out",str(secret/(label+".csr")),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            run("openssl","x509","-req","-in",str(secret/(label+".csr")),"-CA",str(secret/"ca.pem"),"-CAkey",str(secret/"ca.key"),"-CAcreateserial","-days","1","-extfile",str(ext),"-out",str(secret/(label+".pem")),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        server=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);server.minimum_version=ssl.TLSVersion.TLSv1_2
        server.load_cert_chain(secret/"server.pem",secret/"server.key");server.load_verify_locations(secret/"ca.pem");server.verify_mode=ssl.CERT_REQUIRED
        sni=[];server.set_servername_callback(lambda sock,name,ctx:sni.append(name))
        client=ssl.create_default_context(cafile=str(secret/"ca.pem"));client.load_cert_chain(secret/"client.pem",secret/"client.key")
        up=socket.socket();up.bind(("127.0.0.1",0));up.listen(16);up.settimeout(.2)
        other=socket.socket();other.bind(("127.0.0.1",0));other.listen(1)
        upport=up.getsockname()[1];otherport=other.getsockname()[1];front=port()
        counts=[];peer=[];quit=threading.Event()
        def handle(s):
            try:
                with s:
                    s.settimeout(20)
                    if not s.recv(1,socket.MSG_PEEK): return
                    with server.wrap_socket(s,server_side=True) as tls:
                        peer.append(tls.getpeercert()["subject"])
                        assert tls.recv(4)==b"ping"
                        tls.sendall(b"pong")
            except (OSError,ssl.SSLError): pass
        def serve():
            while not quit.is_set():
                try: s,_=up.accept()
                except socket.timeout: continue
                except OSError: return
                counts.append(time.monotonic());threading.Thread(target=handle,args=(s,),daemon=True).start()
        threading.Thread(target=serve,daemon=True).start()
        # Verify the second listener is real before egress restriction (root only).
        with socket.create_connection(("127.0.0.1",otherport),timeout=1): pass
        other.accept()[0].close()
        # Existing H3.9c policy pattern, narrowed to new relay UID + dedicated replies.
        run("iptables","-A","OUTPUT","-m","owner","--uid-owner",str(uid),"-p","tcp","-d","127.0.0.1","--dport",str(upport),"-m","conntrack","--ctstate","NEW,ESTABLISHED","-j","ACCEPT")
        run("iptables","-A","OUTPUT","-m","owner","--uid-owner",str(uid),"-p","tcp","--sport",str(front),"-m","conntrack","--ctstate","ESTABLISHED","--ctdir","REPLY","-j","ACCEPT")
        run("iptables","-A","OUTPUT","-m","owner","--uid-owner",str(uid),"-j","REJECT")
        run("ip6tables","-A","OUTPUT","-m","owner","--uid-owner",str(uid),"-j","REJECT")
        neg="""import socket,sys
for mode in ('rb','r+b'):
    try: open(sys.argv[1],mode)
    except PermissionError: pass
    else: raise SystemExit('private access allowed')
try: socket.create_connection(('127.0.0.1',int(sys.argv[2])),timeout=1)
except OSError: pass
else: raise SystemExit('other listener allowed')
print('UID_PRIVATE_AND_OTHER_LISTENER_DENIED=PASS')"""
        run(*priv,"python3","-c",neg,str(marker),str(otherport))
        template=pathlib.Path(__file__).with_name("nginx.conf.in").read_text()
        for k,v in {"MODULE":a.module,"RUN_DIR":str(runtime),"LISTEN_IP":"127.0.0.1","LISTEN_PORT":str(front),"CORE_PORT":str(upport)}.items():
            template=template.replace("@"+k+"@",v)
        assert "@" not in template
        conf=r/"nginx.conf";conf.write_text(template);conf.chmod(0o444)
        cmd=(*priv,a.nginx,"-e","stderr","-p",str(runtime),"-c",str(conf))
        run(*cmd,"-t")
        relay=subprocess.Popen(cmd,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True)
        sockets=[]
        try:
            def ready():
                if relay.poll() is not None: raise AssertionError("relay exited before ready")
                try: return (runtime/"relay.pid").read_text().strip()==str(relay.pid)
                except FileNotFoundError: return False
            wait_for(ready)
            status={line.split(":",1)[0]:line.split(":",1)[1].split() for line in pathlib.Path(f"/proc/{relay.pid}/status").read_text().splitlines() if ":" in line}
            assert status["Uid"]==[str(uid)]*4 and status["NoNewPrivs"]==["1"], (status["Uid"],status["NoNewPrivs"])
            assert int(status["CapEff"][0],16)==0
            print("RELAY_UID_NNP_CAP0=PASS",flush=True)
            with socket.create_connection(("127.0.0.1",front),timeout=3) as raw:
                with client.wrap_socket(raw,server_hostname="pilot.example.test") as tls:
                    tls.sendall(b"ping");assert tls.recv(4)==b"pong"
            assert sni==["pilot.example.test"] and len(peer)==1
            print("OPAQUE_MTLS_SNI_PEER=PASS",flush=True)
            # Eight idle clients, ninth must never reach upstream; idle expiry independent of TLS.
            start=time.monotonic()
            for _ in range(8):
                s=socket.create_connection(("127.0.0.1",front),timeout=2);s.settimeout(16);sockets.append(s)
            wait_for(lambda:len(counts)==9)
            with socket.create_connection(("127.0.0.1",front),timeout=2) as extra:
                extra.settimeout(3)
                try: assert extra.recv(1)==b""
                except ConnectionResetError: pass
            assert len(counts)==9
            print("CAP_8_NINTH_NO_UPSTREAM=PASS",flush=True)
            for s in sockets: assert s.recv(1)==b""
            elapsed=time.monotonic()-start
            assert 10<=elapsed<=16, elapsed
            print(f"INACTIVITY_12S=PASS elapsed={elapsed:.3f}",flush=True)
            for s in sockets:s.close()
            sockets.clear()
            # Fresh connection after release proves no stale capacity.
            with socket.create_connection(("127.0.0.1",front),timeout=3) as raw:
                with client.wrap_socket(raw,server_hostname="pilot.example.test") as tls:
                    tls.sendall(b"ping");assert tls.recv(4)==b"pong"
            assert len(peer)==2
            print("CAP_RECOVERY=PASS",flush=True)
        finally:
            for s in sockets:s.close()
            relay.terminate()
            try: relay.communicate(timeout=5)
            except subprocess.TimeoutExpired: relay.kill();relay.communicate();raise
            quit.set();up.close();other.close()
        assert relay.poll() is not None
        print("TEARDOWN=PASS CORE=0 AV=0 WAN=0",flush=True)

if __name__=="__main__":main()
