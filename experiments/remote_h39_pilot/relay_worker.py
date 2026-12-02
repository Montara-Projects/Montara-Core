"""Hosted-lab relay child, executed as dedicated unprivileged UID 65534.

Only the accepted H3.9a byte pump is imported. The stdin pipe is a local
test-control channel, not an exposed service. No credential content logged.
"""
import json
import os
from pathlib import Path
import socket
import stat
import sys
import time

UID=65534
UPSTREAM=28443
FORBIDDEN=28444

def need(ok):
    if not ok:raise RuntimeError("relay isolation boundary refused")

def send(value):
    print(json.dumps(value,sort_keys=True,separators=(",",":")),flush=True)

def probe(paths):
    need(os.getuid()==os.geteuid()==UID and os.getgid()==os.getegid()==UID and not os.getgroups())
    status=dict(line.split(":",1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    need(status["NoNewPrivs"].strip()=="1")
    need(all(int(status[k],16)==0 for k in ("CapInh","CapPrm","CapEff","CapBnd","CapAmb")))
    for path in paths:
        for mode in (os.O_RDONLY,os.O_WRONLY):
            try:fd=os.open(path,mode|os.O_NOFOLLOW)
            except PermissionError:continue
            else:
                os.close(fd);raise RuntimeError("private file accessible to relay")
    # The caller verifies this other listener really accepts connections.
    try:
        with socket.create_connection(("127.0.0.1",FORBIDDEN),timeout=2):pass
    except ConnectionRefusedError:pass
    else:raise RuntimeError("unauthorized upstream reachable")
    return {"uid_separate":True,"no_new_privs":True,"capabilities_zero":True,
            "private_read_write_denied":len(paths),"unauthorized_listener_denied":True}

def main():
    need(len(sys.argv)>=4 and sys.argv[1]=="focal-relay")
    here=Path(__file__).resolve().parent
    for p,mode in ((here,0o555),(here/"relay.py",0o444),(here/"relay_worker.py",0o444)):
        s=p.stat();need(s.st_uid==0 and stat.S_IMODE(s.st_mode)==mode)
    sys.path.insert(0,str(here))
    from relay import TcpRelay
    need(Path(sys.modules["relay"].__file__).resolve()==here/"relay.py")
    delay=float(sys.argv[2]);need(0<=delay<=100)
    paths=sys.argv[3:]
    evidence=probe(paths)
    started=time.process_time_ns()
    with TcpRelay(("127.0.0.1",UPSTREAM),delay_ms=delay,max_connections=16,
                  idle_timeout=10,lifetime=120) as relay:
        send({"ready":True,"port":relay.address[1],"isolation":evidence})
        for line in sys.stdin:
            command=line.strip()
            if command=="snapshot":send(relay.snapshot())
            elif command=="cut":send({"cut":relay.disconnect_all()})
            elif command=="close":break
            else:raise RuntimeError("unknown relay control")
    import resource
    send({"closed":True,"relay":relay.snapshot(),"process_cpu_ms":(time.process_time_ns()-started)/1e6,
          "process_peak_rss_bytes":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024})

if __name__=="__main__":main()
