"""CI-only root peer, using the exact Efrain Server/Supervisor.
The network is a double: PR101 and the IPC successor already proved kernel
and UFW reconciliation. Never use this fixture on a deployed host.
"""
from contextlib import nullcontext
import json
import os
from pathlib import Path
import select
import sys
import time

assert os.geteuid()==0 and os.environ.get("H44_ADMISSION_FIXTURE")=="1"
sys.path.insert(0,sys.argv[1])
import h44_admission_ipc as ipc
import h44_admission_supervisor as sup


class Network:
    def __init__(self):
        self.live=set()
        self.stopped=False
    def reconcile(self,desired):
        assert not self.stopped
        self.live=set(desired)
        return self.live.copy()
    def deny(self):
        self.live.clear()
    def stop_origin(self):
        self.stopped=True


class Counting(sup.Supervisor):
    def __init__(self,**kw):
        self.counts={"admit":0,"confirm":0,"retire":0}
        super().__init__(**kw)
    def admit(self,event):
        result=super().admit(event); self.counts["admit"]+=1
        return result
    def confirm(self,event):
        result=super().confirm(event); self.counts["confirm"]+=1
        return result
    def retire(self,event):
        result=super().retire(event); self.counts["retire"]+=1
        return result


def main():
    uid,gid=int(sys.argv[2]),int(sys.argv[3])
    plan=json.loads(Path(sys.argv[4]).read_text())
    cutoff=int(plan["cutoff"])
    assert 0<cutoff-time.time()<600 and not ipc.PATH.parent.exists()
    plans=[sup.Plan(sup.Scope(p["owner"],p["project"],p["association_id"]),p["mode"],p["device_id"])
           for p in plan["admission"]["plans"]]
    net=Network()
    supervisor=Counting(window_id=plan["admission"]["window_id"],plans=plans,cutoff=cutoff,network=net)
    server=ipc.Server(core_uid=uid,core_gid=gid,supervisor=supervisor,transaction=nullcontext,
                      guard=lambda:time.time()<cutoff)
    if plan["fault"]=="drop-confirm":
        send=ipc.send_status
        def drop(conn,status):
            if status=="active":
                raise BrokenPipeError()
            return send(conn,status)
        ipc.send_status=drop
    server.open()
    print("IPC_FIXTURE_READY",flush=True)
    try:
        while time.time()<cutoff:
            if select.select([sys.stdin],[],[],0)[0]:
                if sys.stdin.readline()=="stop\n":
                    break
                raise RuntimeError("fixture control refused")
            try:
                server.step()
            except sup.Stopped:
                break
    finally:
        try:
            supervisor.close()
        finally:
            server.close()
        assert net.stopped and not net.live and not ipc.PATH.exists()
        print(json.dumps({"counts":supervisor.counts,"closed":True}),flush=True)


if __name__=="__main__":
    main()
