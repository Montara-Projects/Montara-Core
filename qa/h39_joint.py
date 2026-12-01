"""H3.9a integrated QA only. Synthetic metadata, actual TLS/Core/relay, no AV."""
import hashlib
import json
import os
from pathlib import Path
import random
import socket
import sqlite3
import sys
import sysconfig
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from unittest.mock import patch
from uuid import uuid4

def need(ok, msg):
    if not ok:
        raise AssertionError(msg)

source=Path(sys.argv[1]).resolve()
sys.path[:0]=[str(source/p) for p in ("experiments/companion_h3_3","experiments/companion_h3_2",
                                      "experiments/remote_h39_lab","tests")]
import montara_core
need(Path(montara_core.__file__).resolve().is_relative_to(Path(sysconfig.get_path("purelib")).resolve()),"installed Core required")
from test_companion_remote_channel import RemoteChannelTests, service_cert, SERVICE, NamedConnection
from test_companion_channel import make_ca, make_cert
from test_oidc_http import TestIdP
from montara_core.bootstrap.channel import create_remote_channel_server, RemoteLimits
from montara_core.domain.companion import envelope_digest
from montara_core.domain.execution import canonical_json, stage_semantics
from client import LifecycleClient, RemoteService, ChannelError, ChannelRejected, ResponseLost
from pairing import PairingClient, persist_scope
from lifecycle import State, SHORT_LAYOUT, Lease, installation_lock, run_once, read, poll_delay
from route_lab import route_lab, server_snapshot
from metrics import Metrics, resource_sample, resource_delta

def emit(name,data):
    print(name+"="+json.dumps(data,sort_keys=True,separators=(",",":")),flush=True)

def private_dir(p):
    p.mkdir(mode=0o700)
    return p

def file(p,data):
    with p.open("xb") as f:f.write(data)
    p.chmod(0o600)
    return p

def nonces(db):
    with closing(sqlite3.connect(db)) as c:
        return sum(c.execute("SELECT count(*) FROM "+t).fetchone()[0] for t in ("channel_nonces","lifecycle_nonces"))

def wait_drained(server, relay):
    end=time.monotonic()+3
    while time.monotonic()<end:
        if server.snapshot()["active"]==0 and relay.snapshot()["active"]==0:return
        time.sleep(.02)
    raise AssertionError("sockets did not drain")

def delta(before,after):
    return {k:after[k]-before[k] for k in before if k not in ("active","peak_active","tracked_peers","max_active","max_connections","max_pending_bytes_per_connection","delay_ms_per_chunk_direction","accept_cpu_ns")}

def traffic(clients):
    return {k:sum(c.traffic[k] for c in clients) for k in ("requests_sent","responses_read","metadata_tx","metadata_rx","receipt_rx")}

def stats(values):
    import math
    v=sorted(values)
    return {"n":len(v),"p95_ms":round(v[max(0,math.ceil(.95*len(v))-1)]*1000,3) if v else None,
            "max_ms":round(v[-1]*1000,3) if v else None}

class Gate(RemoteChannelTests):
    @classmethod
    def setUpClass(cls):
        tmp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        root=Path(tmp.name).resolve()
        ca=make_ca(root,"qa-ca")
        foreign=make_ca(root,"qa-foreign")
        cls.ca=ca[2];cls.foreign_ca=foreign[2]
        cls.server_cert=make_cert(root,"legacy",ca,server=True)
        cls.service_cert=service_cert(root,"service",ca)
        cls.credentials=[make_cert(root,"device-"+str(i),ca) for i in range(12 if sys.platform=="linux" else 2)]
        cls.a,cls.b=cls.credentials[:2]
        cls.idp=TestIdP(root)
        cls.idp.browser_enabled=True
        cls.addClassCleanup(cls.idp.close)

    def start_channel(self):
        self.servers=[]
        self.remote_server=self.remote(limits=RemoteLimits())
        from montara_core.bootstrap.channel import create_channel_server
        self.legacy=self.serve(create_channel_server(self.core,*self.server_cert[:2],self.ca))
        self.channel_port=self.legacy.server_port

    def link(self,i,route):
        root=private_dir(self.root.resolve()/("cred-"+str(i)))
        cert=self.credentials[i]
        for src,n in zip(cert[:2],("device.crt","device.key")):file(root/n,src.read_bytes())
        cookie,context,owner=(self.cookie_a,self.context_a,self.owner_a) if i%2==0 else (self.cookie_b,self.context_b,self.owner_b)
        project=(self.project_a if i==0 else self.project_b if i==1 else
                 self.core.projects.create_project(owner,"qa-"+str(i)).id)
        service=RemoteService(route.service_name,route.service_port)
        p=PairingClient(route.host,route.port,self.ca,root/"device.crt",root/"device.key",remote_service=service)
        challenge=p.start()
        kw=dict(cookie=cookie,context=context)
        need(self.preview(challenge,**kw)["fingerprint"]==p.fingerprint,"pair fingerprint")
        approval=self.approve(challenge,project=project,**kw)
        scope=p.confirm(approval,expected_project=project,expected_origin=self.settings.public_origin,expected_environment="isolated")
        persist_scope(root,scope,p.fingerprint)
        return dict(root=root,scope=scope,owner=owner,kw=kw,cert=cert)

    def peer(self,link,route,legacy=False,ca=None):
        opts={} if legacy else {"remote_service":RemoteService(route.service_name,route.service_port)}
        c=LifecycleClient(route.host,route.port,ca or self.ca,link["root"]/"device.crt",link["root"]/"device.key",link["scope"],timeout=5,**opts)
        need(c.hello()["scope"]==link["scope"],"exact scope")
        return c

    def recipe(self,link,c,state=None):
        ids=[]
        for n,kind in (("camera.mp4","video"),("master.wav","audio")):
            data=("synthetic-"+n).encode()
            if state is None:
                result=c.register_original(str(uuid4()),kind,hashlib.sha256(data).hexdigest(),len(data))
            else:
                d=link["root"];p=file(d/n,data);sel=str(uuid4())
                state.selection(sel,p,kind,True);result=state.register(c,sel)
            ids.append(result["representation_id"])
        return self.browser_post("save-recipe",{"project_id":link["scope"]["project"],"expected_revision":None,
           "master":ids[1],"shots":[{"representation_id":ids[0],"start_ms":0,"end_ms":1000}],"consent":True},**link["kw"])["id"]

    def assign(self,link,recipe):
        key="qa-"+uuid4().hex
        j=self.browser_post("create-job",{"project_id":link["scope"]["project"],"key":key,"recipe_id":recipe,"consent":True},**link["kw"])
        ref=self.browser_post("claim",{"job_id":j["id"],"consent":True},**link["kw"])
        self.browser_post("assign",{"device_id":link["scope"]["device"],"ref":ref,"request_id":key,"consent":True},**link["kw"])
        return ref

    def cancel(self,link,ref):
        self.core.jobs.cancel(link["owner"],ref["job_id"],ref["generation"],ref["id"])

    def runTest(self):
        server=self.remote_server
        with route_lab(server.server_address) as (direct,relayed,relay):
            links=[]; ds=[]; rs=[]
            for i in range(len(self.credentials)):
                l=self.link(i,direct if i%2==0 else relayed);links.append(l)
                ds.append(self.peer(l,direct));rs.append(self.peer(l,relayed))
                time.sleep(.32)
            need(len({x["scope"]["device"] for x in links})==len(links),"distinct devices")
            wait_drained(server,relay)
            if sys.platform=="darwin":
                need(ds[0].discover()==rs[0].discover()==ds[1].discover()==rs[1].discover()==[],"Mac direct/relay discovery")
                legacy=self.peer(links[0],type(direct)("127.0.0.1",self.legacy.server_port,SERVICE,443),legacy=True)
                need(legacy.discover()==[],"Mac legacy")
                print("MAC_NATIVE_DIRECT_RELAY_LEGACY=PASS; AV_RENDERS=0",flush=True)
                return
            base=private_dir(self.root.resolve()/"state")
            sa=State(base,links[0]["scope"],workspace_layout=SHORT_LAYOUT)
            ea=private_dir(self.root.resolve()/"output")
            with installation_lock(sa.install):
                sa.destination(ea,True);recipe=self.recipe(links[0],ds[0],sa)
            ref=self.assign(links[0],recipe)
            item=ds[0].discover()[0]
            need(rs[0].discover()==[item],"same assignment across routes")
            with self.assertRaises(ChannelRejected) as denied:rs[1].status(ref)
            need(denied.exception.status==403 and rs[1].discover()==[],"scope isolation")
            wait_drained(server,relay)
            # Relevant relay authority negative: forwarded identity and wrong CA never dispatch.
            pre=server.snapshot()["dispatch_started"];before=nonces(self.config.sqlite_path)
            conn=NamedConnection((relayed.host,relayed.port),SERVICE,self.context(links[0]["cert"]))
            try:
                conn.request("POST","/companion/v1/hello",json.dumps(self.hello_body()).encode(),
                             {"Host":SERVICE,"Content-Type":"application/json","X-Client-Cert":"fake"})
                response=conn.getresponse();need(response.status==403,"forged identity")
                response.read()
            finally:conn.close()
            with self.assertRaises(ChannelError):self.peer(links[0],relayed,ca=self.foreign_ca)
            wait_drained(server,relay)
            need(server.snapshot()["dispatch_started"]==pre and nonces(self.config.sqlite_path)==before,"negative reached authority")
            time.sleep(2)
            # Actual in-flight relay disconnect, and busy at the same time. No retry.
            entered=threading.Event();resume=threading.Event();original=self.core.channel.dispatch
            fingerprint=links[0]["cert"][2]
            def hold(cert,op,body):
                if cert==fingerprint and op=="status":
                    entered.set();need(resume.wait(4),"fixture release")
                return original(cert,op,body)
            with patch.object(self.core.channel,"dispatch",side_effect=hold),ThreadPoolExecutor(max_workers=1) as pool:
                future=pool.submit(rs[0].status,ref)
                try:
                    need(entered.wait(2),"in-flight status")
                    before=nonces(self.config.sqlite_path);tx=ds[1].traffic["requests_sent"]
                    with self.assertRaises(ChannelError) as busy:ds[1].discover()
                    need(not isinstance(busy.exception,ChannelRejected) and ds[1].traffic["requests_sent"]==tx+1,"503 mapping/replay")
                    need(nonces(self.config.sqlite_path)==before,"busy consumed nonce")
                    need(relay.disconnect_all()>=1,"no live relay to cut")
                finally:resume.set()
                with self.assertRaises(ChannelError):future.result(timeout=6)
            wait_drained(server,relay)
            need(ds[0].status(ref)["state"]=="running" and rs[1].discover()==[],"reconnect explicit")
            print("RELAY_PEER_HOST_SCOPE_BUSY_CUT=PASS; NO_AUTOMATIC_RETRY=PASS",flush=True)
            # Controlled shared quota across both routes, separate listener; default limits unchanged for metrics.
            quota=self.remote(limits=RemoteLimits(peer_rate=.1,peer_burst=1,peer_idle_seconds=10))
            with route_lab(quota.server_address) as (qd,qr,qrelay):
                qc=self.peer(links[1],qd)
                before=nonces(self.config.sqlite_path)
                with self.assertRaises(ChannelError) as limited:self.peer(links[1],qr)
                need(not isinstance(limited.exception,ChannelRejected) and nonces(self.config.sqlite_path)==before,
                     "shared quota/replay")
                need(quota.snapshot()["peer_rejected"]==1,"shared peer rate")
            print("SHARED_PEER_RATE_ACROSS_ROUTES=PASS",flush=True)
            time.sleep(3)
            payload=b"QA synthetic candidate, NOT MP4"
            calls=[]
            def execute(spec,*,stop_requested):
                need(not stop_requested(),"authority lost")
                calls.append(1)
                work=private_dir(spec.workspace/"engine")
                file(work/"candidate.mp4",payload)
                sem=stage_semantics()
                candidate={"sha256":hashlib.sha256(payload).hexdigest(),"size_bytes":len(payload),
                           "engine_version":sem["engine_version"],"engine_revision":sem["engine_revision"]}
                manifest={"schema":2,"job_id":spec.job_id,"task_id":spec.task_id,"attempt_id":spec.attempt_id,
                          "generation":spec.generation,"recipe_revision_id":spec.recipe_revision_id,
                          "snapshot_sha256":spec.snapshot_sha256,"stage_semantics":sem,"candidate":candidate}
                file(work/"candidate-manifest.json",canonical_json(manifest).encode())
                return type("Candidate",(),candidate)()
            commit=rs[0].commit
            with patch.object(rs[0],"commit",side_effect=lambda *a,**kw:commit(*a,**kw,discard_response=True)):
                with installation_lock(sa.install),self.assertRaises(ResponseLost):
                    run_once(rs[0],sa,execute)
            need(not list(ea.glob("*.mp4")) and len(calls)==1,"premature publication")
            time.sleep(2)
            fresh=self.peer(links[0],direct)
            with installation_lock(sa.install):
                out=run_once(fresh,State(base,links[0]["scope"],workspace_layout=SHORT_LAYOUT),
                             lambda *a,**kw:need(False,"unexpected reexecution"))
            need(out.read_bytes()==payload and len(calls)==1 and
                 read(sa.reservations,ref["id"]+".released")=={"reason":"published"},"same attempt recovery")
            g=fresh.issue_receipt(ref,item["request_id"]);receipt=fresh.read_receipt(ref,g)
            legacy=self.peer(links[0],type(direct)("127.0.0.1",self.legacy.server_port,SERVICE,443),legacy=True)
            g=legacy.issue_receipt(ref,item["request_id"]);need(legacy.read_receipt(ref,g)==receipt,"legacy receipt")
            with closing(sqlite3.connect(self.config.sqlite_path)) as db:
                need(db.execute("SELECT count(*) FROM companion_deliveries WHERE receipt IS NOT NULL").fetchone()==(1,),"unique receipt")
                need(db.execute("SELECT count(*) FROM media_locations").fetchone()==(0,) and
                     db.execute("SELECT count(*) FROM artifact_publications").fetchone()==(0,),"media unexpectedly stored")
            need((links[0]["root"]/"camera.mp4").read_bytes()==b"synthetic-camera.mp4" and
                 (links[0]["root"]/"master.wav").read_bytes()==b"synthetic-master.wav","originals changed")
            print("CROSS_ROUTE_ACK_RECOVERY_LEGACY_RECEIPT=PASS; RECEIPTS=1; AV_RENDERS=0; REEXECUTIONS=0",flush=True)
            time.sleep(3)
            # Same default limits, identical idle requests. Four synchronized rounds per size/path.
            for n in (1,4,12):
                for label,clients in (("direct",ds[:n]),("relay",rs[:n])):
                    wait_drained(server,relay);s0=server_snapshot(server);r0=relay.snapshot();t0=traffic(clients);res0=resource_sample()
                    measure=Metrics()
                    def request(c,barrier):
                        barrier.wait()
                        try:
                            with measure.measure("discover"):need(c.discover()==[],"idle expected")
                        except ChannelError:pass
                    with ThreadPoolExecutor(max_workers=n) as pool:
                        for _ in range(4):
                            barrier=threading.Barrier(n,timeout=5)
                            fs=[pool.submit(request,c,barrier) for c in clients]
                            for f in fs:f.result(timeout=12)
                            time.sleep(.28)
                    wait_drained(server,relay)
                    emit("CAPACITY",{"route":label,"links":n,"rounds":4,"metrics":measure.snapshot()["operations"]["discover"],
                        "resource":resource_delta(res0,resource_sample()),"server":delta(s0,server_snapshot(server)),
                        "relay":delta(r0,relay.snapshot()),"client":delta(t0,traffic(clients)),
                        "peak_active_cumulative":server.snapshot()["peak_active"],"sqlite_wait":"NOT_MEASURED"})
                    time.sleep(1)
            recipes=[recipe]+[self.recipe(l,c) for l,c in zip(links[1:],ds[1:])]
            time.sleep(3)
            clients=[(ds[i] if i%2==0 else rs[i]) for i in range(12)]
            # Actual wall-clock idle cadence with same peers/routes, same RNG seeds and duration.
            # Publish one job per peer after 60s; sample visibility to first positive poll.
            for profile in ("legacy","attended"):
                wait_drained(server,relay);s0=server_snapshot(server);r0=relay.snapshot();t0=traffic(clients);res0=resource_sample()
                start=time.monotonic()+.2;cutoff=start+60;published={};observed={};counts=[0]*12;errors=[0]*12
                records={};metrics=Metrics()
                def poll(i,c):
                    rng=random.Random(9157+i)
                    time.sleep(max(0,start-time.monotonic())+rng.uniform(0,10))
                    failures=0
                    while time.monotonic()<cutoff+60:
                        t=time.monotonic()
                        try:
                            with metrics.measure("discover"):rows=c.discover()
                            failures=0
                        except ChannelRejected:raise
                        except ChannelError:
                            errors[i]+=1;failures+=1;rows=[]
                        if t<cutoff:counts[i]+=1
                        if rows:
                            need(len(rows)==1 and i in published,"unexpected discovery")
                            observed[i]=time.monotonic();records[i]=rows[0];return
                        if failures>=5:raise AssertionError("idle backoff exhausted")
                        time.sleep(poll_delay(failures,rng.uniform,idle_profile=profile))
                    raise AssertionError("assignment not discovered in bounded window")
                with ThreadPoolExecutor(max_workers=12) as pool:
                    futures=[pool.submit(poll,i,c) for i,c in enumerate(clients)]
                    time.sleep(max(0,cutoff-time.monotonic()))
                    for i,l in enumerate(links):
                        # Before publication gives a conservative upper-bound incl. local owner call.
                        published[i]=time.monotonic()
                        rr=self.assign(l,recipes[i])
                        # Store separately to avoid racing the consumer's first poll.
                        l["current_ref"]=rr
                    for f in futures:f.result(timeout=65)
                wait_drained(server,relay)
                arrivals=[observed[i]-published[i] for i in range(12)]
                need(all(records[i]["ref"]==links[i]["current_ref"] for i in range(12)),"wrong attempt discovered")
                emit("IDLE",{"profile":profile,"seconds_per_link":60,"links":12,
                     "idle_requests":sum(counts),"idle_direct":sum(counts[::2]),"idle_relay":sum(counts[1::2]),
                     "requests_per_link_hour":sum(counts)*3600/(12*60),"errors_whole_phase":sum(errors),
                     "arrival_all":stats(arrivals),"arrival_direct":stats(arrivals[::2]),"arrival_relay":stats(arrivals[1::2]),
                     "discover":metrics.snapshot()["operations"]["discover"],"resource":resource_delta(res0,resource_sample()),
                     "server":delta(s0,server_snapshot(server)),"relay":delta(r0,relay.snapshot()),"client":delta(t0,traffic(clients)),
                     "sqlite_wait":"NOT_MEASURED"})
                # Actual complete renewal cycles under one-slot dispatch, normal staggered then synchronized burst.
                leases=[]
                for i,c in enumerate(clients):
                    row=records[i];rec={**row,"envelope_sha256":envelope_digest(row["envelope"])}
                    leases.append(Lease(c,rec))
                for label in ("staggered","burst"):
                    m=Metrics();s0=server_snapshot(server);r0=relay.snapshot();t0=traffic(clients);res0=resource_sample()
                    def renew(i,barrier=None):
                        if barrier:barrier.wait()
                        start=time.monotonic_ns();ok=leases[i].refresh()
                        m.record("renew",time.monotonic_ns()-start,ok)
                        return ok
                    if label=="staggered":
                        ok=[]
                        for i in range(12):
                            ok.append(renew(i));time.sleep(.12)
                    else:
                        barrier=threading.Barrier(12,timeout=5)
                        with ThreadPoolExecutor(max_workers=12) as pool:
                            fs=[pool.submit(renew,i,barrier) for i in range(12)]
                            ok=[f.result(timeout=20) for f in fs]
                    wait_drained(server,relay)
                    emit("RENEW",{"profile":profile,"mode":label,"attempts":12,"success":sum(ok),
                         "metrics":m.snapshot()["operations"]["renew"],"resource":resource_delta(res0,resource_sample()),
                         "server":delta(s0,server_snapshot(server)),"relay":delta(r0,relay.snapshot()),"client":delta(t0,traffic(clients)),
                         "sqlite_wait":"NOT_MEASURED"})
                    if label=="staggered":need(all(ok),"staggered renewal failed")
                    else:
                        # Watch retry spacing, no altered clock/grant. Stagger to show recoverable pressure, not automatic retry.
                        time.sleep(5)
                        recovered=0
                        for i,good in enumerate(ok):
                            if not good:
                                need(leases[i].refresh() and not leases[i].stop(),"renewal did not recover")
                                recovered+=1;time.sleep(.12)
                        emit("RENEW_RECOVERY",{"profile":profile,"recovered_after_5s_and_stagger":recovered})
                for l in links:self.cancel(l,l["current_ref"])
                time.sleep(3)
            wait_drained(server,relay)
            emit("FINAL_COUNTERS",{"server":server_snapshot(server),"relay":relay.snapshot(),"sqlite_wait":"NOT_MEASURED"})
            need(server.snapshot()["peak_active"]<=16 and relay.snapshot()["max_active"]<=16,"admission cap")
            need(server.snapshot()["dispatch_started"]==server.snapshot()["dispatch_finished"],"dispatch not drained")
            print("H39_JOINT=PASS; AV_RENDERS=0; REEXECUTIONS=0",flush=True)

if __name__=="__main__":
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted","runner only")
    need(sys.flags.isolated and sys.flags.dont_write_bytecode,"isolated interpreter")
    case=Gate("runTest")
    result=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([case]))
    need(result.wasSuccessful(),"H39 joint failed")
    need(not case.root.exists() and not case.browser_thread.is_alive(),"fixture teardown")
    print("H39_TEARDOWN=PASS",flush=True)
