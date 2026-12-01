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
        need(isinstance(ref,dict),"global single-running-job contract: claim not admitted")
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
            need(sys.platform=="linux" and len(links)==12,"Linux measurement complement only")
            # No repeat of prior negative, receipt, capacity or Mac tests.
            recipes=[self.recipe(l,c) for l,c in zip(links,ds)]
            time.sleep(3)
            clients=[(ds[i] if i%2==0 else rs[i]) for i in range(12)]
            db=self.config.sqlite_path
            for profile in ("legacy","attended"):
                wait_drained(server,relay);s0=server_snapshot(server);r0=relay.snapshot();t0=traffic(clients);res0=resource_sample()
                start=time.monotonic()+.2;cutoff=start+60;counts=[0]*12;errors=[0]*12
                m=Metrics()
                def idle(i,c):
                    rng=random.Random(9157+i)
                    time.sleep(max(0,start-time.monotonic())+rng.uniform(0,10))
                    failures=0
                    while time.monotonic()<cutoff:
                        counts[i]+=1
                        try:
                            with m.measure("discover"):need(c.discover()==[],"idle expected")
                            failures=0
                        except ChannelRejected:raise
                        except ChannelError:errors[i]+=1;failures+=1
                        if failures>=5:raise AssertionError("idle backoff exhausted")
                        time.sleep(min(max(0,cutoff-time.monotonic()),poll_delay(failures,rng.uniform,idle_profile=profile)))
                with ThreadPoolExecutor(max_workers=12) as pool:
                    fs=[pool.submit(idle,i,c) for i,c in enumerate(clients)]
                    for fut in fs:fut.result(timeout=75)
                wait_drained(server,relay)
                sr=delta(s0,server_snapshot(server));cl=delta(t0,traffic(clients))
                need(sum(counts)==sr["tls_attempts"]==cl["requests_sent"] and sum(errors)==sr["dispatch_busy"] and
                     sr["tls_failures"]==sr["peer_rejected"]==sr["pre_tls_rejected"]==0,"unclassified idle error")
                emit("IDLE",{"profile":profile,"seconds_per_link":60,"links":12,
                     "polls":sum(counts),"polls_direct":sum(counts[::2]),"polls_relay":sum(counts[1::2]),
                     "polls_per_link_hour":sum(counts)*3600/(12*60),"errors":sum(errors),
                     "discover":m.snapshot()["operations"]["discover"],"resource":resource_delta(res0,resource_sample()),
                     "server":sr,"relay":delta(r0,relay.snapshot()),"client":cl,"sqlite_wait":"NOT_MEASURED"})
                # 12 peers continue polling, exactly ONE running job globally.
                # Four sequential arrivals (two per path), two real renewal cycles each.
                # No mutation of domain clocks, no extra scheduler.
                stop=threading.Event();published={};observed={};records={}
                seen=[threading.Event() for _ in clients];release=[threading.Event() for _ in clients]
                start=time.monotonic()+.2;m2=Metrics();renew_metrics=Metrics();renew_by_route={"direct":[],"relay":[]};errs=[0]*12
                s0=server_snapshot(server);r0=relay.snapshot();t0=traffic(clients);res0=resource_sample()
                def poll(i,c):
                    rng=random.Random(3319+i)
                    if stop.wait(max(0,start-time.monotonic())+rng.uniform(0,10)):return
                    failures=0
                    while not stop.is_set():
                        try:
                            with m2.measure("discover"):rows=c.discover()
                            failures=0
                        except ChannelRejected:raise
                        except ChannelError:
                            errs[i]+=1;failures+=1;rows=[]
                        if rows:
                            need(len(rows)==1 and i in published and i not in observed,"unexpected assignment")
                            observed[i]=time.monotonic();records[i]=rows[0];seen[i].set()
                            need(release[i].wait(60),"fixture release")
                        if failures>=5:raise AssertionError("poll backoff exhausted")
                        if stop.wait(poll_delay(failures,rng.uniform,idle_profile=profile)):return
                arrivals=[];busy_checked=False
                with ThreadPoolExecutor(max_workers=12) as pool:
                    futures=[pool.submit(poll,i,c) for i,c in enumerate(clients)]
                    try:
                        # Same initial random phase in both profiles.
                        time.sleep(5)
                        for i in (0,1,2,3):
                            l=links[i];c=clients[i]
                            published[i]=time.monotonic()
                            ref=self.assign(l,recipes[i])
                            need(seen[i].wait(45),"assignment not discovered in bounded window")
                            row=records[i];need(row["ref"]==ref,"wrong attempt discovered")
                            arrivals.append((i,observed[i]-published[i]))
                            rec={**row,"envelope_sha256":envelope_digest(row["envelope"])}
                            lease=Lease(c,rec)
                            def measure_refresh():
                                t=time.monotonic_ns();ok=lease.refresh();elapsed=time.monotonic_ns()-t
                                renew_metrics.record("renew",elapsed,ok)
                                if ok:renew_by_route["direct" if i%2==0 else "relay"].append(elapsed/1e9)
                                return ok
                            # No retries inside a request; only explicit, spaced renewal attempts.
                            for k in range(2):
                                ok=measure_refresh()
                                if not ok:
                                    need(not lease.denied,"terminal renewal denial")
                                    time.sleep(5)
                                    need(measure_refresh(),"renewal did not recover")
                                need(not lease.stop(),"unexpected offline stop")
                                time.sleep(.25)
                            if i==0:
                                # Controlled busy renewal while another authenticated idle request
                                # occupies dispatch. Different peer, real relay, no nonce consumed.
                                entered=threading.Event();resume=threading.Event();original=self.core.channel.dispatch
                                fp=links[11]["cert"][2]
                                def hold(cert,op,body):
                                    if cert==fp and op=="discover":
                                        entered.set();need(resume.wait(4),"held request release")
                                    return original(cert,op,body)
                                last,grant=lease.last,lease.grant
                                with patch.object(self.core.channel,"dispatch",side_effect=hold):
                                    # The independently polling peer 11 will enter on its next real poll.
                                    need(entered.wait(35),"busy renewal fixture not reached")
                                    try:
                                        before=nonces(db);started=server.snapshot()["dispatch_busy"]
                                        need(not lease.refresh() and not lease.denied and lease.last==last and lease.grant==grant,
                                             "busy renewed or invalidated authorization")
                                        need(server.snapshot()["dispatch_busy"]>=started+1 and nonces(db)==before,"busy consumed nonce")
                                    finally:resume.set()
                                time.sleep(5)
                                need(measure_refresh() and not lease.stop(),"explicit renewal recovery")
                                busy_checked=True
                                print("RENEW_BUSY_NO_EXTENSION_RECOVERY=PASS",flush=True)
                            self.cancel(l,ref);release[i].set()
                            time.sleep(.5)
                    finally:
                        stop.set()
                        for e in release:e.set()
                    for fut in futures:fut.result(timeout=15)
                wait_drained(server,relay)
                sr=delta(s0,server_snapshot(server))
                need(busy_checked and sr["tls_failures"]==sr["peer_rejected"]==sr["pre_tls_rejected"]==0,
                     "unexpected transport rejection")
                emit("ARRIVAL_RENEW",{"profile":profile,"links":12,"max_active_jobs":1,
                      "arrival_all":stats([v for _,v in arrivals]),"arrival_direct":stats([v for i,v in arrivals if i%2==0]),
                      "arrival_relay":stats([v for i,v in arrivals if i%2==1]),
                      "arrival_upper_bound_includes_create_claim_assign":True,
                      "renew":renew_metrics.snapshot()["operations"]["renew"],
                      "renew_direct":stats(renew_by_route["direct"]),"renew_relay":stats(renew_by_route["relay"]),
                      "poll_errors":sum(errs),"discover":m2.snapshot()["operations"]["discover"],
                      "resource":resource_delta(res0,resource_sample()),"server":sr,
                      "relay":delta(r0,relay.snapshot()),"client":delta(t0,traffic(clients)),
                      "sqlite_wait":"NOT_MEASURED","renew_cycles":"explicit stress samples, not 30s schedule"})
                time.sleep(3)
            wait_drained(server,relay)
            with closing(sqlite3.connect(db)) as c:
                need(c.execute("SELECT count(*) FROM jobs WHERE state='running'").fetchone()==(0,),"active jobs remain")
                need(c.execute("SELECT count(*) FROM companion_deliveries WHERE receipt IS NOT NULL").fetchone()==(0,),"unexpected receipt")
            need(server.snapshot()["peak_active"]<=16 and relay.snapshot()["max_active"]<=16,"admission cap")
            need(server.snapshot()["dispatch_started"]==server.snapshot()["dispatch_finished"],"dispatch not drained")
            print("H39_MEASUREMENT_COMPLEMENT=PASS; AV_RENDERS=0; REEXECUTIONS=0",flush=True)

if __name__=="__main__":
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted","runner only")
    need(sys.flags.isolated and sys.flags.dont_write_bytecode,"isolated interpreter")
    case=Gate("runTest")
    result=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([case]))
    need(result.wasSuccessful(),"H39 joint failed")
    need(not case.root.exists() and not case.browser_thread.is_alive(),"fixture teardown")
    print("H39_TEARDOWN=PASS",flush=True)
