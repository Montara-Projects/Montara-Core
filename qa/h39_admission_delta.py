"""Availability delta only: exact PR50 + bounded admission, real TLS/SQLite.

No media, Engine, historical QA matrix, sustained WAN or product deployment.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import sqlite3
import sys
import sysconfig
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

source=Path(sys.argv[1]).resolve()
sys.path[:0]=[str(source/p) for p in ("experiments/companion_h3_3","experiments/companion_h3_2",
                                      "experiments/remote_h39_lab","tests")]
import montara_core
from test_companion_remote_channel import RemoteChannelTests, service_cert, SERVICE
from test_companion_channel import make_ca, make_cert
from test_oidc_http import TestIdP
from montara_core.bootstrap.channel import RemoteLimits
from montara_core.domain.companion import envelope_digest
from client import LifecycleClient, RemoteService, ChannelError, ChannelRejected, ResponseLost
from lifecycle import Lease
from route_lab import route_lab
from metrics import Metrics, connection_factory, resource_sample, resource_delta

def emit(name,data):
    print(name+"="+json.dumps(data,sort_keys=True,separators=(",",":")),flush=True)

def stats(values):
    v=sorted(values)
    return {"n":len(v),"p95_ms":round(v[max(0,math.ceil(.95*len(v))-1)]*1000,3),
            "max_ms":round(v[-1]*1000,3)}

class Gate(RemoteChannelTests):
    @classmethod
    def setUpClass(cls):
        tmp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        root=Path(tmp.name).resolve()
        ca=make_ca(root,"admission-ca")
        cls.ca=ca[2]
        cls.server_cert=make_cert(root,"legacy",ca,server=True)
        cls.service_cert=service_cert(root,"service",ca)
        cls.credentials=[make_cert(root,"device-"+str(i),ca) for i in range(12)]
        cls.a,cls.b=cls.credentials[:2]
        cls.idp=TestIdP(root)
        cls.idp.browser_enabled=True
        cls.addClassCleanup(cls.idp.close)

    def setup_links(self):
        links=[]
        for i,cert in enumerate(self.credentials):
            root=self.root/("cred-"+str(i))
            root.mkdir(mode=0o700)
            for src,n in zip(cert[:2],("device.crt","device.key")):
                dest=root/n
                dest.write_bytes(src.read_bytes())
                dest.chmod(0o600)
            owner,cookie,context,project=(
                (self.owner_a,self.cookie_a,self.context_a,self.project_a) if i%2==0 else
                (self.owner_b,self.cookie_b,self.context_b,self.project_b))
            if i>=2:
                project=self.core.projects.create_project(owner,"device-"+str(i)).id
            scope=self.pair(cert,project=project,cookie=cookie,context=context)
            links.append((root,scope))
        return links

    def clients(self,links,route):
        result=[]
        for root,scope in links:
            c=LifecycleClient(route.host,route.port,self.ca,root/"device.crt",root/"device.key",scope,
                              timeout=5,remote_service=RemoteService(route.service_name,route.service_port))
            self.assertEqual(c.hello()["scope"],scope)
            result.append(c)
        return result

    def wave(self,clients,active=None):
        barrier=threading.Barrier(len(clients),timeout=5)
        def work(i):
            barrier.wait()
            start=time.monotonic()
            try:
                if i==0 and active is not None:
                    self.assertTrue(active())
                else:
                    rows=clients[i].discover()
                    self.assertEqual(len(rows),1 if i==0 and self.running else 0)
                return True,time.monotonic()-start
            except ChannelRejected:
                raise
            except ChannelError:
                return False,time.monotonic()-start
        with ThreadPoolExecutor(max_workers=len(clients)) as pool:
            return list(pool.map(work,range(len(clients))))

    def runTest(self):
        links=self.setup_links()
        self.assertEqual(len({scope["device"] for _,scope in links}),12)
        ref,req=self.assignment(links[0][1])
        self.running=True
        server=self.remote(limits=RemoteLimits(dispatch_wait=1))
        store=self.core.identity
        self.assertIs(store,self.core.channel._store)
        db=self.config.sqlite_path
        measurements=Metrics()
        factory=connection_factory(measurements)
        # Instrument the actual Core store instance, not a second DB or global sqlite3.
        def instrumented():
            return sqlite3.connect(db,timeout=5.0,factory=factory)
        with patch.object(store,"_open_connection",side_effect=instrumented), route_lab(server.server_address) as (direct,relayed,relay):
            direct_clients=self.clients(links,direct)
            time.sleep(1)
            relay_clients=self.clients(links,relayed)
            time.sleep(1)
            env=direct_clients[0].discover()[0]["envelope"]
            record={"ref":ref,"request_id":req,"envelope":env,"envelope_sha256":envelope_digest(env)}
            leases=[]
            for route,clients in (("direct",direct_clients),("relay",relay_clients)):
                before=server.snapshot(); resources=resource_sample()
                successful=[]; errors=0
                for _ in range(4):
                    for ok,duration in self.wave(clients):
                        if ok:successful.append(duration)
                        else:errors+=1
                    time.sleep(1)  # distinct waves, do not manufacture global rate overflow
                self.assertGreaterEqual(len(successful),46)
                self.assertLessEqual(stats(successful)["p95_ms"],1000)
                lease=Lease(clients[0],record)
                self.assertTrue(lease.refresh())
                renew=[]
                for _ in range(2):
                    result=self.wave(clients,active=lease.refresh)
                    self.assertTrue(result[0][0])
                    self.assertTrue(all(ok for ok,_ in result))
                    self.assertFalse(lease.stop())
                    renew.append(result[0][1])
                    time.sleep(1)
                self.assertLessEqual(stats(renew)["max_ms"],3000)
                leases.append(lease)
                after=server.snapshot()
                counters={k:after[k]-before[k] for k in (
                    "tls_attempts","tls_successes","tls_failures","pre_tls_rejected","peer_rejected",
                    "dispatch_started","dispatch_busy","dispatch_waited","dispatch_wait_timeouts",
                    "dispatch_wait_seconds","dispatch_seconds")}
                self.assertEqual(counters["tls_failures"],0)
                self.assertEqual(counters["pre_tls_rejected"],0)
                self.assertEqual(counters["peer_rejected"],0)
                self.assertEqual(counters["dispatch_busy"],errors)
                emit("ADMISSION_BURST",{"route":route,"links":12,"attempts":48,"success":len(successful),
                     "errors":errors,"discover":stats(successful),"renewal_cycles":stats(renew),
                     "server":counters,"peak_waiting":after["peak_dispatch_waiting"],
                     "resource":resource_delta(resources,resource_sample())})
            # Test a genuine held SQLite writer, not a fake dispatch sleep.
            # Idle peer enters and waits on BEGIN; active peer must time out in FIFO.
            lease=leases[-1]
            last,grant=lease.last,lease.grant
            traffic=lease.client.traffic["requests_sent"]
            start_count=server.snapshot()["dispatch_started"]
            before_nonce=self.nonce_count()
            before_timeout=server.snapshot()["dispatch_wait_timeouts"]
            with closing(sqlite3.connect(db,timeout=5)) as writer, ThreadPoolExecutor(max_workers=1) as pool:
                writer.execute("BEGIN IMMEDIATE")
                future=pool.submit(direct_clients[1].discover)
                try:
                    self.wait_counter(server,lambda s:s["dispatch_started"]==start_count+1 and s["dispatch_active"]==1)
                    self.assertFalse(lease.refresh())
                    self.assertFalse(lease.denied)
                    self.assertEqual((lease.last,lease.grant),(last,grant))
                    self.assertEqual(lease.client.traffic["requests_sent"],traffic+1)
                    self.assertEqual(self.nonce_count(),before_nonce)
                    self.assertEqual(server.snapshot()["dispatch_wait_timeouts"],before_timeout+1)
                finally:
                    writer.rollback()
                self.assertEqual(future.result(timeout=5),[])
            self.assertTrue(lease.refresh())
            self.assertFalse(lease.stop())
            self.assertEqual(lease.record["ref"],ref)
            sql=measurements.snapshot()["operations"]
            self.assertGreaterEqual(sql["sqlite_begin_immediate"]["successful"]["max_ms"],800)
            emit("SQLITE_ACTUAL_CORE",sql)
            print("RENEW_WAIT_TIMEOUT_NO_NONCE_NO_EXTENSION_EXPLICIT_RECOVERY=PASS",flush=True)
            # Revalidation after queue: revoke a queued device before it obtains
            # the slot; mTLS proof alone must not confer continuing authority.
            entered=threading.Event()
            resume=threading.Event()
            original=self.core.channel.dispatch
            fingerprint=self.credentials[1][2]
            def hold(cert,operation,body):
                if cert==fingerprint and operation=="discover":
                    entered.set()
                    if not resume.wait(4):
                        raise AssertionError("controlled dispatch release")
                return original(cert,operation,body)
            queued=self.body()
            with patch.object(self.core.channel,"dispatch",side_effect=hold), ThreadPoolExecutor(max_workers=2) as pool:
                busy=pool.submit(direct_clients[1].discover)
                try:
                    self.assertTrue(entered.wait(2))
                    waiting=pool.submit(self.post,"discover",queued,self.credentials[2],server=server)
                    self.wait_counter(server,lambda s:s["dispatch_waiting"]==1)
                    self.core.channel.revoke(self.owner_a,links[2][1]["device"])
                finally:
                    resume.set()
                self.assertEqual(busy.result(timeout=5),[])
                self.assertEqual(waiting.result(timeout=5)[0],403)
            with closing(sqlite3.connect(db)) as conn:
                self.assertIsNone(conn.execute("SELECT 1 FROM lifecycle_nonces WHERE nonce=?",(queued["nonce"],)).fetchone())
            print("QUEUED_REVOKED_REVALIDATED=PASS",flush=True)
            # One synthetic commit, no render, ACK lost; receipt recovery
            # under a fresh wave of other still-authorized peers.
            with self.assertRaises(ResponseLost):
                lease.client.commit(ref,lease.grant,record["envelope_sha256"],self.manifest(ref,env),str(uuid4()),discard_response=True)
            self.running=False
            received=[]
            def recover_receipt():
                c=direct_clients[0]
                self.assertEqual(c.status(ref)["state"],"succeeded")
                received.append(c.read_receipt(ref,c.issue_receipt(ref,req)))
                return True
            surviving=[c for i,c in enumerate(direct_clients) if i!=2]
            time.sleep(1)
            self.assertTrue(all(ok for ok,_ in self.wave(surviving,active=recover_receipt)))
            other=relay_clients[0]
            self.assertEqual(other.read_receipt(ref,other.issue_receipt(ref,req)),received[0])
            with closing(sqlite3.connect(db)) as conn:
                self.assertEqual(conn.execute("SELECT count(*) FROM companion_deliveries WHERE receipt IS NOT NULL").fetchone(),(1,))
                self.assertEqual(conn.execute("SELECT count(*) FROM artifact_publications").fetchone(),(0,))
                self.assertEqual(conn.execute("SELECT count(*) FROM media_locations").fetchone(),(0,))
            snap=self.wait_counter(server,lambda s:s["active"]==0 and s["dispatch_waiting"]==0)
            self.assertEqual(snap["dispatch_started"],snap["dispatch_finished"])
            self.assertLessEqual(snap["peak_active"],16)
            self.assertLessEqual(snap["peak_dispatch_waiting"],15)
            emit("ADMISSION_FINAL",snap)
            print("QUEUED_RECEIPT_RECOVERY=PASS; AV_RENDERS=0; REEXECUTIONS=0",flush=True)

if __name__=="__main__":
    assert os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
    assert sys.flags.isolated and Path(montara_core.__file__).resolve().is_relative_to(Path(sysconfig.get_path("purelib")).resolve())
    case=Gate("runTest")
    outcome=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([case]))
    assert outcome.wasSuccessful(),"admission delta failed"
    assert not case.root.exists() and not case.browser_thread.is_alive(),"fixture teardown"
    print("H39_ADMISSION_DELTA_TEARDOWN=PASS",flush=True)
