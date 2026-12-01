"""Seam for the coordinated H3.9a gate; no Core/Companion imports or startup."""
from contextlib import contextmanager
from dataclasses import dataclass
from concurrent.futures import ThreadPoolExecutor
import threading
import time
from relay import TcpRelay
from metrics import Metrics,resource_sample,resource_delta

SERVICE="companion.montara.test"
SERVER_COUNTERS=("accepted","pre_tls_rejected","active","peak_active","tls_attempts",
    "tls_successes","tls_failures","peer_rejected","dispatch_started","dispatch_busy",
    "dispatch_finished","dispatch_seconds","deadline_expired","tracked_peers")

@dataclass(frozen=True)
class Route:
    host:str
    port:int
    service_name:str
    service_port:int

@contextmanager
def route_lab(server_address,*,service_name=SERVICE,service_port=443,**relay_limits):
    if (server_address[0]!="127.0.0.1" or type(service_port) is not int
        or not 1<=service_port<=65535 or service_name!=SERVICE):
        raise ValueError("isolated laboratory authority")
    with TcpRelay(tuple(server_address),**relay_limits) as relay:
        yield (Route(*server_address,service_name,service_port),
               Route(*relay.address,service_name,service_port),relay)

def server_snapshot(server):
    """Allowlisted aggregate snapshot of Archi's agreed server interface."""
    raw=server.snapshot()
    result={}
    for k in SERVER_COUNTERS:
        v=raw[k]
        if type(v) not in (int,float) or not 0<=v<float("inf"):
            raise ValueError("invalid server counter")
        result[k]=v
    return result

def run_burst(route,make_worker,*,workers,requests_per_worker):
    """Finite workload; callback owns independent client and calls only.

    make_worker(route, metrics, worker_index) -> zero-argument request callable.
    No implicit retry, no change of scope or timeout, exceptions fail the phase.
    Must create clients/credentials appropriate to each worker in combined gate.
    """
    if (type(workers) is not int or not 1<=workers<=16 or
        type(requests_per_worker) is not int or not 1<=requests_per_worker<=32):
        raise ValueError("bounded lab burst")
    metrics=Metrics();barrier=threading.Barrier(workers,timeout=10)
    def worker(i):
        try:
            request=make_worker(route,metrics,i)
            barrier.wait()
            for _ in range(requests_per_worker):request()
        except BaseException:
            barrier.abort();raise
    before=resource_sample()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures=[pool.submit(worker,i) for i in range(workers)]
        for f in futures:f.result()
    result=resource_delta(before,resource_sample())
    result.update(metrics.snapshot())
    result.update(workers=workers,requests_per_worker=requests_per_worker,
        completed_requests=workers*requests_per_worker)
    result["completed_per_second"]=round(1000*result["completed_requests"]/max(result["wall_ms"],.0001),3)
    return result
