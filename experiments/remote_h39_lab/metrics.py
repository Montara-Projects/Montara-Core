"""Bounded aggregate measurements for the isolated transport lab.

No SQL strings, request contents, identities, paths or labels supplied by
a remote peer enter the report. Times use monotonic clocks.
"""
from collections import Counter
from contextlib import contextmanager
import math
import sqlite3
import threading
import time

# The combined gate can use the same fixed vocabulary around actual calls.
KINDS=frozenset(("tcp_connect","tls_handshake","request","discover","renew","sqlite_begin_immediate",
                 "sqlite_transaction","sqlite_commit","sqlite_rollback"))
MAX_SAMPLES=4096

class Metrics:
    def __init__(self):
        self._lock=threading.Lock();self._samples={k:[] for k in KINDS}
        self._counts={k:Counter(ok=0,error=0,dropped=0) for k in KINDS}
        self._bytes=Counter(metadata_tx=0,metadata_rx=0,requests_sent=0,responses_read=0)

    def record(self,kind,elapsed_ns,ok):
        if kind not in KINDS or type(elapsed_ns) is not int or elapsed_ns<0 or type(ok) is not bool:
            raise ValueError("invalid metric")
        with self._lock:
            self._counts[kind]["ok" if ok else "error"]+=1
            if len(self._samples[kind])<MAX_SAMPLES:self._samples[kind].append((elapsed_ns,ok))
            else:self._counts[kind]["dropped"]+=1

    @contextmanager
    def measure(self,kind):
        if kind not in KINDS:raise ValueError("unknown metric")
        start=time.monotonic_ns();ok=False
        try:
            yield
            ok=True
        finally:self.record(kind,time.monotonic_ns()-start,ok)

    def add_traffic(self,delta):
        # Accept only known aggregate counters from Companion, not the body.
        if set(delta)-set(self._bytes) or any(type(v) is not int or v<0 for v in delta.values()):
            raise ValueError("invalid traffic delta")
        with self._lock:self._bytes.update(delta)

    def snapshot(self):
        def stats(values):
            if not values:return {"samples":0,"p50_ms":None,"p95_ms":None,"max_ms":None}
            values=sorted(values)
            q=lambda f:round(values[max(0,math.ceil(f*len(values))-1)]/1e6,4)
            return {"samples":len(values),"p50_ms":q(.50),"p95_ms":q(.95),"max_ms":round(values[-1]/1e6,4)}
        with self._lock:
            return {"operations":{k:{**self._counts[k],"successful":stats([n for n,ok in self._samples[k] if ok]),
                "failed":stats([n for n,ok in self._samples[k] if not ok])} for k in sorted(KINDS)},
                "traffic":dict(self._bytes),"sample_limit_per_kind":MAX_SAMPLES}

def connection_factory(metrics):
    """Use only for explicitly owned synthetic DB connections via factory=.

    BEGIN IMMEDIATE wall time includes acquisition/SQLite execution, not a pure
    lock-wait counter. No replacement of sqlite3.connect, no DB/schema mutation.
    Actual Core adapter needs an explicitly agreed test seam to use this.
    """
    class TimedConnection(sqlite3.Connection):
        def __init__(self,*a,**kw):
            super().__init__(*a,**kw);self._begin=None
        def execute(self,sql,parameters=(),/):
            if sql.strip().upper()!="BEGIN IMMEDIATE":return super().execute(sql,parameters)
            with metrics.measure("sqlite_begin_immediate"):
                cursor=super().execute(sql,parameters)
            self._begin=time.monotonic_ns()
            return cursor
        def _finish(self,ok):
            if self._begin is not None:
                metrics.record("sqlite_transaction",time.monotonic_ns()-self._begin,ok)
                self._begin=None
        def commit(self):
            if self._begin is None:return super().commit()
            ok=False
            try:
                with metrics.measure("sqlite_commit"):result=super().commit()
                ok=True;return result
            finally:self._finish(ok)
        def rollback(self):
            if self._begin is None:return super().rollback()
            try:
                with metrics.measure("sqlite_rollback"):return super().rollback()
            finally:self._finish(False)
        def __exit__(self,typ,val,tb):
            # sqlite context-manager commit/rollback is implemented in C.
            if self._begin is None:return super().__exit__(typ,val,tb)
            ok=False
            try:
                kind="sqlite_commit" if typ is None else "sqlite_rollback"
                with metrics.measure(kind):result=super().__exit__(typ,val,tb)
                ok=typ is None;return result
            finally:self._finish(ok)
        def close(self):
            try:return super().close()
            finally:self._finish(False)
    return TimedConnection

def resource_sample():
    # Process CPU is a CPU-time counter; max RSS is a high-water mark, not
    # a phase delta or system/whole-tree memory. Unsupported platforms: None.
    rss=None
    try:
        import resource,sys
        value=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        if sys.platform=="darwin":rss=int(value)
        elif sys.platform.startswith("linux"):rss=int(value)*1024
    except ImportError:pass
    return {"wall_ns":time.monotonic_ns(),"process_cpu_ns":time.process_time_ns(),
            "process_peak_rss_bytes":rss}

def resource_delta(before,after):
    wall=after["wall_ns"]-before["wall_ns"];cpu=after["process_cpu_ns"]-before["process_cpu_ns"]
    return {"wall_ms":round(wall/1e6,4),"process_cpu_ms":round(cpu/1e6,4),
            "process_cpu_percent_one_core":round(100*cpu/wall,3) if wall>0 else None,
            "process_peak_rss_bytes":after["process_peak_rss_bytes"]}

def idle_estimate(devices,hours,low_s,high_s):
    # Uniform jitter; expected steady-state rate, not observed discovery latency.
    if type(devices) is not int or devices<0 or not 0<=hours<=24 or not 0<low_s<=high_s:
        raise ValueError("invalid scenario")
    mean=(low_s+high_s)/2
    return {"devices":devices,"hours_per_day":hours,"jitter_s":[low_s,high_s],
        "expected_requests_per_day":round(devices*hours*3600/mean,2),
        "expected_tls_connections_per_day_if_one_per_request":round(devices*hours*3600/mean,2),
        "assumption":"one poll per interval; excludes hello, activity, errors and latency"}

def active_estimate(hours,attempts=1):
    if type(attempts) is not int or attempts<0 or not 0<=hours<=24:raise ValueError("invalid scenario")
    return {"attempts":attempts,"hours_active":hours,"expected_requests":round(attempts*hours*3600/30*3,2),
            "assumption":"status+grant+authorize each 30 s; excludes failures and other calls"}
