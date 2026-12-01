"""Bounded TCP byte relay, exclusively IPv4 loopback laboratory.

No TLS termination, private keys, protocol parsing, DNS or dynamic targets.
One small pending buffer per direction; half close after draining.
"""
import math
import select
import socket
import threading
import time
from collections import Counter

CHUNK=16384
LOOPBACK="127.0.0.1"

def _close(sock):
    try:sock.shutdown(socket.SHUT_RDWR)
    except OSError:pass
    sock.close()

class TcpRelay:
    def __init__(self,upstream,*,delay_ms=0,max_connections=16,idle_timeout=10,lifetime=120):
        if (type(upstream) is not tuple or len(upstream)!=2 or upstream[0]!=LOOPBACK
            or type(upstream[1]) is not int or not 1<=upstream[1]<=65535):
            raise ValueError("fixed IPv4 loopback upstream required")
        if (type(max_connections) is not int or not 1<=max_connections<=64
            or any(type(v) not in (int,float) or not math.isfinite(v) for v in (delay_ms,idle_timeout,lifetime))
            or not 0<=delay_ms<=1000 or not .1<=idle_timeout<=120 or not idle_timeout<=lifetime<=300):
            raise ValueError("relay laboratory limits")
        self._upstream=upstream;self._delay=delay_ms/1000
        self._idle=idle_timeout;self._lifetime=lifetime;self._limit=max_connections
        self._lock=threading.Lock();self._stop=threading.Event()
        self._active={};self._threads=set()
        self._counts=Counter(accepted=0,admitted=0,rejected=0,connected=0,closed=0,
            forced=0,idle=0,lifetime=0,io_errors=0,device_to_core_bytes=0,core_to_device_bytes=0,
            max_active=0,worker_cpu_ns=0,accept_cpu_ns=0)
        self._listener=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        try:
            self._listener.bind((LOOPBACK,0));self._listener.listen(max_connections)
            self._listener.settimeout(.1)
            self.address=self._listener.getsockname()
            if self.address==upstream:raise ValueError("relay cycle")
            self._acceptor=threading.Thread(target=self._accept,name="lab-tcp-accept")
            self._acceptor.start()
        except BaseException:
            self._listener.close();raise

    def _count(self,key,value=1):
        with self._lock:self._counts[key]+=value

    def _accept(self):
        started=time.thread_time_ns()
        try:
            while not self._stop.is_set():
                try:down,_=self._listener.accept()
                except socket.timeout:continue
                except OSError:
                    if not self._stop.is_set():self._count("io_errors")
                    break
                with self._lock:
                    self._counts["accepted"]+=1
                    if self._stop.is_set() or len(self._active)>=self._limit:
                        self._counts["rejected"]+=1;_close(down);continue
                    stop=threading.Event()
                    self._active[down]=[stop,None]
                    self._counts["admitted"]+=1
                    self._counts["max_active"]=max(self._counts["max_active"],len(self._active))
                    worker=threading.Thread(target=self._run,args=(down,stop),name="lab-tcp-pump")
                    self._threads.add(worker)
                    try:worker.start()
                    except BaseException:
                        self._threads.remove(worker);del self._active[down]
                        self._counts["io_errors"]+=1;_close(down)
                        raise
        finally:self._count("accept_cpu_ns",time.thread_time_ns()-started)

    def _run(self,down,stop):
        up=None;started=time.monotonic();cpu=time.thread_time_ns()
        try:
            up=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
            with self._lock:self._active[down][1]=up
            if stop.is_set():return
            up.settimeout(min(2,self._idle,self._lifetime))
            up.connect(self._upstream)
            self._count("connected")
            for sock in (down,up):sock.setblocking(False)
            # One queue slot per direction; never hold more than two chunks.
            sockets=(down,up);dest={down:up,up:down}
            keys={down:"device_to_core_bytes",up:"core_to_device_bytes"}
            pending={};eof=set();half=set();last=time.monotonic()
            while not (stop.is_set() or self._stop.is_set()):
                now=time.monotonic()
                if now-started>=self._lifetime:self._count("lifetime");break
                if now-last>=self._idle:self._count("idle");break
                for src in sockets:
                    if src in eof and src not in pending and src not in half:
                        try:dest[src].shutdown(socket.SHUT_WR)
                        except OSError:pass
                        half.add(src)
                if len(half)==2:break
                readers=[s for s in sockets if s not in eof and s not in pending]
                writers=[dest[s] for s,(buf,due) in pending.items() if now>=due]
                wake=min([.1,self._lifetime-(now-started),self._idle-(now-last)]
                         +[due-now for _,due in pending.values() if due>now])
                if not readers and not writers:
                    stop.wait(max(0,wake));continue
                ready,writable,_=select.select(readers,writers,[],max(0,wake))
                for src in ready:
                    try:data=src.recv(CHUNK)
                    except BlockingIOError:continue
                    if not data:eof.add(src);continue
                    pending[src]=(data,time.monotonic()+self._delay);last=time.monotonic()
                for target in writable:
                    src=dest[target];data,due=pending[src]
                    try:n=target.send(data)
                    except BlockingIOError:continue
                    if n<=0:raise OSError("relay send closed")
                    self._count(keys[src],n);last=time.monotonic()
                    if n==len(data):del pending[src]
                    else:pending[src]=(data[n:],due)
        except (OSError,ValueError):
            if not (stop.is_set() or self._stop.is_set()):self._count("io_errors")
        finally:
            _close(down)
            if up is not None:_close(up)
            with self._lock:
                self._counts["closed"]+=1
                self._counts["worker_cpu_ns"]+=time.thread_time_ns()-cpu
                self._active.pop(down,None)
                self._threads.discard(threading.current_thread())

    def disconnect_all(self):
        """Close currently admitted sockets; new connections remain permitted."""
        with self._lock:
            entries=list(self._active.items())
            for down,(stop,up) in entries:
                if not stop.is_set():
                    stop.set();self._counts["forced"]+=1
                for sock in (down,up):
                    if sock is not None:
                        try:sock.shutdown(socket.SHUT_RDWR)
                        except OSError:pass
        return len(entries)

    def snapshot(self):
        with self._lock:
            return {**self._counts,"active":len(self._active),
                "max_connections":self._limit,"max_pending_bytes_per_connection":2*CHUNK,
                "delay_ms_per_chunk_direction":self._delay*1000}

    def close(self):
        self._stop.set();self._listener.close();self._acceptor.join(3)
        if self._acceptor.is_alive():raise RuntimeError("relay acceptor teardown")
        self.disconnect_all()
        with self._lock:workers=list(self._threads)
        deadline=time.monotonic()+4
        for worker in workers:worker.join(max(0,deadline-time.monotonic()))
        if any(worker.is_alive() for worker in workers) or self.snapshot()["active"]:
            raise RuntimeError("relay worker teardown")

    def __enter__(self):return self
    def __exit__(self,*exc):self.close()
