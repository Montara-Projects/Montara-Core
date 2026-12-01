"""H3.9a: bounded private laboratory listener, TLS terminates inside Core.

Not an internet-facing server. No DNS resolution, proxy identity or new
application authority. The old loopback factory is unchanged.
"""
from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
from http.server import HTTPServer
import ipaddress
import math
import re
import socket
from socketserver import TCPServer, ThreadingMixIn
import ssl
import threading
import time
from pathlib import Path

from montara_core.api.channel import channel_handler
from montara_core.application.ports import StorageError


@dataclass(frozen=True)
class RemoteLimits:
    max_connections: int = 16
    handshake_timeout: float = 2.0
    request_timeout: float = 10.0
    accept_rate: float = 32.0
    accept_burst: int = 32
    peer_rate: float = 4.0
    peer_burst: int = 12
    max_peers: int = 1024
    peer_idle_seconds: float = 60.0
    max_dispatch: int = 1
    dispatch_wait: float = 0.0  # explicit experiment, legacy fail-fast by default

    def __post_init__(self):
        integers=((self.max_connections,1,64),(self.accept_burst,1,256),
                  (self.peer_burst,1,128),(self.max_peers,1,4096),
                  (self.max_dispatch,1,self.max_connections))
        numbers=((self.handshake_timeout,.1,10),(self.request_timeout,.2,30),
                 (self.accept_rate,.1,256),(self.peer_rate,.1,64),
                 (self.peer_idle_seconds,1,3600),(self.dispatch_wait,0,1.0))
        if (any(type(v) is not int or not lo<=v<=hi for v,lo,hi in integers)
            or any(type(v) not in (int,float) or not lo<=v<=hi or not math.isfinite(v)
                   for v,lo,hi in numbers)
            or self.dispatch_wait>=self.request_timeout
            or self.handshake_timeout>self.request_timeout
            or self.peer_idle_seconds<self.peer_burst/self.peer_rate):
            raise StorageError("invalid laboratory admission limits")


def service_authorities(name, port):
    if (not isinstance(name,str) or len(name)>253 or "." not in name
        or type(port) is not int or not 1<=port<=65535
        or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",label)
               for label in name.split("."))
        or not any(c.isalpha() for c in name.split(".")[-1])):
        raise StorageError("invalid canonical service authority")
    return (name,name+":443") if port==443 else (name+":"+str(port),)


def _private_ipv4(host):
    try:
        if not isinstance(host,str):
            raise ValueError()
        address=ipaddress.IPv4Address(host)
        if str(address)!=host or (host!="127.0.0.1" and not any(
                address in ipaddress.IPv4Network(net) for net in
                ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))):
            raise ValueError()
    except ValueError:
        raise StorageError("laboratory IPv4 bind required") from None


def _server_context(certfile,keyfile,cafile,service_name):
    # cryptography is already provided by the OIDC extra required for H3.5+.
    try:
        from cryptography import x509
    except ImportError:
        raise StorageError("OIDC cryptography extra required") from None
    try:
        leaf=x509.load_pem_x509_certificate(Path(certfile).read_bytes())
        sans=leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        if service_name not in sans.get_values_for_type(x509.DNSName):
            raise ValueError()
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version=ssl.TLSVersion.TLSv1_2
        context.verify_mode=ssl.CERT_REQUIRED
        context.load_cert_chain(certfile,keyfile)
        context.load_verify_locations(cafile=cafile)
        # Fresh handshakes for this laboratory, no cross-route session tickets.
        context.options |= ssl.OP_NO_TICKET
        context.num_tickets=0
        def sni(sock,name,ctx):
            if name!=service_name:
                return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
            return None
        context.sni_callback=sni
        return context
    except (OSError,ValueError,x509.ExtensionNotFound):
        raise StorageError("invalid laboratory TLS service credential") from None


class _Admission:
    """Bounded, process-local admission only; never grants domain authority."""
    def __init__(self,limits):
        self.limits=limits
        self.lock=threading.Lock()
        self.slots=threading.BoundedSemaphore(limits.max_connections)
        self.dispatch_condition=threading.Condition(self.lock)
        self.dispatch_queue=deque()
        self.pending_peers=set()
        self.dispatch_active=0
        self.accept_bucket=(float(limits.accept_burst),time.monotonic())
        self.peers={}
        self.counts=dict(accepted=0,pre_tls_rejected=0,active=0,peak_active=0,
                         tls_attempts=0,tls_successes=0,tls_failures=0,
                         peer_rejected=0,dispatch_started=0,dispatch_busy=0,
                         dispatch_finished=0,dispatch_seconds=0.0,deadline_expired=0,
                         dispatch_waited=0,dispatch_wait_timeouts=0,dispatch_duplicate=0,
                         dispatch_wait_seconds=0.0,peak_dispatch_waiting=0)

    @staticmethod
    def _take(bucket,now,rate,burst):
        tokens=min(burst,bucket[0]+max(0,now-bucket[1])*rate)
        allowed=tokens>=1
        return allowed,(tokens-1 if allowed else tokens,now)

    def increment(self,key,value=1):
        with self.lock:
            self.counts[key]+=value

    def accept(self):
        with self.lock:
            allowed,self.accept_bucket=self._take(self.accept_bucket,time.monotonic(),
                                                    self.limits.accept_rate,self.limits.accept_burst)
            if not allowed or not self.slots.acquire(blocking=False):
                self.counts["pre_tls_rejected"]+=1
                return False
            self.counts["accepted"]+=1
            self.counts["active"]+=1
            self.counts["peak_active"]=max(self.counts["peak_active"],self.counts["active"])
            return True

    def release(self):
        with self.lock:
            self.counts["active"]-=1
            self.slots.release()

    def peer(self,fingerprint):
        with self.lock:
            now=time.monotonic()
            if fingerprint not in self.peers:
                # Forget only buckets that would already be completely full.
                self.peers={key:value for key,value in self.peers.items()
                            if now-value[1]<self.limits.peer_idle_seconds}
                if len(self.peers)>=self.limits.max_peers:
                    self.counts["peer_rejected"]+=1
                    return False
            allowed,bucket=self._take(self.peers.get(fingerprint,(self.limits.peer_burst,now)),
                                     now,self.limits.peer_rate,self.limits.peer_burst)
            self.peers[fingerprint]=bucket
            if not allowed:
                self.counts["peer_rejected"]+=1
            return allowed

    def _enter_dispatch(self,deadline,fingerprint):
        # Wait only in the already admitted request thread, outside SQLite.
        # FIFO order is arrival after complete validated transport/body.
        # One pending ticket per TLS fingerprint; no operation/actor priority.
        with self.dispatch_condition:
            now=time.monotonic()
            if now>=deadline:
                self.counts["dispatch_busy"]+=1
                return None
            if not self.dispatch_queue and self.dispatch_active<self.limits.max_dispatch:
                self.dispatch_active+=1
                self.counts["dispatch_started"]+=1
                return now
            if (not self.limits.dispatch_wait
                    or len(self.dispatch_queue)>=self.limits.max_connections-self.limits.max_dispatch
                    or fingerprint in self.pending_peers):
                if fingerprint in self.pending_peers:
                    self.counts["dispatch_duplicate"]+=1
                self.counts["dispatch_busy"]+=1
                return None
            ticket=object()
            self.dispatch_queue.append(ticket)
            self.pending_peers.add(fingerprint)
            self.counts["dispatch_waited"]+=1
            self.counts["peak_dispatch_waiting"]=max(self.counts["peak_dispatch_waiting"],len(self.dispatch_queue))
            until=min(deadline,now+self.limits.dispatch_wait)
            try:
                while True:
                    current=time.monotonic()
                    if current>=until:
                        self.counts["dispatch_wait_timeouts"]+=1
                        self.counts["dispatch_busy"]+=1
                        return None
                    if self.dispatch_queue[0] is ticket and self.dispatch_active<self.limits.max_dispatch:
                        self.dispatch_active+=1
                        self.counts["dispatch_started"]+=1
                        return current
                    self.dispatch_condition.wait(until-current)
            finally:
                self.dispatch_queue.remove(ticket)
                self.pending_peers.remove(fingerprint)
                self.counts["dispatch_wait_seconds"]+=time.monotonic()-now
                self.dispatch_condition.notify_all()

    @contextmanager
    def dispatch(self,deadline,fingerprint):
        started=self._enter_dispatch(deadline,fingerprint)
        if started is None:
            yield False
            return
        try:
            yield True
        finally:
            with self.dispatch_condition:
                self.counts["dispatch_finished"]+=1
                self.counts["dispatch_seconds"]+=time.monotonic()-started
                self.dispatch_active-=1
                self.dispatch_condition.notify_all()

    def snapshot(self):
        with self.lock:
            return dict(self.counts,tracked_peers=len(self.peers),
                        dispatch_active=self.dispatch_active,dispatch_waiting=len(self.dispatch_queue))


class RemoteChannelServer(ThreadingMixIn,HTTPServer):
    daemon_threads=False
    block_on_close=True

    def __init__(self,address,channel,tls,service_name,authorities,limits):
        self.tls=tls
        self.service_name=service_name
        self.limits=limits
        self.admission=_Admission(limits)
        self.request_queue_size=limits.max_connections
        super().__init__(address,channel_handler(channel,authorities,remote_admission=self.admission))

    def server_bind(self):
        # HTTPServer.server_bind uses getfqdn, which may query external DNS.
        TCPServer.server_bind(self)
        self.server_name=self.service_name
        self.server_port=self.server_address[1]

    def snapshot(self):
        """Aggregate counters only; no IP, fingerprint, payload or secret."""
        return self.admission.snapshot()

    def process_request(self,request,address):
        if not self.admission.accept():
            self.shutdown_request(request)
            return
        try:
            super().process_request(request,address)
        except BaseException:
            self.admission.release()
            raise

    def process_request_thread(self,request,address):
        wrapped=None
        timer=None
        try:
            deadline=time.monotonic()+self.limits.request_timeout
            request.settimeout(self.limits.handshake_timeout)
            self.admission.increment("tls_attempts")
            wrapped=self.tls.wrap_socket(request,server_side=True,do_handshake_on_connect=False)
            try:
                wrapped.do_handshake()
            except (OSError,ValueError):
                self.admission.increment("tls_failures")
                return
            cert=wrapped.getpeercert(binary_form=True)
            if not cert:
                self.admission.increment("tls_failures")
                return
            self.admission.increment("tls_successes")
            remaining=deadline-time.monotonic()
            if remaining<=0:
                self.admission.increment("deadline_expired")
                return
            wrapped.settimeout(remaining)
            wrapped.montara_deadline=deadline
            wrapped.montara_peer_admitted=self.admission.peer(hashlib.sha256(cert).hexdigest())

            def expire():
                self.admission.increment("deadline_expired")
                try:
                    # Abort the underlying TCP I/O without mutating SSL state
                    # concurrently with the worker's TLS read or write.
                    socket.socket.shutdown(wrapped,socket.SHUT_RDWR)
                except OSError:
                    pass

            # Absolute deadline even for a slow trickle of header/body bytes.
            # Network timeout cannot roll back an already admitted transaction;
            # the existing receipt protocol handles loss of its response.
            timer=threading.Timer(max(0,deadline-time.monotonic()),expire)
            timer.daemon=True
            timer.start()
            self.finish_request(wrapped,address)
        except (OSError,ValueError):
            pass
        except Exception:
            self.handle_error(request,address)
        finally:
            if timer is not None:
                timer.cancel()
                timer.join()
            try:
                if wrapped is not None:
                    self.shutdown_request(wrapped)
                else:
                    self.shutdown_request(request)
            finally:
                self.admission.release()

    def handle_error(self,request,client_address):
        # Do not publish paths, certificates, headers or chained exceptions.
        pass


def create_remote_channel_server(core,certfile,keyfile,cafile,*,service_name,
                                 service_port=443,bind_host="127.0.0.1",port=0,limits=None):
    """Explicit laboratory opt-in; callers must isolate the network."""
    if (core.channel is None or core.pairing is None or not core.channel.lifecycle_enabled
        or type(port) is not int or not 0<=port<=65535):
        raise StorageError("isolated lifecycle channel required")
    authorities=service_authorities(service_name,service_port)
    _private_ipv4(bind_host)
    if limits is None:
        limits=RemoteLimits()
    if not isinstance(limits,RemoteLimits):
        raise StorageError("invalid laboratory admission limits")
    context=_server_context(certfile,keyfile,cafile,service_name)
    return RemoteChannelServer((bind_host,port),core.channel,context,service_name,authorities,limits)
