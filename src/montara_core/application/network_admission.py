"""Window-local adapter: existing domain authority + one root supervisor.

No persisted admission authority, IP-as-identity, new mTLS wire messages or
credential issuance here. The composition must prove exclusive trusted
browser ingress separately before opting in.
"""
from contextlib import contextmanager
from dataclasses import dataclass
from ipaddress import IPv4Address
import re
import threading
import time
from uuid import UUID, uuid4
from typing import Callable

from montara_core.application.identity import Session
from montara_core.application.pairing import secret_hash
from montara_core.application.ports import StorageError
from montara_core.domain.channel import ChannelDenied, CAPABILITIES, LIFECYCLE


def uuid4_value(value):
    try:
        return type(value) is str and UUID(value).version==4 and str(UUID(value))==value
    except (ValueError,TypeError,AttributeError):
        return False


def digest(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}",value) is not None


def require(ok):
    if not ok:
        raise ChannelDenied("admission denied")


def public_ipv4(value):
    try:
        ip = IPv4Address(value)
        require(type(value) is str and str(ip)==value and ip.is_global and
                not (ip.is_multicast or ip.is_reserved or ip.is_loopback))
        return value
    except (ValueError,TypeError):
        raise ChannelDenied("admission ingress denied") from None


def parse_profile(value):
    require(type(value) is dict and set(value)=={"schema","window_id","ingress","plans"} and
            type(value["schema"]) is int and value["schema"]==1 and
            uuid4_value(value["window_id"]) and value["ingress"]=="exclusive-vpc-v1" and
            type(value["plans"]) is list and 1<=len(value["plans"])<=2)
    plans = value["plans"]
    for p in plans:
        require(type(p) is dict)
        keys={"owner","project","association_id","mode","device_id"}
        if p.get("mode")=="renewal":
            require(len(plans)==1 and set(p)==keys|{"predecessor","epoch_id"} and
                    digest(p["predecessor"]) and uuid4_value(p["epoch_id"]) and uuid4_value(p["device_id"]))
        else:
            require(set(p)==keys and ((p["mode"]=="initial" and p["device_id"] is None) or
                                      (p["mode"]=="existing" and uuid4_value(p["device_id"]))))
        require(all(uuid4_value(p[k]) for k in ("owner","project","association_id")))
    for field in ("owner","project","association_id","device_id"):
        items=[p[field] for p in plans if p[field] is not None]
        require(len(items)==len(set(items)))
    return {p["owner"]:dict(p) for p in plans}


@dataclass(frozen=True)
class Lease:
    event: dict
    phase: str
    until: int
    mono_until: float


class NetworkAdmission:
    def __init__(self, core, profile, *, close_at, ca_until, transport,
                 inspect_leaf: Callable[[str], tuple[str, float, int]]):
        self._core=core
        self._plans=parse_profile(profile)
        self._window=profile["window_id"]
        now=time.time()
        require(type(close_at) is int and now<close_at<=now+3600 and
                type(ca_until) is int and close_at<ca_until)
        self._close=close_at
        self._mono_close=time.monotonic()+close_at-now
        self._ca=ca_until
        self._transport=transport
        # Trusted composition supplies certificate metadata, never browser input.
        self._inspect_leaf=inspect_leaf
        self._events=threading.Lock()
        self._state=threading.Lock()
        self._leases={}
        self._stopped=threading.Event()
        self.renewal=any(p['mode']=='renewal' for p in self._plans.values())
        self._renewal_invite_started=False
        self._renewal_approval_started=False
        self._renewal_invite=None
        self._renewal_fp=None
        self._renewal_hello=False
        self._renewal_admitted=False

    @property
    def lifecycle_enabled(self):
        return self._core.channel.lifecycle_enabled

    @property
    def stopped(self):
        return self._stopped.is_set()

    def _live(self):
        if self.stopped or time.time()>=self._close or time.monotonic()>=self._mono_close:
            raise StorageError("admission window stopped")

    @contextmanager
    def _serialized(self, seconds):
        deadline=time.monotonic()+seconds
        if not self._events.acquire(timeout=seconds):
            self._stopped.set()
            raise StorageError("admission outcome uncertain; preserve")
        try:
            self._live()
            yield deadline
        finally:
            self._events.release()

    def _plan(self,session,project):
        require(isinstance(session,Session) and uuid4_value(project))
        self._live()
        p=self._plans.get(session.account)
        require(p is not None and p["project"]==project)
        self._core.projects.get_project(session.account,project)
        return p

    def context(self,session,body):
        require(type(body) is dict and set(body)=={"project_id"})
        p=self._plan(session,body["project_id"])
        result={"schema":1,"window_id":self._window,"project_id":p["project"],
                "association_id":p["association_id"],"mode":p["mode"],"device_id":p["device_id"]}
        if self.renewal:
            result.update(predecessor=p["predecessor"],epoch_id=p["epoch_id"])
        return result

    def renewal_browser(self,session,operation,body):
        require(self.renewal)
        p=self._plans.get(session.account)
        require(p is not None)
        with self._serialized(5.0):
            self._plan(session,p["project"])
            context=secret_hash(session.context)
            if operation=="invite":
                require(body=={"project_id":p["project"],"rotate_device_id":p["device_id"],"consent":True}
                        and body["consent"] is True and not self._renewal_invite_started)
                self._core.identity.renewal_identity(p["owner"],p["project"],p["device_id"],p["predecessor"])
                self._renewal_invite_started=True
                try:
                    result=self._core.pairing.browser_request(session,operation,body)
                except Exception:
                    self._stopped.set()
                    raise
                self._renewal_invite=(secret_hash(result["invitation"]),context)
                return result
            if operation=="invite-approve":
                require(not self._renewal_approval_started and self._renewal_invite is not None and
                        self._renewal_invite==(secret_hash(body.get("invitation")),context))
                self._renewal_approval_started=True
                try:
                    result=self._core.pairing.browser_request(session,operation,body)
                    self._renewal_fp=result["certificate_sha256"]
                    self._renewal_credential(p,context,confirmed=False)
                    return result
                except Exception:
                    self._stopped.set()
                    raise
            if operation=="renewal-status":
                require(body=={"project_id":p["project"]} and self._renewal_hello)
                with self._state:
                    lease=self._leases.get(self._renewal_fp)
                require(lease is not None and lease.phase=="active" and self._valid(lease))
                fp,expires,_=self._renewal_credential(p,context,confirmed=True)
                return {"schema":1,"window_id":self._window,"epoch_id":p["epoch_id"],
                        "scope":self._scope({"owner":p["owner"],"project":p["project"],"device_id":p["device_id"]}),
                        "association_id":p["association_id"],"previous_fingerprint":p["predecessor"],
                        "certificate_sha256":fp,"expires_at":expires,"state":"confirmed","hello_verified":True}
            raise ChannelDenied("maintenance operation denied")

    def _renewal_credential(self,p,context,*,confirmed):
        require(self._renewal_invite is not None and self._renewal_invite[1]==context and digest(self._renewal_fp))
        row=self._core.identity.read_renewal_credential(p["owner"],p["project"],p["device_id"],context,
                    p["predecessor"],self._renewal_invite[0],self._renewal_fp,confirmed=confirmed)
        return self._validate_leaf(row)

    def _credential(self,actor,project,device,context,mode):
        return self._validate_leaf(self._core.identity.read_admission_credential(
            actor,project,device,context,mode))

    def _validate_leaf(self,row):
        fp,pem,issued_until,bound=row
        try:
            require(digest(fp) and type(pem) is str and type(issued_until) is int and type(bound) is int)
            leaf_fp,not_before,leaf_until=self._inspect_leaf(pem)
            now=time.time()
            require(leaf_fp==fp and
                    not_before<=now and
                    leaf_until==issued_until and now+8<min(leaf_until,bound,self._ca))
            return fp,leaf_until,bound
        except (ValueError,TypeError,OverflowError):
            raise ChannelDenied("admission credential denied") from None

    @staticmethod
    def _valid(lease):
        return time.time()+8<lease.until and time.monotonic()+8<lease.mono_until

    def _call(self,op,event,deadline,*,post_commit=False):
        try:
            return self._transport.call(op,event,deadline=deadline)
        except ChannelDenied:
            if not post_commit:
                raise
        except StorageError:
            pass
        self._stopped.set()
        raise StorageError("admission outcome uncertain; preserve") from None

    def admit(self,session,body,observed):
        fields={"schema","window_id","challenge","project_id","association_id","mode","device_id","consent"}
        if self.renewal:
            fields|={"predecessor","epoch_id"}
        require(type(body) is dict and set(body)==fields and type(body["schema"]) is int and
                body["schema"]==1 and body["window_id"]==self._window and digest(body["challenge"]) and
                uuid4_value(body["device_id"]) and body["consent"] is True)
        observed=public_ipv4(observed)
        with self._serialized(5.0) as deadline:
            p=self._plan(session,body["project_id"])
            require((body["association_id"],body["mode"])==(p["association_id"],p["mode"]) and
                    (p["device_id"] is None or body["device_id"]==p["device_id"]))
            with self._state:
                require(not any(l.event["owner"]==session.account or l.event["device_id"]==body["device_id"] or
                                l.phase=="pending" for l in self._leases.values() if self._valid(l)))
            context=secret_hash(session.context)
            if self.renewal:
                require(not self._renewal_admitted and body["predecessor"]==p["predecessor"] and body["epoch_id"]==p["epoch_id"])
                fp,credential_until,bound=self._renewal_credential(p,context,confirmed=False)
            else:
                fp,credential_until,bound=self._credential(session.account,p["project"],body["device_id"],context,p["mode"])
            now=int(time.time())
            expires=min(now+300,self._close,self._ca,credential_until,bound)
            require(expires>time.time()+8)
            event={"window_id":self._window,"event_id":str(uuid4()),"challenge":body["challenge"],
                   "owner":session.account,"project":p["project"],"association_id":p["association_id"],
                   "mode":p["mode"],"device_id":body["device_id"],"certificate_sha256":fp,
                   "session_hash":context,"observed_ipv4":observed,"issued_at":now,"expires_at":expires}
            mono_until=min(self._mono_close,time.monotonic()+expires-time.time())
            if self.renewal:
                self._renewal_admitted=True
            self._call("admit",event,deadline)
            lease=Lease(event,"pending",expires,mono_until)
            if not self._valid(lease):
                self._stopped.set()
                raise StorageError("admission acknowledgement expired")
            with self._state:
                # The root supervisor is the replay authority. Do not retain
                # expired leases indefinitely or invent a new challenge.
                self._leases={k:v for k,v in self._leases.items() if self._valid(v)}
                self._leases[fp]=lease
            return {"schema":1,"status":"pending"}

    def _scope(self,event):
        return {"owner":event["owner"],"project":event["project"],"device":event["device_id"],
                "origin":self._core.pairing.origin,"environment":self._core.pairing.environment}

    def dispatch(self,certificate_sha256,operation,body):
        # Called by the existing remote HTTP adapter with the fingerprint
        # derived ONLY from the TLS-verified socket. No browser ACK is trusted.
        self._live()
        with self._state:
            lease=self._leases.get(certificate_sha256)
        require(lease is not None and self._valid(lease))
        if lease.phase=="active":
            if self.renewal:
                require(operation=="hello")
                with self._serialized(3.0):
                    require(self._valid(lease))
                    p=self._plans[lease.event["owner"]]
                    self._renewal_credential(p,lease.event["session_hash"],confirmed=True)
                    result=self._core.channel.dispatch(certificate_sha256,operation,body)
                    require(result.get("scope")==self._scope(lease.event) and
                            (CAPABILITIES|{LIFECYCLE})<=set(result["capabilities"]))
                    self._renewal_hello=True
                    return result
            return self._core.channel.dispatch(certificate_sha256,operation,body)
        event=lease.event
        require(operation==("pair-confirm" if event["mode"] in ("initial","renewal") else "hello"))
        with self._serialized(3.0) as deadline:
            with self._state:
                require(self._leases.get(certificate_sha256)==lease and self._valid(lease))
            # Domain validation and (initial only) durable confirmation happen
            # first. If network ACK is lost the device may be committed:
            # fail closed without replay, revocation or rollback.
            result=self._core.channel.dispatch(certificate_sha256,operation,body)
            try:
                require(type(result) is dict and result.get("scope")==self._scope(event))
                if self.renewal:
                    fp,credential_until,registry_until=self._renewal_credential(
                        self._plans[event["owner"]],event["session_hash"],confirmed=True)
                else:
                    fp,credential_until,registry_until=self._credential(
                        event["owner"],event["project"],event["device_id"],event["session_hash"],"existing")
                require(fp==certificate_sha256)
                confirmation={k:event[k] for k in ("window_id","challenge","owner","project","association_id",
                                                   "mode","device_id","certificate_sha256","session_hash")}
                confirmation.update(event_id=str(uuid4()),issued_at=int(time.time()),
                    credential_until=credential_until,registry_until=registry_until,ca_until=self._ca)
                until=min(self._close,credential_until,registry_until,self._ca)
                active=Lease(event,"active",until,min(self._mono_close,time.monotonic()+until-time.time()))
                self._call("confirm",confirmation,deadline,post_commit=True)
                require(self._valid(active))
                with self._state:
                    self._leases[certificate_sha256]=active
                return result # original wire response, unchanged
            except (ChannelDenied,StorageError):
                self._stopped.set()
                raise StorageError("confirmation outcome uncertain; preserve") from None

    def revoke(self,session,body):
        require(not self.renewal)
        with self._serialized(5.0) as deadline:
            result=self._core.pairing.browser_request(session,"revoke",body)
            # Revocation remains a domain operation; never infer a network
            # retirement from a browser claim. Preserve original lease fp
            # even if credential rotation has subsequently occurred.
            with self._state:
                matches=[l for l in self._leases.values() if l.event["owner"]==session.account and
                         l.event["device_id"]==body["device_id"]]
                if len(matches)>1:
                    self._stopped.set()
                    raise StorageError("retirement ambiguous")
                if matches:
                    lease=matches[0]
                    self._leases.pop(lease.event["certificate_sha256"])
                else:
                    lease=None
            if lease is not None and self._valid(lease):
                event={k:lease.event[k] for k in ("window_id","challenge","owner","project","association_id",
                                                  "device_id","certificate_sha256")}
                event.update(event_id=str(uuid4()),issued_at=int(time.time()))
                self._call("retire",event,deadline,post_commit=True)
            return result
