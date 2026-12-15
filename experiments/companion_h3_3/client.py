"""H3.3 outbound HTTPS/mTLS client for the isolated Linux fixture.

No browser token, HTTP fallback, redirect, proxy, media upload or generic RPC.
Private keys are provisioned by the trusted operator, never by the server.
"""
from dataclasses import asdict, dataclass
import hashlib
import ipaddress
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import socket
import stat
import time
from uuid import UUID, uuid4

from montara_core.domain.execution import canonical_json, stage_semantics

FRAME_CAPABILITY = "export.stage-frame-v1"
EXPORT_CAPS = ("export.stage-engineering-v0", "relink.sha256.v1")
READ_CAPS = ("receipt.v1",)
ALL_CAPS = EXPORT_CAPS + READ_CAPS
MAX_BODY = 64 * 1024
OPS = {
    "issue-execution": {"ref", "request_id"},
    "authorize-execution": {"ref", "grant", "envelope_sha256"},
    "commit": {"ref", "grant", "envelope_sha256", "candidate_manifest", "location_id"},
    "issue-receipt": {"ref", "request_id"},
    "read-receipt": {"ref", "grant"},
}


class ChannelError(RuntimeError):
    """Sanitized failure; never include an untrusted body, token or local path."""


class ChannelRejected(ChannelError):
    """Authenticated HTTP refusal, distinct from unavailable transport."""
    def __init__(self,status):
        super().__init__("channel operation rejected")
        self.status=status


class ResponseLost(ChannelError):
    """Response body deliberately unread after successful headers in the QA gate."""


def check(condition, message="invalid channel metadata"):
    if not condition:
        raise ChannelError(message)


def uuid4_value(value):
    try:
        parsed = UUID(value)
        return str(parsed) == value and parsed.version == 4
    except (ValueError, TypeError, AttributeError):
        return False


def sha_value(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) is not None


def bounded_key(value):
    return (isinstance(value, str) and 1 <= len(value) <= 120
            and value == value.strip() and all(32 <= ord(c) < 127 for c in value))


def exact_dict(value, keys):
    return isinstance(value, dict) and set(value) == set(keys)


def private_key(path):
    """Fixture-only Linux custody; trusted private directory/ancestors, same UID."""
    p = Path(path)
    if os.name == "nt":
        try:
            from native_fs import verify_private
            verify_private(p.parent)
            verify_private(p)
            check(stat.S_ISREG(p.lstat().st_mode), "unsafe device key custody")
        except OSError:
            raise ChannelError("unsafe device key custody") from None
        return p
    try:
        info = p.lstat()
        parent = p.parent.lstat()
        check(p.is_absolute() and p.resolve() == p and stat.S_ISREG(info.st_mode)
              and stat.S_ISDIR(parent.st_mode) and info.st_uid == parent.st_uid == os.getuid()
              and stat.S_IMODE(info.st_mode) == 0o600 and stat.S_IMODE(parent.st_mode) == 0o700,
              "unsafe device key custody")
    except OSError:
        raise ChannelError("device key unavailable") from None
    return p


def validated_ref(ref):
    value = asdict(ref) if not isinstance(ref, dict) else dict(ref)
    check(exact_dict(value, {"job_id", "id", "generation", "task_id"})
          and all(uuid4_value(value[k]) for k in ("job_id", "id", "task_id"))
          and type(value["generation"]) is int and value["generation"] > 0)
    return value


def validated_manifest(value, ref, *, expected_semantics=None, max_candidate_bytes=256*1024**2):
    keys = {"schema", "job_id", "task_id", "attempt_id", "generation", "recipe_revision_id",
            "snapshot_sha256", "stage_semantics", "candidate"}
    check(exact_dict(value, keys) and value["schema"] == 2
          and (value["job_id"], value["task_id"], value["attempt_id"], value["generation"]) ==
          (ref["job_id"], ref["task_id"], ref["id"], ref["generation"])
          and uuid4_value(value["recipe_revision_id"]) and sha_value(value["snapshot_sha256"])
          and value["stage_semantics"] == (stage_semantics() if expected_semantics is None else expected_semantics))
    c = value["candidate"]
    check(exact_dict(c, {"sha256", "size_bytes", "engine_version", "engine_revision"})
          and sha_value(c["sha256"]) and type(c["size_bytes"]) is int
          and type(max_candidate_bytes) is int and 0 < max_candidate_bytes <= 2*1024**3
          and 0 < c["size_bytes"] <= max_candidate_bytes
          and c["engine_version"] == value["stage_semantics"]["engine_version"]
          and c["engine_revision"] == value["stage_semantics"]["engine_revision"])
    return value


def _unique(pairs):
    result = {}
    for k, v in pairs:
        check(k not in result, "duplicate response field")
        result[k] = v
    return result


def validate_scope(scope):
    check(exact_dict(scope, {"owner", "project", "device", "origin", "environment"})
          and all(uuid4_value(scope[k]) for k in ("owner", "project", "device"))
          and all(bounded_key(scope[k]) for k in ("origin", "environment")),
          "invalid local enrolment context")
    return dict(scope)


def validate_endpoint(host, port, remote_lab):
    check(type(port) is int and 1 <= port <= 65535 and type(remote_lab) is bool,
          "invalid channel endpoint")
    if host in {"localhost", "127.0.0.1"}:
        return
    # Explicit laboratory opt-in, numeric RFC1918 only. No DNS, URL, public
    # address, proxy or implicit production endpoint.
    try:
        addr = ipaddress.IPv4Address(host)
        check(remote_lab and str(addr) == host and any(addr in ipaddress.IPv4Network(net)
              for net in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")),
              "isolated channel endpoint required")
    except (ValueError, TypeError):
        raise ChannelError("isolated channel endpoint required") from None


@dataclass(frozen=True)
class RemoteService:
    """Trusted, explicit service identity, independent of dial route.

    The operator supplies this configuration and the product CA separately
    from the peer/relay. It is not inferred from a URL, response or scope.
    """
    name: str
    port: int = 443
    pilot_endpoint: tuple[str,int] | None = None

    def __post_init__(self):
        check(isinstance(self.name,str) and self.name.isascii() and len(self.name)<=253,
              "invalid remote service identity")
        labels=self.name.split(".")
        check(len(labels)>=2 and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",v)
                                     for v in labels) and not labels[-1].isdigit(),
              "invalid remote service identity")
        check(type(self.port) is int and 1<=self.port<=65535,"invalid remote service port")
        if self.pilot_endpoint is not None:
            check(type(self.pilot_endpoint) is tuple and len(self.pilot_endpoint)==2,"invalid pilot endpoint")
            validate_pilot_endpoint(*self.pilot_endpoint)

    @property
    def authority(self):
        return self.name if self.port==443 else f"{self.name}:{self.port}"


def validate_pilot_endpoint(host,port):
    """Fixed numeric public-unicast route; not authorization to deploy WAN."""
    check(isinstance(host,str) and type(port) is int and 1<=port<=65535,
          "invalid pilot endpoint")
    try:
        addr=ipaddress.IPv4Address(host)
        # Be conservative across Python versions: explicitly exclude IANA
        # protocol/benchmark/documentation and transition networks too.
        excluded=("0.0.0.0/8","100.64.0.0/10","192.0.0.0/24","192.0.2.0/24",
                  "192.88.99.0/24","198.18.0.0/15","198.51.100.0/24","203.0.113.0/24",
                  "224.0.0.0/4","240.0.0.0/4")
        check(str(addr)==host and addr.is_global and not
              (addr.is_private or addr.is_reserved or addr.is_multicast or addr.is_loopback or
               addr.is_link_local or addr.is_unspecified) and
              not any(addr in ipaddress.IPv4Network(net) for net in excluded),
              "public unicast IPv4 required for pilot")
    except (ValueError,TypeError):
        raise ChannelError("invalid pilot endpoint") from None


def remote_service_option(name,port,pilot_endpoint=None):
    check(name is not None or (port is None and pilot_endpoint is None),
          "service options require service name")
    endpoint=None
    if pilot_endpoint is not None:
        check(isinstance(pilot_endpoint,str) and pilot_endpoint.count(":")==1,
              "pilot endpoint must be numeric IPv4:port")
        host,raw=pilot_endpoint.split(":")
        check(raw.isascii() and raw.isdecimal() and 1<=len(raw)<=5 and
              str(int(raw))==raw,"invalid pilot port")
        endpoint=(host,int(raw))
    return None if name is None else RemoteService(name,443 if port is None else port,endpoint)


def validate_remote_endpoint(host,port,*,service=None):
    if service is not None:
        check(type(service) is RemoteService,"invalid remote profile")
        if service.pilot_endpoint is not None:
            validate_pilot_endpoint(host,port)
            check((host,port)==service.pilot_endpoint,"dial does not match explicit pilot endpoint")
            return
    # No resolver, public address, IPv6, URL, proxy, wildcard or implicit route.
    check(isinstance(host,str),"numeric laboratory endpoint required")
    try:
        addr=ipaddress.IPv4Address(host)
        check(str(addr)==host,"numeric laboratory endpoint required")
    except (ValueError,TypeError):
        raise ChannelError("numeric laboratory endpoint required") from None
    validate_endpoint(host,port,True)


class _ServiceConnection(http.client.HTTPSConnection):
    """Connect only to explicit numeric route; authenticate logical service.

    Certificate chain and hostname are checked by SSLContext. Exact DNS SAN
    is an additional condition before any HTTP metadata is sent, not a
    replacement for chain/hostname validation.
    """
    def __init__(self,host,port,service,*,context,timeout):
        super().__init__(service.name,service.port,context=context,timeout=timeout)
        self.endpoint=(host,port)
        self.service=service

    def connect(self):
        check(self._tunnel_host is None,"remote tunnel forbidden")
        raw=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        tls=None
        try:
            raw.settimeout(self.timeout)
            raw.connect(self.endpoint)
            tls=self._context.wrap_socket(raw,server_hostname=self.service.name)
            check(("DNS",self.service.name) in tls.getpeercert().get("subjectAltName",()),
                  "remote service DNS SAN mismatch")
            self.sock=tls
        except BaseException:
            if tls is not None:
                tls.close()
            raw.close()
            raise


class TLSMetadataTransport:
    """Bounded TLS metadata exchange; no redirects, proxy, browser credential."""
    operations = frozenset()

    def __init__(self, host, port, ca, cert, key, *, timeout=10, remote_lab=False, remote_service=None):
        if remote_service is None:
            validate_endpoint(host, port, remote_lab)
        else:
            check(type(remote_service) is RemoteService and remote_lab is False,
                  "remote service and legacy remote lab are mutually exclusive")
            validate_remote_endpoint(host,port,service=remote_service)
        self.remote_service=remote_service
        check(type(timeout) in {int,float} and 0 < timeout <= 60, "invalid timeout")
        self.host, self.port, self.timeout = host, port, timeout
        try:
            if remote_service is None:
                context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca))
            else:
                # A fresh context with only the explicitly supplied product
                # CA; never load the OS trust store or SSL_CERT_FILE defaults.
                context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.load_verify_locations(cafile=str(ca))
                context.hostname_checks_common_name=False
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(str(cert), str(private_key(key)))
        except (OSError, ValueError, ssl.SSLError):
            raise ChannelError("TLS credential configuration rejected") from None
        check(context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED)
        self.context = context
        self.traffic = {
            "metadata_tx": 0, "metadata_rx": 0, "receipt_rx": 0,
            "original_tx": 0, "candidate_tx": 0, "proxy_tx": 0, "preview_tx": 0,
            "requests_sent": 0, "responses_read": 0,
        }

    def _exchange(self, operation, payload, *, nonce=None, discard_response=False):
        check(operation in self.operations)
        check("nonce" not in payload)
        nonce = str(uuid4()) if nonce is None else nonce
        check(uuid4_value(nonce))
        body = canonical_json({**payload, "nonce": nonce}).encode("utf-8")
        check(len(body) <= MAX_BODY, "request exceeds channel limit")
        headers={"Content-Type": "application/json", "Accept": "application/json",
                 "Connection": "close", "Content-Length": str(len(body))}
        if self.remote_service is None:
            conn=http.client.HTTPSConnection(self.host,self.port,context=self.context,timeout=self.timeout)
        else:
            headers["Host"]=self.remote_service.authority
            conn=_ServiceConnection(self.host,self.port,self.remote_service,
                                    context=self.context,timeout=self.timeout)
        try:
            conn.request("POST", "/companion/v1/" + operation, body,headers)
            # Actual body written to TLS socket (not TCP/TLS framing; no retries).
            self.traffic["metadata_tx"] += len(body)
            self.traffic["requests_sent"] += 1
            response = conn.getresponse()
            if response.status != 200:
                if self.remote_service is not None and response.status in (429,503):
                    raise ChannelError("remote channel temporarily unavailable; no automatic retry")
                raise ChannelRejected(response.status)
            if discard_response:
                check(operation == "commit")
                # Successful headers received, response body intentionally unread.
                raise ResponseLost("commit response unavailable; recover receipt")
            check(response.getheader("Content-Type", "").split(";")[0].strip().lower()
                  == "application/json", "unexpected response type")
            check(response.getheader("Transfer-Encoding") is None, "unsupported response framing")
            length = response.getheader("Content-Length")
            check(length is not None and length.isascii() and length.isdecimal()
                  and 0 < int(length) <= MAX_BODY, "response exceeds channel limit")
            raw = response.read(int(length))
            kind = "receipt_rx" if operation in {"commit", "read-receipt"} else "metadata_rx"
            self.traffic[kind] += len(raw)
            self.traffic["responses_read"] += 1
            check(len(raw) == int(length), "incomplete response")
            try:
                result = json.loads(raw, object_pairs_hook=_unique,
                                    parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
            except (ValueError, UnicodeError, RecursionError):
                raise ChannelError("invalid response JSON") from None
            check(isinstance(result, dict) and "error" not in result, "invalid channel response")
            return result
        except (OSError, http.client.HTTPException, ssl.SSLError):
            raise ChannelError("authenticated channel unavailable; no automatic retry") from None
        finally:
            conn.close()

class ChannelClient(TLSMetadataTransport):
    """Existing device operations; separately trusted scope, no automatic retry."""
    operations = frozenset({"hello", *OPS})

    def __init__(self, host, port, ca, cert, key, expected_scope, *, timeout=10, remote_lab=False,
                 remote_service=None):
        self.expected_scope = validate_scope(expected_scope)
        super().__init__(host, port, ca, cert, key, timeout=timeout, remote_lab=remote_lab,
                         remote_service=remote_service)
        self.negotiated = frozenset()

    def hello(self, capabilities=ALL_CAPS, *, protocol_min=1, protocol_max=1):
        self.negotiated = frozenset()
        check(type(protocol_min) is int and type(protocol_max) is int
              and 1 <= protocol_min <= protocol_max)
        check(isinstance(capabilities, (tuple, list)) and len(capabilities) <= 16
              and all(bounded_key(c) for c in capabilities))
        response = self._exchange("hello", {"protocol_min": protocol_min,
                    "protocol_max": protocol_max, "capabilities": list(capabilities)})
        check(exact_dict(response, {"protocol", "capabilities", "scope"})
              and type(response["protocol"]) is int and response["protocol"] == 1
              and protocol_min <= 1 <= protocol_max and response["scope"] == self.expected_scope,
              "enrolment or protocol mismatch")
        got = response["capabilities"]
        check(isinstance(got, list) and all(isinstance(c, str) for c in got)
              and set(got).issubset(set(capabilities) & set(ALL_CAPS)), "invalid capability response")
        self.negotiated = frozenset(got)
        return response

    def _operate(self, operation, ref, *, discard_response=False, **fields):
        ref = validated_ref(ref)
        check(set(fields) == OPS[operation] - {"ref"})
        required = READ_CAPS if operation in {"issue-receipt", "read-receipt"} else EXPORT_CAPS
        check(set(required).issubset(self.negotiated), "operation capability not negotiated")
        if "request_id" in fields:
            check(bounded_key(fields["request_id"]))
        if "grant" in fields:
            check(isinstance(fields["grant"], str)
                  and re.fullmatch("[A-Za-z0-9_-]{43}", fields["grant"]) is not None)
        if "envelope_sha256" in fields:
            check(sha_value(fields["envelope_sha256"]))
        if operation == "commit":
            check(uuid4_value(fields["location_id"]))
            self._validate_commit_manifest(fields["candidate_manifest"], ref)
        return self._exchange(operation, {"protocol": 1, "capabilities": list(required),
                              "ref": ref, **fields}, discard_response=discard_response)

    def _validate_commit_manifest(self,manifest,ref):
        validated_manifest(manifest,ref)

    def issue_execution(self, ref, request_id):
        result = self._operate("issue-execution", ref, request_id=request_id)
        check(exact_dict(result, {"grant", "envelope"}) and isinstance(result["envelope"], dict)
              and isinstance(result["grant"], str)
              and re.fullmatch("[A-Za-z0-9_-]{43}", result["grant"]) is not None)
        return result["grant"], result["envelope"]

    def authorize_execution(self, ref, grant, envelope_sha256):
        return self._operate("authorize-execution", ref, grant=grant,
                             envelope_sha256=envelope_sha256)

    def commit(self, ref, grant, envelope_sha256, candidate_manifest, location_id,
               *, discard_response=False):
        return self._operate("commit", ref, grant=grant, envelope_sha256=envelope_sha256,
                             candidate_manifest=candidate_manifest, location_id=location_id,
                             discard_response=discard_response)

    def issue_receipt(self, ref, request_id):
        result = self._operate("issue-receipt", ref, request_id=request_id)
        check(exact_dict(result, {"grant"}) and isinstance(result["grant"], str)
              and re.fullmatch("[A-Za-z0-9_-]{43}", result["grant"]) is not None)
        return result["grant"]

    def read_receipt(self, ref, grant):
        return self._operate("read-receipt", ref, grant=grant)


LIFECYCLE="lifecycle.v1"


class LifecycleClient(ChannelClient):
    """Opt-in extension; legacy ChannelClient keeps its exact wire format."""
    operations=ChannelClient.operations | {"discover","status","register-original"}

    def __init__(self,*args,frame_enabled=False,**kwargs):
        check(type(frame_enabled) is bool,"explicit frame mode")
        self.frame_enabled=frame_enabled
        self._running_manifest=None
        super().__init__(*args,**kwargs)

    def hello(self,capabilities=None,*,protocol_min=1,protocol_max=1):
        self.negotiated=frozenset()
        self._running_manifest=None
        allowed=ALL_CAPS+(LIFECYCLE,)+((FRAME_CAPABILITY,) if self.frame_enabled else ())
        if capabilities is None:
            capabilities=allowed
        check(protocol_min==protocol_max==1 and LIFECYCLE in capabilities and
              (FRAME_CAPABILITY in capabilities)==self.frame_enabled,
              "explicit frame negotiation required")
        result=self._exchange("hello",{"protocol_min":1,"protocol_max":1,
            "capabilities":list(capabilities),"issued_at":int(time.time())})
        check(exact_dict(result,{"protocol","capabilities","scope"}) and type(result["protocol"]) is int
              and result["protocol"]==1 and result["scope"]==self.expected_scope)
        got=result["capabilities"]
        check(isinstance(got,list) and all(isinstance(v,str) for v in got)
              and LIFECYCLE in got and set(got)<=set(capabilities)&set(allowed)
              and (not self.frame_enabled or FRAME_CAPABILITY in got),
              "lifecycle capability unavailable")
        self.negotiated=frozenset(got)
        return result

    def _exchange(self,operation,payload,**kwargs):
        if operation!="hello":
            check(LIFECYCLE in self.negotiated,"lifecycle not negotiated")
            caps=list(payload.get("capabilities",[]))
            if operation in {"discover","status","register-original"}:
                caps=list(EXPORT_CAPS if operation!="register-original" else ("relink.sha256.v1",))
            if self.frame_enabled and operation!="register-original":
                # Explicit opt-in; legacy operations retain their original wire.
                caps.append(FRAME_CAPABILITY)
            check(set(caps).issubset(self.negotiated),"operation capability not negotiated")
            if LIFECYCLE not in caps:
                caps.append(LIFECYCLE)
            payload={**payload,"capabilities":caps,"issued_at":int(time.time()),"protocol":1}
        return super()._exchange(operation,payload,**kwargs)

    def _assignment(self,value):
        check(exact_dict(value,{"ref","request_id","state","envelope"}))
        ref=validated_ref(value["ref"])
        check(bounded_key(value["request_id"]) and value["state"] in
              {"running","succeeded","failed","cancelled","interrupted","superseded"})
        if value["state"]=="running":
            from local import validate_envelope
            from montara_core.domain.companion import envelope_digest
            scope={**self.expected_scope,"job":ref["job_id"],"task":ref["task_id"],
                   "attempt":ref["id"],"generation":ref["generation"],"operation":"export"}
            envelope=value["envelope"]
            check(isinstance(envelope,dict))
            validate_envelope(envelope,envelope_digest(envelope),scope,value["request_id"],
                              frame_enabled=self.frame_enabled and FRAME_CAPABILITY in self.negotiated,
                              song_enabled=getattr(self,"song_enabled",False) and "song.full.v1" in self.negotiated,
                              original_budget=getattr(self,"original_budget",8*1024**3))
            if self.frame_enabled:
                snap=envelope["snapshot"]
                correlation=(ref,snap["recipe_revision_id"],envelope["snapshot_sha256"],snap["stage_semantics"],envelope["max_candidate_bytes"])
                check(self._running_manifest is None or self._running_manifest==correlation,
                      "running assignment changed")
                self._running_manifest=correlation
        else:
            check(value["envelope"] is None)
            if self._running_manifest is not None and self._running_manifest[0]==ref:
                self._running_manifest=None
        return value

    def _validate_commit_manifest(self,manifest,ref):
        if not self.frame_enabled:
            return super()._validate_commit_manifest(manifest,ref)
        check(FRAME_CAPABILITY in self.negotiated and self._running_manifest is not None,
              "frame commit without negotiated running assignment")
        actual,revision,digest,semantics,limit=self._running_manifest
        check(actual==ref,"frame commit reference changed")
        validated_manifest(manifest,ref,expected_semantics=semantics,max_candidate_bytes=limit)
        check((manifest["recipe_revision_id"],manifest["snapshot_sha256"])==(revision,digest),
              "frame manifest revision changed")

    def discover(self):
        value=self._exchange("discover",{})
        check(exact_dict(value,{"assignments"}) and isinstance(value["assignments"],list)
              and len(value["assignments"])<=1)
        return [self._assignment(x) for x in value["assignments"]]

    def status(self,ref):
        ref=validated_ref(ref)
        value=self._assignment(self._exchange("status",{"ref":ref}))
        check(value["ref"]==ref,"different attempt")
        return value

    def register_original(self,selection_id,kind,digest,size):
        check(uuid4_value(selection_id) and kind in {"video","audio"} and sha_value(digest)
              and type(size) is int and 0<size<=((min(self.original_budget,2**32+7) if kind=="audio" else self.original_budget)
              if getattr(self,"song_enabled",False) and "song.full.v1" in self.negotiated else 32*1024*1024))
        value=self._exchange("register-original",{"selection_id":selection_id,"kind":kind,
            "role":"original","sha256":digest,"size_bytes":size,"consent":True})
        check(exact_dict(value,{"representation_id","revision","sha256","size_bytes","kind","role","location_id"})
              and all(uuid4_value(value[k]) for k in ("representation_id","location_id"))
              and type(value["revision"]) is int and value["revision"]>0
              and (value["sha256"],value["size_bytes"],value["kind"],value["role"])==
              (digest,size,kind,"original"))
        return value
