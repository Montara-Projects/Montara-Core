"""H3.1 executable contract model. No server, real authentication or renderer."""
from dataclasses import dataclass, asdict
from hashlib import sha256
from pathlib import Path
import json
import secrets
import stat

CAPS = frozenset({"relink.sha256.v1", "export.synthetic.v1", "receipt.v1"})
LIMIT = 1024 * 1024  # fixture only, not a product limit


class Rejected(ValueError):
    pass


def negotiate(peer_min, peer_max, offered, required):
    if (type(peer_min) is not int or type(peer_max) is not int
            or not 1 <= peer_min <= peer_max or not peer_min <= 1 <= peer_max):
        raise Rejected("protocol_incompatible")
    available = CAPS.intersection(offered)
    if not set(required).issubset(available):
        raise Rejected("capability_missing")
    return 1, frozenset(available)


def digest(data):
    return sha256(data).hexdigest()


@dataclass(frozen=True)
class Scope:
    device: str
    origin: str
    environment: str
    owner: str
    project: str
    job: str
    task: str
    attempt: str
    generation: int
    operation: str = "export"


@dataclass(frozen=True)
class Source:
    representation: str
    revision: str
    kind: str
    sha256: str
    size: int


@dataclass(frozen=True)
class Request:
    scope: Scope
    request_id: str
    recipe_sha256: str
    sources: tuple[Source, ...]


@dataclass(frozen=True)
class Receipt:
    request_sha256: str
    candidate_sha256: str
    size: int


def request_fingerprint(request):
    return digest(json.dumps(asdict(request), sort_keys=True,
                             separators=(",", ":")).encode())


class Authority:
    """In-process trusted Core double: deliberately not persistent or networked."""
    def __init__(self):
        self.active = {}
        self.snapshots = {}
        self.grants = {}
        self.receipts = {}

    @staticmethod
    def task_key(scope):
        return (scope.environment, scope.owner, scope.project, scope.job, scope.task)

    def activate(self, request):
        scope = request.scope
        key = self.task_key(scope)
        if key in self.receipts:
            raise Rejected('task_already_committed')
        old = self.active.get(key)
        if old is not None and scope.generation <= old.generation:
            raise Rejected("generation_not_increasing")
        self.active[key] = scope
        self.snapshots[key] = request_fingerprint(request)

    def issue(self, request, expires):
        scope = request.scope
        if scope.operation != "export" or self.active.get(self.task_key(scope)) != scope:
            raise Rejected("attempt_stale")
        if self.snapshots[self.task_key(scope)] != request_fingerprint(request):
            raise Rejected("snapshot_denied")
        token = secrets.token_urlsafe(32)
        self.grants[token] = (scope, expires, request_fingerprint(request))
        return token

    def revoke(self, token):
        self.grants.pop(token, None)

    def check(self, scope, token, now):
        grant = self.grants.get(token)
        if grant is None or grant[0] != scope or now >= grant[1]:
            raise Rejected("grant_denied")
        if self.active.get(self.task_key(scope)) != scope:
            raise Rejected("attempt_stale")

    def lookup(self, request, token, now, fingerprint):
        self.check(request.scope, token, now)
        if fingerprint != request_fingerprint(request) or self.grants[token][2] != fingerprint:
            raise Rejected("snapshot_denied")
        record = self.receipts.get(self.task_key(request.scope))
        if record is None:
            return None
        scope, request_id, receipt = record
        if (scope, request_id, receipt.request_sha256) != (
                request.scope, request.request_id, fingerprint):
            raise Rejected("receipt_conflict")
        return receipt

    def publish(self, request, token, now, fingerprint, candidate):
        prior = self.lookup(request, token, now, fingerprint)
        if prior is not None:
            if prior.candidate_sha256 != digest(candidate):
                raise Rejected("candidate_conflict")
            return prior
        receipt = Receipt(fingerprint, digest(candidate), len(candidate))
        self.receipts[self.task_key(request.scope)] = (
            request.scope, request.request_id, receipt)
        return receipt


class TransferLedger:
    """Instrumented fake transport; not a packet capture or OS network policy."""
    def __init__(self):
        self.bytes = {"original": 0, "proxy": 0, "preview": 0, "receipt": 0}

    def send(self, kind, data):
        if kind not in self.bytes or kind == "original":
            raise Rejected("transfer_denied")
        self.bytes[kind] += len(data)


class LocalHarness:
    def __init__(self, authority, scope, bindings, transport):
        self.authority = authority
        self.scope = scope
        # Trusted fixture picker supplies bindings; no remote path parameter.
        self.bindings = dict(bindings)
        self.transport = transport
        self.renders = 0
        self.negotiated = None

    def handshake(self, peer_min, peer_max, offered, required):
        self.negotiated = None
        self.negotiated = negotiate(peer_min, peer_max, offered, required)
        return self.negotiated

    def run(self, request, token, clock, before_publish=lambda: None):
        if self.negotiated is None or not CAPS.issubset(self.negotiated[1]):
            raise Rejected("handshake_required")
        if request.scope != self.scope:
            raise Rejected("local_scope_denied")
        if not request.sources or not request.request_id:
            raise Rejected("invalid_request")
        fingerprint = request_fingerprint(request)
        prior = self.authority.lookup(request, token, clock(), fingerprint)
        if prior is not None:
            return prior
        snapshots = []
        for source in request.sources:
            if source.kind != "original":
                raise Rejected("hq_requires_original")
            path = self.bindings.get((source.representation, source.revision))
            if path is None or not 0 < source.size <= LIMIT:
                raise Rejected("source_missing")
            try:
                # Fixture only: production requires platform-specific secure
                # handles and staging. We use immutable verified bytes here.
                path = Path(path)
                if not stat.S_ISREG(path.lstat().st_mode):
                    raise Rejected("source_not_regular")
                with path.open("rb") as handle:
                    data = handle.read(LIMIT + 1)
            except OSError as exc:
                raise Rejected("source_missing") from exc
            if len(data) != source.size or digest(data) != source.sha256:
                raise Rejected("source_changed")
            snapshots.append(data)
        self.renders += 1
        candidate = b"SYNTHETIC-NOT-MP4:" + fingerprint.encode() + b":" + b":".join(
            digest(data).encode() for data in snapshots)
        before_publish()
        receipt = self.authority.publish(request, token, clock(), fingerprint, candidate)
        self.transport.send("receipt", json.dumps(asdict(receipt)).encode())
        return receipt
