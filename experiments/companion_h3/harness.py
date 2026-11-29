"""H3.1 executable contract model. No server, real authentication or renderer."""
from dataclasses import dataclass, asdict, replace
from hashlib import sha256
from pathlib import Path
import json
import secrets
import stat

EXPORT = "export.synthetic.v1"
RELINK = "relink.sha256.v1"
RECEIPT = "receipt.v1"
PROFILE = "synthetic-hq-v1"
EXPORT_CAPS = frozenset({EXPORT, RELINK})
CAPS = EXPORT_CAPS | {RECEIPT}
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


def canonical_digest(value):
    return digest(json.dumps(value, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=True).encode("utf-8"))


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
    profile: str = PROFILE
    capability: str = EXPORT
    protocol: int = 1

    @property
    def snapshot_sha256(self):
        # Portable content in this model, NOT the real H2 ExecutionSpec schema.
        # No attempt, device, transport, request id or path in this digest.
        return canonical_digest({
            "schema": "companion-synthetic-snapshot-v1",
            "recipe_sha256": self.recipe_sha256,
            "sources": [asdict(source) for source in self.sources],
            "profile": self.profile,
            "capability": self.capability,
        })


@dataclass(frozen=True)
class Receipt:
    receipt_id: str
    request_sha256: str
    snapshot_sha256: str
    candidate_sha256: str
    size: int


@dataclass(frozen=True)
class ReceiptQuery:
    scope: Scope
    request_id: str
    receipt_id: str | None = None  # may be unknown after a lost commit response
    capability: str = RECEIPT
    protocol: int = 1


def request_fingerprint(request):
    return canonical_digest({
        "schema": "companion-synthetic-request-v1",
        "scope": asdict(request.scope),
        "request_id": request.request_id,
        "snapshot_sha256": request.snapshot_sha256,
        "capability": request.capability,
        "protocol": request.protocol,
    })


@dataclass
class TaskState:
    binding: tuple[str, str, str]  # owner, project, job
    snapshot_sha256: str
    request: Request
    status: str = "running"


class Authority:
    """Trusted Core double, in-process and monohilo; no persistence or network."""
    def __init__(self):
        self.tasks = {}
        self.grants = {}
        self.receipts = {}

    @staticmethod
    def task_key(scope):
        return (scope.environment, scope.task)

    @staticmethod
    def binding(scope):
        return (scope.owner, scope.project, scope.job)

    def activate(self, request):
        """Trusted Core claim/retry only, not a Companion capability."""
        scope = request.scope
        key = self.task_key(scope)
        if (scope.operation != "export" or type(scope.generation) is not int
                or scope.generation < 1):
            raise Rejected("invalid_attempt")
        old = self.tasks.get(key)
        if old is not None:
            if old.binding != self.binding(scope):
                raise Rejected("task_binding_conflict")
            if old.snapshot_sha256 != request.snapshot_sha256:
                raise Rejected("snapshot_denied")
            if old.status == "committed":
                raise Rejected("task_already_committed")
            if old.status == "cancelled":
                raise Rejected("task_cancelled")
            if (scope.generation <= old.request.scope.generation
                    or scope.attempt == old.request.scope.attempt):
                raise Rejected("generation_not_increasing")
            # Trusted new claim fences previous grants; the content is unchanged.
            old.request = request
            old.status = "running"
        else:
            self.tasks[key] = TaskState(self.binding(scope),
                                        request.snapshot_sha256, request)

    def invalidate(self, scope, reason):
        """Cancel/fail/interruption fences the exact attempt without a new claim."""
        task = self.tasks.get(self.task_key(scope))
        if task is None or task.request.scope != scope or task.status != "running":
            raise Rejected("attempt_stale")
        if reason not in {"cancelled", "failed", "interrupted"}:
            raise Rejected("invalid_transition")
        task.status = reason
        # All execution grants for this attempt now fail the state check.

    def issue(self, request, expires):
        scope = request.scope
        task = self.tasks.get(self.task_key(scope))
        if task is None or task.request.scope != scope or task.status != "running":
            raise Rejected("attempt_stale")
        if request_fingerprint(task.request) != request_fingerprint(request):
            raise Rejected("snapshot_denied")
        token = secrets.token_urlsafe(32)
        self.grants[token] = ("execute", request, expires)
        return token

    def revoke(self, token):
        self.grants.pop(token, None)

    def _grant(self, purpose, value, token, now):
        grant = self.grants.get(token)
        if grant is None or grant[0] != purpose or now >= grant[2]:
            raise Rejected("grant_denied")
        if grant[1] != value:
            if purpose == "execute" and grant[1].scope == value.scope:
                raise Rejected("snapshot_denied")
            raise Rejected("grant_denied")

    def lookup(self, request, token, now, fingerprint):
        self._grant("execute", request, token, now)
        key = self.task_key(request.scope)
        task = self.tasks.get(key)
        if (task is None or task.request.scope != request.scope
                or task.status not in {"running", "committed"}):
            raise Rejected("attempt_stale")
        if (fingerprint != request_fingerprint(request)
                or fingerprint != request_fingerprint(task.request)):
            raise Rejected("snapshot_denied")
        record = self.receipts.get(key)
        if record is None:
            return None
        saved_request, receipt = record
        if saved_request != request or receipt.request_sha256 != fingerprint:
            raise Rejected("receipt_conflict")
        return receipt

    def publish(self, request, token, now, fingerprint, candidate):
        prior = self.lookup(request, token, now, fingerprint)
        if prior is not None:
            if prior.candidate_sha256 != digest(candidate) or prior.size != len(candidate):
                raise Rejected("candidate_conflict")
            return prior
        key = self.task_key(request.scope)
        receipt = Receipt(secrets.token_hex(16), fingerprint, request.snapshot_sha256,
                          digest(candidate), len(candidate))
        self.receipts[key] = (request, receipt)
        self.tasks[key].status = "committed"
        return receipt

    def _receipt(self, query):
        record = self.receipts.get(self.task_key(query.scope))
        if record is None:
            raise Rejected("receipt_denied")
        request, receipt = record
        if (query.scope != replace(request.scope, operation="receipt")
                or query.request_id != request.request_id
                or (query.receipt_id is not None and query.receipt_id != receipt.receipt_id)
                or query.capability != RECEIPT or type(query.protocol) is not int
                or query.protocol != 1):
            raise Rejected("receipt_denied")
        return receipt

    def issue_receipt(self, query, expires):
        """Trusted Core authorizes a fresh query; no execution grant is renewed."""
        self._receipt(query)
        token = secrets.token_urlsafe(32)
        self.grants[token] = ("receipt", query, expires)
        return token

    def recover_receipt(self, query, token, now):
        self._grant("receipt", query, token, now)
        return self._receipt(query)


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

    def _require(self, protocol, capabilities):
        if self.negotiated is None:
            raise Rejected("handshake_required")
        if type(protocol) is not int or self.negotiated[0] != protocol:
            raise Rejected("protocol_incompatible")
        if not capabilities.issubset(self.negotiated[1]):
            raise Rejected("capability_missing")

    def recover(self, query, token, clock):
        if query.scope != replace(self.scope, operation="receipt"):
            raise Rejected("local_scope_denied")
        if query.capability != RECEIPT:
            raise Rejected("capability_missing")
        self._require(query.protocol, {RECEIPT})
        return self.authority.recover_receipt(query, token, clock())

    def run(self, request, token, clock, before_publish=lambda: None):
        if request.scope != self.scope:
            raise Rejected("local_scope_denied")
        if not request.sources or not request.request_id:
            raise Rejected("invalid_request")
        if request.scope.operation != "export" or request.capability != EXPORT:
            raise Rejected("capability_missing")
        self._require(request.protocol, EXPORT_CAPS)
        fingerprint = request_fingerprint(request)
        prior = self.authority.lookup(request, token, clock(), fingerprint)
        if prior is not None:
            return prior
        if request.profile != PROFILE:
            raise Rejected("profile_incompatible")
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
