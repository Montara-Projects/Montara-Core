"""Full-song local media data plane; no listener, Core authority or browser state.

Caller owns the private scratch directory and its reservation. Source and
scratch streams must be opened through the existing private native boundary.
A view is not qualified merely by constructing it or by reading byte ranges.
"""
from dataclasses import dataclass
import hashlib
import os
import re
import secrets
import stat
import threading
import time

BLOCK = 256 * 1024
MAX_READERS = 2
FRESH_SECONDS = 10
TOKEN = re.compile(r"[0-9a-f]{64}")
RANGE = re.compile(r"bytes=([0-9]{0,20})-([0-9]{0,20})")
MIMES = frozenset(("video/mp4", "video/quicktime", "audio/wav"))


class RangeDenied(ValueError):
    pass


class RangeUnsatisfiable(RangeDenied):
    def __init__(self,size):
        super().__init__("unsatisfiable range")
        self.size=size


def require(ok, label):
    if not ok:
        raise RangeDenied(label)


def byte_interval(header, size):
    """Single range, inclusive HTTP end; internal interval is half-open."""
    require(type(size) is int and 0 < size <= 2**53-1, "media size")
    if header is None:
        return 200, 0, size
    match = RANGE.fullmatch(header) if type(header) is str else None
    require(match is not None, "range syntax")
    left, right = match.groups()
    require(bool(left or right), "empty range")
    if not left:
        suffix = int(right)
        require(suffix > 0, "empty suffix")
        return 206, max(0, size-suffix), size
    start = int(left)
    end = min(size, int(right)+1) if right else size
    require(0 <= start < end <= size, "unsatisfiable range")
    return 206, start, end


def media_request(headers, port, path):
    """Strict browser GET gate, in addition to loopback peer and capability.

    Origin is optional for browser media GET. Fetch Metadata and the exact
    random path capability are required, not a CORS policy or a cookie.
    """
    def one(name, expected):
        return headers.get_all(name, []) == [expected]
    require(one("Host", "127.0.0.1:"+str(port)) and
            one("Sec-Fetch-Site", "same-origin") and
            headers.get_all("Sec-Fetch-Dest", []) in (["audio"], ["video"]) and
            headers.get_all("Origin", []) in ([], ["http://127.0.0.1:"+str(port)]) and
            not headers.get_all("Cookie", []) and
            not headers.get_all("Transfer-Encoding", []) and
            not headers.get_all("Content-Length", []), "local media request")
    match = re.fullmatch(r"/preview-media/([0-9a-f]{64})", path)
    require(match is not None, "local media capability")
    ranges = headers.get_all("Range", [])
    require(len(ranges) <= 1, "multiple ranges")
    return match.group(1), ranges[0] if ranges else None


def fingerprint(stream):
    s = os.fstat(stream.fileno())
    require(stat.S_ISREG(s.st_mode), "regular scratch file")
    return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def copy_verified(source, target, *, size, digest, still_allowed):
    """Stream exact bytes to an exclusively opened private file, then fsync.

    No whole-file allocation. A failure leaves scratch for caller recovery.
    """
    require(type(size) is int and 0 < size <= 2**53-1 and
            type(digest) is str and TOKEN.fullmatch(digest) is not None,
            "source binding")
    before = fingerprint(source)
    require(before[2] == size, "source size changed")
    h = hashlib.sha256()
    remaining = size
    while remaining:
        require(still_allowed(), "preview preparation stopped")
        data = source.read(min(BLOCK, remaining))
        require(bool(data), "short source")
        h.update(data)
        require(target.write(data) == len(data), "short scratch write")
        remaining -= len(data)
    require(not source.read(1) and fingerprint(source) == before and
            h.hexdigest() == digest and still_allowed(), "source identity changed")
    target.flush()
    os.fsync(target.fileno())


@dataclass(frozen=True)
class Medium:
    representation_id: str
    mime: str
    stream: object
    size: int
    identity: tuple
    io_lock: object


class RangeView:
    """One exact local view with bounded reads and fail-closed freshness.

    Only the serialized authenticated control plane may refresh authority or
    declare readiness. Data readers never call Core or mutate RPC sequence.
    Caller holds native read-only handles until close has drained.
    """
    def __init__(self, *, deadline, clock=time.monotonic, still_live=lambda:True):
        require(type(deadline) in (int, float) and deadline > clock(), "view deadline")
        self.clock, self.deadline, self.still_live = clock, deadline, still_live
        self._lock = threading.RLock()
        self._drained = threading.Condition(self._lock)
        self._items = {}
        self._readers = 0
        self._closed = False
        self._ready = False
        self._checked = None

    def add_verified(self, representation_id, mime, stream, *, size, digest, still_allowed):
        """Rehash actual read-only scratch bytes before issuing a capability."""
        require(mime in MIMES and type(representation_id) is str and
                bool(representation_id) and type(size) is int and size > 0 and
                type(digest) is str and TOKEN.fullmatch(digest) is not None,
                "scratch binding")
        require(not stream.writable(), "read-only scratch handle required")
        identity = fingerprint(stream)
        require(identity[2] == size, "scratch size")
        stream.seek(0)
        h = hashlib.sha256()
        remaining = size
        while remaining:
            require(still_allowed(), "scratch verification stopped")
            data = stream.read(min(BLOCK, remaining))
            require(bool(data), "short scratch")
            h.update(data)
            remaining -= len(data)
        require(not stream.read(1) and fingerprint(stream) == identity and
                h.hexdigest() == digest and still_allowed(), "scratch identity")
        with self._lock:
            require(not self._closed and not self._ready and len(self._items) < 3 and
                    all(x.representation_id != representation_id for x in self._items.values()),
                    "view source set")
            token = secrets.token_hex(32)
            self._items[token] = Medium(representation_id, mime, stream, size, identity, threading.Lock())
            return "/preview-media/"+token

    def authorize_ready(self):
        """After caller's exact Core readback and all integral checks."""
        with self._lock:
            require(not self._closed and not self._ready and 2 <= len(self._items) <= 3 and
                    self.clock() < self.deadline, "view not ready")
            self._ready = True
            self._checked = self.clock()

    def refresh(self):
        """Only after a successful authenticated authority recheck."""
        with self._lock:
            require(self._live(), "view expired or revoked")
            self._checked = self.clock()

    def _live(self):
        now = self.clock()
        return (not self._closed and self._ready and self._checked is not None and
                now < self.deadline and now-self._checked < FRESH_SECONDS and self.still_live())

    def acquire(self, token, header):
        with self._lock:
            require(self._live() and token in self._items and self._readers < MAX_READERS,
                    "media unavailable")
            item = self._items[token]
            try:
                status, start, end = byte_interval(header, item.size)
            except RangeDenied:
                raise RangeUnsatisfiable(item.size) from None
            self._readers += 1
            return Reader(self, item, status, start, end)

    def close(self, *, timeout=1.0):
        """Revoke immediately; caller must preserve custody if drain fails."""
        require(type(timeout) in (int, float) and 0 <= timeout <= 10, "drain timeout")
        with self._drained:
            self._closed = True
            return self._drained.wait_for(lambda: self._readers == 0, timeout=timeout)

    def _release(self):
        with self._drained:
            self._readers -= 1
            self._drained.notify_all()


class Reader:
    def __init__(self, view, item, status, start, end):
        self.view, self.item, self.status = view, item, status
        self.start, self.end = start, end
        self.offset = start
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        with self.view._lock:
            if not self.closed:
                self.closed = True
                self.view._release()

    def read(self):
        """At most BLOCK bytes, with identity and authority checked per read."""
        with self.item.io_lock:
            with self.view._lock:
                require(not self.closed and self.view._live(), "media view stopped")
            require(fingerprint(self.item.stream) == self.item.identity, "scratch changed")
            if self.offset == self.end:
                return b""
            self.item.stream.seek(self.offset)
            data = self.item.stream.read(min(BLOCK, self.end-self.offset))
            with self.view._lock:
                require(not self.closed and bool(data) and fingerprint(self.item.stream) == self.item.identity and
                        self.view._live(), "scratch or authority changed")
                self.offset += len(data)
                return data
