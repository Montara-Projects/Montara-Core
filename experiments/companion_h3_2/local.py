"""H3.2/H3.4 shared local fixture boundary; no device auth or remote API."""
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import errno
from uuid import UUID

if os.name == "nt":
    import native_fs
import time

from montara_core.domain.execution import (
    ExecutionSpec, InputFile, OutputProfile, Shot, canonical_json,
    snapshot_digest, spec_document, stage_semantics,
)


class LocalError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise LocalError(message)


def name(value):
    require(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value),
            "invalid identifier")
    return value


def locator(value):
    require(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,180}", value)
            and value not in {".", ".."}, "invalid local selection")
    return value


def fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


class Root:
    """Trusted picker chooses an absolute directory; retain its original identity.

    Linux-only; ancestors of the configured private root are operator trusted.
    No claim of isolation against a malicious process running as the same UID.
    """
    def __init__(self, path):
        self.path = Path(path)
        require(self.path.is_absolute() and self.path.resolve() == self.path,
                "root must be canonical")
        with self.open() as fd:
            self.identity = directory_identity(fd)

    @contextmanager
    def open(self):
        if os.name == "nt":
            fd = native_fs.Directory(self.path)
        else:
            if sys.platform == "darwin":
                info = self.path.lstat()
                require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) & 0o077 == 0,
                        "private local root required")
            fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            if hasattr(self, "identity"):
                require(self.identity == directory_identity(fd), "root changed")
            yield fd
        finally:
            if os.name == "nt":
                fd.close()
            else:
                os.close(fd)


def directory_identity(fd):
    if os.name == "nt":
        return native_fs.identity(fd)
    info = os.fstat(fd)
    return info.st_dev, info.st_ino


def sync_dir(fd):
    if os.name == "nt":
        # Windows directory flush is not guaranteed/supported by this API.
        # File fsync + no-overwrite link + journal give process-restart only.
        fd.check()
        return
    try:
        os.fsync(fd)
    except OSError as exc:
        if sys.platform != "darwin" or exc.errno != errno.EINVAL:
            raise


def mkdir_at(fd, filename):
    if os.name == "nt":
        native_fs.mkdir(fd, locator(filename))
    else:
        os.mkdir(locator(filename), 0o700, dir_fd=fd)


def link_at(src, source, dst, target):
    if os.name == "nt":
        native_fs.link(src, locator(source), dst, locator(target))
    else:
        os.link(locator(source), locator(target), src_dir_fd=src, dst_dir_fd=dst,
                follow_symlinks=False)


def unlink_at(fd, filename):
    if os.name == "nt":
        native_fs.unlink(fd, locator(filename))
    else:
        os.unlink(locator(filename), dir_fd=fd)


@contextmanager
def exclusive(fd, filename):
    if os.name == "nt":
        with native_fs.open_file(fd, locator(filename), write=True) as stream:
            yield stream
        return
    out = os.open(locator(filename), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                  0o600, dir_fd=fd)
    with os.fdopen(out, "wb") as stream:
        yield stream


@contextmanager
def regular(fd, filename):
    if os.name == "nt":
        with native_fs.open_file(fd, locator(filename)) as stream:
            require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "not regular")
            yield stream
        return
    descriptor = os.open(locator(filename), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                         dir_fd=fd)
    with os.fdopen(descriptor, "rb") as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "not regular")
        yield stream


def file_identity(stream):
    if os.name == "nt":
        return native_fs.file_identity(stream)
    info = os.fstat(stream.fileno())
    return info.st_dev, info.st_ino


def hash_stream(stream, *, limit, target=None, still_allowed=None):
    before = os.fstat(stream.fileno())
    original_identity = file_identity(stream)
    require(0 < before.st_size <= limit, "byte limit")
    h = hashlib.sha256()
    size = 0
    while chunk := stream.read(1024 * 1024):
        require(still_allowed is None or still_allowed(),"local read stopped")
        size += len(chunk)
        require(size <= limit, "byte limit")
        h.update(chunk)
        if target is not None:
            require(target.write(chunk)==len(chunk),"short local write")
    require(still_allowed is None or still_allowed(),"local read stopped")
    require(fingerprint(before) == fingerprint(os.fstat(stream.fileno()))
            and size == before.st_size and file_identity(stream) == original_identity, "file changed while reading")
    return h.hexdigest(), size


@dataclass(frozen=True)
class Binding:
    root: Root
    filename: str
    sha256: str
    size_bytes: int


FRAME_CAPABILITY = "export.stage-frame-v1"
FRAME_PROFILE = "stage-frame-v1"
SONG_FRAME_PROFILE = "stage-frame-song-v1"
SONG_CAPABILITY = "song.full.v1"
SONG_MAX_FRAMES = 23400
SONG_SOURCE_ENDPOINT = 24*3600*30
SONG_MASTER_BYTES = 320*1024**2
SONG_CANDIDATE_BYTES = 2*1024**3
SONG_DEFAULT_BUDGET = 8*1024**3

def song_budget(value):
    require(type(value) is int and 0 < value <= 2**53-1-SONG_MASTER_BYTES, "trusted original budget")
    return value

def _uuid4(value):
    try:
        return type(value) is str and str(UUID(value))==value and UUID(value).version==4
    except (ValueError,TypeError,AttributeError):
        return False

def frame_snapshot(snapshot, *, full_song=False, original_budget=SONG_DEFAULT_BUDGET):
    """Experimental local admission; no conversion from schema 1 and no float time.

    Domain/adapter own the canonical contract. This additionally fences the
    small local pilot before allocating any workspace or reading bytes.
    """
    require(type(snapshot) is dict and set(snapshot)=={
        "schema","recipe_revision_id","master_representation_id","shots",
        "profile","inputs","stage_semantics"} and
        type(snapshot["schema"]) is int and snapshot["schema"]==2,
        "frame snapshot schema")
    require(snapshot["stage_semantics"]==stage_semantics(schema=2) and
            snapshot["profile"]=={"width":1920,"height":1080,"fps":30,
               "video_codec":"h264","audio_codec":"aac","container":"mp4"},
            "frame profile incompatible")
    require(_uuid4(snapshot["recipe_revision_id"]) and _uuid4(snapshot["master_representation_id"]),
            "frame revision or master")
    require(type(full_song) is bool,"explicit frame policy")
    if full_song:song_budget(original_budget)
    shots=snapshot["shots"]
    require(type(shots) is list and 0<len(shots)<=(1000 if full_song else 30),"frame shot count")
    cursor=0
    used={snapshot["master_representation_id"]}
    for shot in shots:
        require(type(shot) is dict and set(shot)=={
            "representation_id","song_start_frame","source_start_frame","frame_count"} and
            _uuid4(shot["representation_id"]) and shot["representation_id"]!=snapshot["master_representation_id"] and
            all(type(shot[k]) is int for k in ("song_start_frame","source_start_frame","frame_count")),
            "frame shot identity")
        require(shot["song_start_frame"]==cursor and shot["source_start_frame"]>=0 and
                0<shot["frame_count"] and shot["source_start_frame"]+shot["frame_count"]<=(SONG_SOURCE_ENDPOINT if full_song else 1800),
                "frame interval or continuity")
        cursor+=shot["frame_count"]
        require(cursor<=(SONG_MAX_FRAMES if full_song else 1800),"frame duration")
        used.add(shot["representation_id"])
    inputs=snapshot["inputs"]
    require(type(inputs) is list and 2<=len(inputs)<=3,"frame input count")
    for item in inputs:
        require(type(item) is dict and set(item)=={"representation_id","sha256","size_bytes"} and
                _uuid4(item["representation_id"]) and type(item["sha256"]) is str and
                re.fullmatch("[0-9a-f]{64}",item["sha256"]) is not None and
                type(item["size_bytes"]) is int and 0<item["size_bytes"]<=(
                    (SONG_MASTER_BYTES if item["representation_id"]==snapshot["master_representation_id"] else original_budget)
                    if full_song else 32*1024**2),
                "frame input identity")
    require([i["representation_id"] for i in inputs]==sorted(used) and
            sum(i["size_bytes"] for i in inputs if not full_song or i["representation_id"]!=snapshot["master_representation_id"])
            <=(original_budget if full_song else 96*1024**2),"frame input set")
    return cursor

def derived_binding(source):
    """Only frame master; never accepted by register-original."""
    b=source.get("mix_binding")
    require(source.get("role")=="derived-master" and source.get("kind")=="audio" and
            type(b) is dict and set(b)=={"representation_id","mix_revision_id","mix_plan_sha256","sha256","size_bytes"} and
            _uuid4(b["representation_id"]) and _uuid4(b["mix_revision_id"]) and
            type(b["mix_plan_sha256"]) is str and re.fullmatch("[0-9a-f]{64}",b["mix_plan_sha256"]) is not None and
            all(b[k]==source[k] for k in ("representation_id","sha256","size_bytes")),
            "invalid derived master binding")
    return b


def frame_sources(snapshot,sources,*,full_song=False,original_budget=SONG_DEFAULT_BUDGET):
    frame_snapshot(snapshot,full_song=full_song,original_budget=original_budget)
    expected={i["representation_id"]:i for i in snapshot["inputs"]}
    require(type(sources) is list and len(sources)==len(expected),"frame source set")
    seen=set()
    for source in sources:
        rep=source["representation_id"]
        if source["role"]=="derived-master":
            require(rep==snapshot["master_representation_id"],"derived source must be master")
            derived_binding(source)
        else:
            require(source["role"]=="original" and "mix_binding" not in source and
                    (not full_song or rep!=snapshot["master_representation_id"]),"invalid original role")
        require(rep in expected and rep not in seen and
                type(source["revision"]) is int and source["revision"]>0 and
                source["kind"]==("audio" if rep==snapshot["master_representation_id"] else "video") and
                {k:source[k] for k in ("representation_id","sha256","size_bytes")}==expected[rep],
                "frame source identity")
        seen.add(rep)
    require(seen==set(expected),"frame source set")

def frame_mode(snapshot,allowed,*,full_song=False,original_budget=SONG_DEFAULT_BUDGET):
    require(type(snapshot.get("schema")) is int,"snapshot schema")
    if snapshot["schema"]==1:
        require(not full_song,"song requires frame schema2")
        return False
    require(allowed is True and snapshot["schema"]==2,"frame capability not enabled")
    frame_snapshot(snapshot,full_song=full_song,original_budget=original_budget)
    return True


class Registry:
    """Trusted local selection, scoped to environment/owner/project/rep/revision."""
    def __init__(self, *, max_file=32 * 1024 * 1024, max_total=96 * 1024 * 1024, frame_enabled=False,still_allowed=None):
        require(type(frame_enabled) is bool,"explicit frame mode")
        self.frame_enabled=frame_enabled
        self.bindings = {}
        self.derived = {}
        self.max_file = max_file
        self.max_total = max_total
        self.still_allowed=still_allowed

    @staticmethod
    def key(context, source):
        return (*context, source["representation_id"], source["revision"])

    def register(self, context, source, root, filename):
        require(len(context) == 4 and all(isinstance(x, str) and x for x in context),
                "invalid local scope")
        require(source["role"] == "original", "HQ requires original")
        self._register(context,source,root,filename)

    def register_derived(self,context,source,root,filename):
        # Trusted State resolver only, after independently authorized receipt.
        require(self.frame_enabled,"derived master capability disabled")
        b=derived_binding(source)
        self._register(context,source,root,filename)
        self.derived[self.key(context,source)]=dict(b)

    def _register(self,context,source,root,filename):
        require(len(context)==4 and all(isinstance(x,str) and x for x in context),"invalid local scope")
        root = Root(root)
        with root.open() as fd, regular(fd, filename) as stream:
            actual = hash_stream(stream, limit=self.max_file,still_allowed=self.still_allowed)
        require(actual == (source["sha256"], source["size_bytes"]), "source identity mismatch")
        key = self.key(context, source)
        binding = Binding(root, locator(filename), *actual)
        previous = self.bindings.get(key)
        require(previous is None or (previous.sha256, previous.size_bytes) == actual,
                "revision already bound to other bytes")
        self.bindings[key] = binding

    def stage(self, context, sources, snapshot, snapshot_sha256, scope, workspace_root, *, on_created=None,
              full_song=False, original_budget=SONG_DEFAULT_BUDGET,still_allowed=None):
        """Snapshot is Core supplied; no path is accepted from it."""
        is_frame=frame_mode(snapshot,self.frame_enabled,full_song=full_song,original_budget=original_budget)
        if is_frame:
            frame_sources(snapshot,sources,full_song=full_song,original_budget=original_budget)
        require(snapshot_digest(snapshot) == snapshot_sha256
                and snapshot["stage_semantics"] == (stage_semantics(schema=2) if is_frame else stage_semantics()),
                "snapshot or pin mismatch")
        expected = {x["representation_id"]: x for x in snapshot["inputs"]}
        require(len(expected) == len(snapshot["inputs"]) == len(sources)
                and {x["representation_id"] for x in sources} == set(expected),
                "source set mismatch")
        require(sum(x["size_bytes"] for x in sources) <= self.max_total, "total byte limit")
        require(all((x["role"] == "original" or (is_frame and x["role"]=="derived-master" and
                     self.derived.get(self.key(context,x))==derived_binding(x))) and 0 < x["size_bytes"] <= self.max_file
                    and expected[x["representation_id"]] == {
                        k: x[k] for k in ("representation_id", "sha256", "size_bytes")}
                    for x in sources), "source role or identity mismatch")
        require(context == (scope["environment"], scope["owner"], scope["project"], scope["device"]),
                "scope mismatch")
        # Reject missing bindings before allocating any workspace.
        require(all(self.key(context, source) in self.bindings for source in sources),
                "source not registered for scope")
        root = Root(workspace_root)
        attempt = name(scope["attempt"])
        start = time.monotonic()
        # Exclusive attempt directory. Never reuse or delete an existing workspace.
        with root.open() as fd:
            mkdir_at(fd, attempt)
            workspace = root.path / attempt
            work = Root(workspace)
            # Record the exclusive directory identity before copying any bytes.
            if on_created is not None:
                on_created(work)
            sync_dir(fd)
        inputs = []
        with work.open() as dst:
            for source in sources:
                rep = name(source["representation_id"])
                binding = self.bindings.get(self.key(context, source))
                require(binding is not None, "source not registered for scope")
                require((binding.sha256, binding.size_bytes) ==
                        (source["sha256"], source["size_bytes"]), "registry identity mismatch")
                suffix = Path(binding.filename).suffix.lower()
                require(suffix in {".mp4", ".mov", ".wav"}, "unsupported H2 suffix")
                filename = rep + suffix
                with binding.root.open() as src, regular(src, binding.filename) as stream:
                    with exclusive(dst, filename) as target:
                        actual = hash_stream(stream, limit=min(self.max_file, source["size_bytes"]),
                                             target=target,still_allowed=still_allowed)
                        target.flush()
                        os.fsync(target.fileno())
                    require(actual == (source["sha256"], source["size_bytes"]), "staged bytes changed")
                inputs.append(InputFile(rep, workspace / filename, *actual))
            sync_dir(dst)
        shot_type=Shot
        if is_frame:
            from montara_core.domain.execution import FrameShot
            shot_type=FrameShot
        spec = ExecutionSpec(scope["job"], scope["task"], attempt, scope["generation"],
                             snapshot["recipe_revision_id"], tuple(inputs),
                             snapshot["master_representation_id"],
                             tuple(shot_type(**s) for s in snapshot["shots"]),
                             OutputProfile(**snapshot["profile"]), workspace, snapshot_sha256)
        require(spec_document(spec) == snapshot, "portable spec mismatch")
        return spec, {"stage_sec": time.monotonic() - start,
                      "staged_bytes": sum(x.size_bytes for x in inputs)}


def validate_envelope(envelope, expected_digest, expected_scope, request_id, *, frame_enabled=False,
                      song_enabled=False, original_budget=SONG_DEFAULT_BUDGET):
    """Trusted in-process adapter: verify complete envelope before file I/O."""
    digest = hashlib.sha256(canonical_json(envelope).encode("utf-8")).hexdigest()
    require(digest == expected_digest, "envelope digest mismatch")
    full_song=envelope.get("profile")==SONG_FRAME_PROFILE
    require(not full_song or song_enabled is True,"song capability not enabled")
    is_frame=frame_mode(envelope["snapshot"],frame_enabled,full_song=full_song,original_budget=original_budget)
    require(type(envelope.get("schema")) is int and envelope["schema"] == 1 and type(envelope.get("protocol")) is int
            and envelope["protocol"] == 1
            and envelope.get("capability") == (FRAME_CAPABILITY if is_frame else "export.stage-engineering-v0")
            and envelope.get("profile") == ((SONG_FRAME_PROFILE if full_song else FRAME_PROFILE) if is_frame else "stage-engineering-v0"),
            "operation capability or profile incompatible")
    if is_frame:
        frame_sources(envelope["snapshot"],envelope["sources"],full_song=full_song,original_budget=original_budget)
    require(envelope["scope"] == expected_scope and envelope["request_id"] == request_id
            and expected_scope["operation"] == "export", "execution scope mismatch")
    require(snapshot_digest(envelope["snapshot"]) == envelope["snapshot_sha256"]
            and envelope["snapshot"]["stage_semantics"] == (stage_semantics(schema=2) if is_frame else stage_semantics()),
            "snapshot or pin mismatch")
    require(envelope["snapshot"]["profile"] == {
        "width": 1920, "height": 1080, "fps": 30, "video_codec": "h264",
        "audio_codec": "aac", "container": "mp4"}, "profile incompatible")
    require(type(envelope["max_candidate_bytes"]) is int and
            (envelope["max_candidate_bytes"]==SONG_CANDIDATE_BYTES if full_song else
             0 < envelope["max_candidate_bytes"] <= 256 * 1024 * 1024), "candidate byte limit")
    return envelope


def verify_portable_receipt(record, receipt):
    """Exact schema-1 Core receipt, no inferred availability and no paths."""
    scope, manifest = record["scope"], record["manifest"]
    expected = {
        "schema": 1, "receipt_id": scope["attempt"], "job_id": scope["job"],
        "task_id": scope["task"], "attempt_id": scope["attempt"],
        "generation": scope["generation"], "recipe_revision_id": manifest["recipe_revision_id"],
        "snapshot_sha256": manifest["snapshot_sha256"],
        "envelope_sha256": record["envelope_sha256"], "request_id": record["request_id"],
        "sha256": manifest["candidate"]["sha256"],
        "size_bytes": manifest["candidate"]["size_bytes"],
        "stage_semantics": manifest["stage_semantics"],
        "location": {"kind": "local", "id": record["location_id"], "device": scope["device"]},
        "availability": "unverified_local",
    }
    return receipt == expected


class Publication:
    """Local journal in a private authorized destination, no Core media transfer.

    The Core receipt is the authority; candidate/link presence is not success.
    On loss after commit, reconcile with a freshly authorized receipt.
    The same private attempt workspace is retained; never delete referenced bytes.
    """
    def __init__(self, destination, *, max_candidate=64 * 1024 * 1024):
        self.root = Root(destination)
        self.limit = max_candidate

    def _candidate(self, workspace, expected):
        root = Root(Path(workspace) / "engine")
        with root.open() as fd, regular(fd, "candidate.mp4") as stream:
            actual = hash_stream(stream, limit=self.limit)
        require(actual == (expected["sha256"], expected["size_bytes"]),
                "candidate bytes unavailable or altered")
        return root

    @staticmethod
    def _journal_name(attempt):
        return name(attempt) + ".json"

    def prepare(self, *, scope, envelope_sha256, request_id, manifest, workspace, location_id):
        """Durable intent before calling Core.commit; no token or path in journal."""
        attempt = name(scope["attempt"])
        name(location_id)
        expected = manifest["candidate"]
        self._candidate(workspace, expected)
        record = {"scope": scope, "envelope_sha256": envelope_sha256,
                  "request_id": request_id, "manifest": manifest,
                  "location_id": location_id, "filename": location_id + ".mp4"}
        require(manifest["attempt_id"] == attempt and manifest["job_id"] == scope["job"]
                and manifest["task_id"] == scope["task"]
                and manifest["generation"] == scope["generation"], "manifest scope mismatch")
        with self.root.open() as fd:
            # Create immutable intent atomically by link from an fsynced temp file.
            temp = attempt + "." + secrets.token_hex(8) + ".partial"
            with exclusive(fd, temp) as stream:
                stream.write(canonical_json(record).encode("utf-8"))
                stream.flush()
                os.fsync(stream.fileno())
            link_at(fd, temp, fd, self._journal_name(attempt))
            sync_dir(fd)
            unlink_at(fd, temp)
            sync_dir(fd)
        return record

    def read_intent(self, attempt):
        with self.root.open() as fd, regular(fd, self._journal_name(attempt)) as stream:
            require(os.fstat(stream.fileno()).st_size <= 1024 * 1024, "journal too large")
            return json.loads(stream.read())

    def reconcile(self, *, attempt, workspace, receipt, verify_receipt):
        """verify_receipt maps the authoritative Core receipt to this exact intent.

        No remote bytes or path accepted. Caller must obtain the receipt with
        a fresh authorized Core read, not by trusting a local record.
        """
        record = self.read_intent(attempt)
        require(record["scope"]["attempt"] == attempt, "journal scope mismatch")
        require(verify_receipt(record, receipt), "receipt mismatch")
        expected = record["manifest"]["candidate"]
        target = locator(record["filename"])
        require(target == name(record["location_id"]) + ".mp4", "journal target mismatch")
        with self.root.open() as fd:
            completed = self._read_marker(fd, attempt + ".confirmed")
            pending = self._read_marker(fd, attempt + ".published")
            if completed is not None:
                require(completed == pending, "publication marker conflict")
            try:
                with regular(fd, target) as stream:
                    actual = hash_stream(stream, limit=self.limit)
                    dev, ino = file_identity(stream)
            except FileNotFoundError:
                require(completed is None, "published result missing")
            else:
                require(actual == (expected["sha256"], expected["size_bytes"]),
                        "destination collision or altered result")
                marker = {"filename": target, "dev": dev, "ino": ino}
                require(pending == marker, "unowned destination")
                if completed is None:
                    self._write_marker(fd, attempt + ".confirmed", marker)
                return self.root.path / target
            source = self._candidate(workspace, expected)
            with source.open() as src, regular(src, "candidate.mp4") as stream:
                dev, ino = file_identity(stream)
                marker = {"filename": target, "dev": dev, "ino": ino}
                # An interruption before link is recoverable only from the exact inode.
                if pending is None:
                    self._write_marker(fd, attempt + ".published", marker)
                else:
                    require(pending == marker, "candidate inode changed")
                require(hash_stream(stream, limit=self.limit) ==
                        (expected["sha256"], expected["size_bytes"]), "candidate changed")
                if os.name != "nt":
                    os.fsync(stream.fileno())
                link_at(src, "candidate.mp4", fd, target)
                sync_dir(fd)
                with regular(fd, target) as linked:
                    require(file_identity(linked) == (dev, ino),
                            "candidate changed at publication")
                    require(hash_stream(linked, limit=self.limit) ==
                            (expected["sha256"], expected["size_bytes"]),
                            "published bytes changed")
                self._write_marker(fd, attempt + ".confirmed", marker)
            return self.root.path / target

    @staticmethod
    def _write_marker(fd, marker, record):
        # Atomic durable marker, no overwrite; a partial file is not authority.
        temp = marker + "." + secrets.token_hex(8) + ".tmp"
        with exclusive(fd, temp) as stream:
            stream.write(canonical_json(record).encode("utf-8"))
            stream.flush()
            os.fsync(stream.fileno())
        link_at(fd, temp, fd, marker)
        sync_dir(fd)
        unlink_at(fd, temp)
        sync_dir(fd)

    @staticmethod
    def _read_marker(fd, marker):
        try:
            with regular(fd, marker) as stream:
                require(os.fstat(stream.fileno()).st_size < 4096, "invalid marker")
                return json.loads(stream.read())
        except FileNotFoundError:
            return None
