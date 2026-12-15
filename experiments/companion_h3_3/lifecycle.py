"""H3.6 local lifecycle. Lab only, one explicit association per invocation.

Persistent state is private, append-only, and contains no grants. Never discover
paths from Core; never repeat an execution after an ambiguous start.
"""
import argparse
from contextlib import contextmanager, nullcontext
import hashlib
import json
import math
import os
from pathlib import Path
import random
import shutil
import stat
import sys
import time
import threading
from uuid import uuid4

from client import (LifecycleClient,ChannelError,ChannelRejected,validate_scope,validated_manifest,
                    validated_ref,uuid4_value,sha_value,remote_service_option)
from pairing import load_scope
from local import (Root,Registry,Publication,LocalError,require,name,locator,
                   regular,exclusive,hash_stream,link_at,unlink_at,sync_dir,
                   mkdir_at,validate_envelope,verify_portable_receipt,frame_mode,frame_snapshot,
                   SONG_FRAME_PROFILE,SONG_DEFAULT_BUDGET,SONG_MASTER_BYTES,song_budget)
from montara_core.domain.companion import envelope_digest
from montara_core.domain.execution import canonical_json

MAX_FILE=32*1024*1024
MAX_RECORD=1024*1024
LEGACY_LAYOUT="legacy"
SHORT_LAYOUT="short-v1"
LAYOUT_FENCE="workspace-layout-v1.json"


def private(path):
    root=Root(path)
    if os.name!="nt":
        info=root.path.lstat()
        require(info.st_uid==os.getuid() and stat.S_IMODE(info.st_mode)==0o700,
                "private directory required")
    return root


def read(root,filename):
    with root.open() as fd,regular(fd,filename) as stream:
        require(os.fstat(stream.fileno()).st_size<=MAX_RECORD,"record limit")
        return json.loads(stream.read())


def write(root,filename,value):
    """Immutable atomic local record; existing exact record is idempotent."""
    raw=canonical_json(value).encode("utf-8")
    require(len(raw)<=MAX_RECORD,"record limit")
    tmp="state-"+uuid4().hex+".partial"
    with root.open() as fd:
        with exclusive(fd,tmp) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            link_at(fd,tmp,fd,filename)
            sync_dir(fd)
        except FileExistsError:
            require(read(root,filename)==value,"local record conflict")
        finally:
            unlink_at(fd,tmp)
            sync_dir(fd)


def child(root,label):
    with root.open() as fd:
        try:
            mkdir_at(fd,label)
            sync_dir(fd)
        except FileExistsError:
            pass
    return private(root.path/label)


def binding_id(scope):
    return hashlib.sha256(canonical_json(validate_scope(scope)).encode()).hexdigest()


class State:
    """One installation root, independent association state keyed by full scope."""
    def __init__(self,root,scope,*,workspace_layout=LEGACY_LAYOUT,frame_enabled=False,
                 song_enabled=False,original_budget=SONG_DEFAULT_BUDGET):
        require(type(song_enabled) is bool and (not song_enabled or frame_enabled),"explicit song state")
        self.song_enabled=song_enabled
        self.original_budget=song_budget(original_budget)
        require(type(frame_enabled) is bool,"explicit frame mode")
        self.frame_enabled=frame_enabled
        require(workspace_layout in (LEGACY_LAYOUT,SHORT_LAYOUT),"unknown workspace layout")
        self.workspace_layout=workspace_layout
        self.scope=validate_scope(scope)
        self.install=private(root)
        self.root=child(self.install,binding_id(self.scope))
        write(self.root,"scope.json",self.scope)
        self.selections=child(self.root,"selections")
        self.attempts=child(self.root,"attempts")
        self.work=child(self.root,"work")
        self.reservations=child(self.root,"reservations")

    def selection(self,selection_id,source,kind,consent):
        require(consent is True and uuid4_value(selection_id),"explicit local consent required")
        p=Path(source)
        require(p.is_absolute() and p.resolve()==p,"canonical local selection required")
        require(kind in {"video","audio"} and p.suffix.lower() in
                ({".mp4",".mov"} if kind=="video" else {".wav"}),"unsupported original")
        root=Root(p.parent)
        with root.open() as fd,regular(fd,locator(p.name)) as stream:
            limit=(min(self.original_budget,2**32-1) if kind=="audio" else self.original_budget) if getattr(self,"song_enabled",False) else MAX_FILE
            digest,size=hash_stream(stream,limit=limit)
        record={"selection_id":selection_id,"root":str(root.path),"identity":list(root.identity),
                "filename":p.name,"kind":kind,"sha256":digest,"size_bytes":size}
        require((self.selections.path/(selection_id+".json")).exists() or
                len(list(self.selections.path.glob("*.json")))<256,"selection capacity")
        write(self.selections,selection_id+".json",record)
        return record

    def register(self,client,selection_id):
        """Retry only the exact consented selection, not an arbitrary new source."""
        row=read(self.selections,name(selection_id)+".json")
        require(row==self.selection(selection_id,Path(row["root"])/row["filename"],row["kind"],True),
                "selection changed")
        result=client.register_original(selection_id,row["kind"],row["sha256"],row["size_bytes"])
        write(self.selections,selection_id+".registered",result)
        return result

    def registry(self,sources,*,still_allowed=None):
        full_song=getattr(self,"song_enabled",False)
        if full_song:
            require(sum(s["size_bytes"] for s in sources)<=self.original_budget,"original budget")
        registry=Registry(frame_enabled=self.frame_enabled,still_allowed=still_allowed,**({"max_file":max(self.original_budget,SONG_MASTER_BYTES),
                            "max_total":self.original_budget+SONG_MASTER_BYTES} if full_song else {}))
        context=tuple(self.scope[k] for k in ("environment","owner","project","device"))
        files=list(self.selections.path.glob("*.registered"))
        require(len(files)<=256,"selection capacity")
        for source in sources:
            match=[]
            for path in files:
                row=read(self.selections,path.name)
                if (row["representation_id"],row["revision"])==(source["representation_id"],source["revision"]):
                    if self.frame_enabled:
                        require(all(row[k]==source[k] for k in ("representation_id","revision","sha256","size_bytes","kind","role")),
                                "registered source identity changed")
                    record=read(self.selections,path.stem+".json")
                    match.append(record)
            require(len(match)==1,"source selection absent or ambiguous")
            row=match[0]
            root=Root(row["root"])
            require(list(root.identity)==row["identity"],"selection directory changed")
            registry.register(context,source,root.path,row["filename"])
        return registry

    def destination(self,path,consent):
        require(consent is True,"explicit destination consent required")
        root=private(path)
        # H3.4 publication uses a hardlink. No cross-volume overwrite fallback.
        require(root.identity[0]==self.install.identity[0],"destination must share workspace volume")
        record={"root":str(root.path),"identity":list(root.identity)}
        write(self.root,"destination.json",record)
        return root

    def publication(self,limit):
        row=read(self.root,"destination.json")
        root=private(row["root"])
        require(list(root.identity)==row["identity"] and root.identity[0]==self.install.identity[0],"destination changed")
        return Publication(root.path,max_candidate=limit)

    def attempt(self,assignment):
        ref=validated_ref(assignment["ref"])
        require(assignment["state"]=="running","assignment not running")
        scope={**self.scope,"job":ref["job_id"],"task":ref["task_id"],
               "attempt":ref["id"],"generation":ref["generation"],"operation":"export"}
        envelope=assignment["envelope"]
        digest=envelope_digest(envelope)
        validate_envelope(envelope,digest,scope,assignment["request_id"],frame_enabled=self.frame_enabled,
                          song_enabled=getattr(self,"song_enabled",False),original_budget=getattr(self,"original_budget",SONG_DEFAULT_BUDGET))
        record={"ref":ref,"request_id":assignment["request_id"],"envelope":envelope,
                "envelope_sha256":digest}
        write(self.attempts,ref["id"]+".json",record)
        return record


def exact_record(state,ref):
    require(uuid4_value(ref),"invalid attempt identity")
    record=read(state.attempts,ref+".json")
    actual=validated_ref(record["ref"])
    require(actual["id"]==ref,"attempt identity mismatch")
    scope={**state.scope,"job":actual["job_id"],"task":actual["task_id"],
           "attempt":ref,"generation":actual["generation"],"operation":"export"}
    validate_envelope(record["envelope"],record["envelope_sha256"],scope,record["request_id"],
                      frame_enabled=state.frame_enabled,song_enabled=getattr(state,"song_enabled",False),
                      original_budget=getattr(state,"original_budget",SONG_DEFAULT_BUDGET))
    return record


def layout_parent(state,layout,*,create=False):
    require(layout in (LEGACY_LAYOUT,SHORT_LAYOUT),"unknown workspace layout")
    parent=(child(state.install,"w") if create else private(state.install.path/"w")) if layout==SHORT_LAYOUT else state.work
    require(parent.identity[0]==state.install.identity[0],"workspace volume mismatch")
    return parent


def short_workspace_record(record,identity):
    """Same portable identity binding for every short workspace operation."""
    return {"layout":SHORT_LAYOUT,"identity":list(identity),"ref":record["ref"],
            "scope":record["envelope"]["scope"],"request_id":record["request_id"],
            "envelope_sha256":record["envelope_sha256"]}


def resolve_short_workspace(state,record,row,*,allow_cleaned=False):
    require(isinstance(row,dict) and isinstance(row.get("identity"),list)
            and len(row["identity"])==2 and all(type(x) is int for x in row["identity"])
            and row["identity"][0]==state.install.identity[0]
            and row==short_workspace_record(record,row["identity"]),"workspace journal mismatch")
    require(read(state.install,LAYOUT_FENCE)=={"layout":SHORT_LAYOUT},"layout fence missing")
    path=layout_parent(state,SHORT_LAYOUT).path/record["ref"]["id"]
    try:
        root=private(path)
    except FileNotFoundError:
        require(allow_cleaned,"attempt workspace missing")
        return path
    require(list(root.identity)==row["identity"],"attempt workspace changed")
    return root.path


def admit_short_workspace(state,record):
    """Under the installation lock, no aliases or reuse across operations."""
    ref=record["ref"]["id"]
    require(state.workspace_layout==SHORT_LAYOUT and uuid4_value(ref),"short workspace required")
    # The UUID is global to this installation, including historical legacy
    # journals. An export's own freshly written exact record is the only
    # permissible journal at admission.
    for scope_dir in state.install.path.iterdir():
        if not sha_value(scope_dir.name):continue
        association=private(scope_dir)
        for folder in ("work","mix-attempts"):
            require(not os.path.lexists(association.path/folder/ref),"attempt workspace already exists")
        previous=association.path/"attempts"/(ref+".json")
        if os.path.lexists(previous):
            require(association.path==state.root.path and record["envelope"]["scope"]["operation"]=="export"
                    and read(private(previous.parent),previous.name)==record,"attempt identity already exists")
    write(state.install,LAYOUT_FENCE,{"layout":SHORT_LAYOUT})
    parent=layout_parent(state,SHORT_LAYOUT,create=True)
    require(not os.path.lexists(parent.path/ref),"attempt workspace already exists")
    return parent


def staged_record(state,ref):
    """The journal, not directory discovery, is the sole layout authority."""
    record=exact_record(state,ref)
    row=read(state.attempts,ref+".staged")
    require(isinstance(row,dict) and isinstance(row.get("identity"),list)
            and len(row["identity"])==2 and all(type(x) is int for x in row["identity"])
            and row["identity"][0]==state.install.identity[0],"invalid workspace identity")
    try:
        phase=read(state.attempts,ref+".pre-engine")
    except FileNotFoundError:
        phase=None
    if set(row)=={"identity"}:
        require(phase is None or phase=={"attempt":ref},"legacy layout mismatch")
        layout=LEGACY_LAYOUT
    else:
        layout=SHORT_LAYOUT
        require(phase=={"attempt":ref,"layout":SHORT_LAYOUT} and row==short_workspace_record(record,row["identity"]),"workspace journal mismatch")
        require(read(state.install,LAYOUT_FENCE)=={"layout":SHORT_LAYOUT},"layout fence missing")
    return row,layout_parent(state,layout)


def workspace_path(state,ref,*,allow_cleaned=False):
    row,parent=staged_record(state,ref)
    if row.get("layout")==SHORT_LAYOUT:
        record=exact_record(state,ref)
        return resolve_short_workspace(state,record,row,allow_cleaned=allow_cleaned and
               not os.path.lexists(parent.path/ref) and read(state.attempts,ref+".cleanup")==row)
    path=parent.path/ref
    try:
        workspace=private(path)
    except FileNotFoundError:
        require(allow_cleaned and read(state.attempts,ref+".cleanup")==row,"workspace disappeared")
        return path
    require(list(workspace.identity)==row["identity"],"attempt workspace changed")
    return workspace.path


def preflight_workspace(state,record,registry,publication,location_id):
    """New layout requires the corresponding Engine path-budget capability."""
    from montara_core.adapters import zucker_engine
    ref=record["ref"]["id"]
    layout=state.workspace_layout
    require(uuid4_value(ref),"invalid attempt identity")
    parent_path=state.install.path/"w" if layout==SHORT_LAYOUT else state.work.path
    workspace=parent_path/ref
    guard=getattr(zucker_engine,"check_workspace_path_budget",None)
    auxiliary=getattr(zucker_engine,"check_windows_path_budget",None)
    if layout==LEGACY_LAYOUT:
        require(not os.path.lexists(state.install.path/LAYOUT_FENCE),"short layout requires managed invocation")
    if layout==SHORT_LAYOUT:
        require(callable(guard) and callable(auxiliary),"short workspace requires compatible Engine")
    if callable(guard):
        guard(workspace)
    if callable(auxiliary):
        for folder in (state.attempts.path,state.reservations.path):
            auxiliary(folder/(ref+".engine-started"))
            auxiliary(folder/("state-"+"0"*32+".partial"))
        for filename in (location_id+".mp4",ref+"."+"0"*16+".partial",ref+".confirmed."+"0"*16+".tmp"):
            auxiliary(publication.root.path/filename)
        for binding in registry.bindings.values():
            auxiliary(binding.root.path/binding.filename)
    parent=admit_short_workspace(state,record) if layout==SHORT_LAYOUT else layout_parent(state,layout,create=True)
    return parent,workspace


def same_running(record,status):
    return status["state"]=="running" and status["ref"]==record["ref"] and (
        status["request_id"],status["envelope"])==(record["request_id"],record["envelope"])


class Lease:
    """Monotonic offline deadline, no authority to commit offline."""
    def __init__(self,client,record,clock=time.monotonic):
        self.client,self.record,self.clock=client,record,clock
        self.last=None
        self.grant=None
        self.denied=False

    def refresh(self):
        if self.denied or (self.last is not None and self.clock()-self.last>=60):
            self.denied=True
            return False
        try:
            status=self.client.status(self.record["ref"])
            if not same_running(self.record,status):
                self.denied=True
                return False
            grant,envelope=self.client.issue_execution(self.record["ref"],self.record["request_id"])
            require(envelope==self.record["envelope"],"renewal changed envelope")
            require(self.client.authorize_execution(self.record["ref"],grant,self.record["envelope_sha256"])==envelope,
                    "authorization changed")
        except ChannelRejected as exc:
            if exc.status in {400,401,403,409}:
                self.denied=True
            return False
        except ChannelError:
            return False
        if self.denied or (self.last is not None and self.clock()-self.last>=60):
            self.denied=True
            return False
        self.grant=grant
        self.last=self.clock()
        return True

    def stop(self):
        if self.last is None or self.clock()-self.last>=60:
            self.denied=True
        return self.denied

    def due(self):
        return self.last is None or self.clock()-self.last>=30


def recover(client,state,record):
    """Same attempt only. Never invoke Engine; retry commit only after fresh status."""
    ref=record["ref"]
    require(not parked(state,ref["id"]),"attempt retired locally")
    env=record["envelope"]
    pub=state.publication(env["max_candidate_bytes"])
    intent=pub.read_intent(ref["id"])
    require((intent["scope"],intent["request_id"],intent["envelope_sha256"])==
            (env["scope"],record["request_id"],record["envelope_sha256"]),"intent mismatch")
    workspace=workspace_path(state,ref["id"],allow_cleaned=True)
    reservation=read(state.reservations,ref["id"]+".json")
    require(within_budget(state,ref["id"],reservation["bytes"]),"insufficient recovery headroom")
    status=client.status(ref)
    require(status["ref"]==ref and status["request_id"]==record["request_id"],"status identity mismatch")
    if status["state"]=="running":
        require(workspace.is_dir(),"running attempt workspace missing")
        require(same_running(record,status),"assignment changed")
        pub._candidate(workspace,intent["manifest"]["candidate"])
        lease=Lease(client,record)
        require(lease.refresh(),"no current authorization")
        client.commit(ref,lease.grant,record["envelope_sha256"],intent["manifest"],intent["location_id"])
        status=client.status(ref)
    require(status["state"]=="succeeded" and status["ref"]==ref and
            status["request_id"]==record["request_id"],"attempt cannot publish")
    grant=client.issue_receipt(ref,record["request_id"])
    receipt=client.read_receipt(ref,grant)
    return pub.reconcile(attempt=ref["id"],workspace=workspace,receipt=receipt,
                         verify_receipt=verify_portable_receipt)


@contextmanager
def installation_lock(root,*,filename="companion.lock"):
    """Single active invocation across all links; OS releases lock at process exit."""
    # Keep a stable file permanently; unlinking a lock could split ownership.
    require(filename in ("companion.lock","companion-session.lock"),"known local lock")
    with root.open() as fd:
        try:
            with exclusive(fd,filename) as out:
                out.write(b"0")
                out.flush()
                os.fsync(out.fileno())
        except FileExistsError:
            pass
    path=root.path/filename
    if os.name=="nt":
        from native_fs import verify_private
        verify_private(path)
    else:
        info=path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid==os.getuid() and stat.S_IMODE(info.st_mode)==0o600,
                "invalid installation lock")
    with path.open("r+b") as lock:
        if os.name=="nt":
            import msvcrt
            msvcrt.locking(lock.fileno(),msvcrt.LK_NBLCK,1)
        else:
            import fcntl
            fcntl.flock(lock.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
        try:
            yield
        finally:
            if os.name=="nt":
                lock.seek(0)
                msvcrt.locking(lock.fileno(),msvcrt.LK_UNLCK,1)
            else:
                fcntl.flock(lock.fileno(),fcntl.LOCK_UN)


def pending_owner_intents(association):
    """Durable correlation only, never execution authority. No fallback on
    incomplete/ambiguous owner request creation or assignment."""
    directory=association.path/"owner-intents"
    if not os.path.lexists(directory):return []
    root=private(directory);rows=[];files={p.name for p in root.path.iterdir()}
    require(len(files)<=2048,"owner intent capacity")
    for filename in files:
        stem,suffix=filename.rsplit(".",1)
        require(stem.startswith("h42-") and uuid4_value(stem[4:]) and suffix in ("json","job","ref","done")
                and stem+".json" in files,"owner intent journal")
    for filename in sorted(files):
        if not filename.endswith(".json"):continue
        row=read(root,filename);request=filename[:-5]
        require(set(row)=={"scope","operation","request_id","revision","digest"}
                and row["request_id"]==request and row["operation"] in ("mix","export")
                and uuid4_value(row["revision"]) and sha_value(row["digest"])
                and binding_id(row["scope"])==association.path.name,"owner intent identity")
        job=read(root,request+".job") if request+".job" in files else None
        ref=read(root,request+".ref") if request+".ref" in files else None
        if job is not None:require(uuid4_value(job),"owner job")
        if ref is not None:require(validated_ref(ref)==ref and ref["job_id"]==job,"owner ref")
        if request+".done" in files:
            require(ref is not None and read(root,request+".done")=={"ref":ref,"state":"succeeded"},"owner terminal journal")
        else:rows.append((root,row,ref))
    return rows

def ensure_idle_reservations(install):
    """Existing installation-wide reservation authority, under its lock."""
    for scope_dir in install.path.iterdir():
        if not sha_value(scope_dir.name):continue
        association=private(scope_dir)
        require(not pending_owner_intents(association),"previous owner intent unresolved")
        require(not any(association.path.glob("preview-*")),"previous preview custody unresolved")
        folder=association.path/"reservations"
        if not os.path.lexists(folder):continue
        reservations=private(folder)
        for file in reservations.path.glob("*.json"):
            read(reservations,file.name)
            released=read(reservations,file.stem+".released")
            require(released in ({"reason":"published"},{"reason":"stopped"},{"reason":"parked"}),
                    "previous reservation unresolved")


def reserve(state,record,budget):
    """Logical admission reservation, not physical allocation or disk quota."""
    ref=record["ref"]["id"]
    require(type(budget) is int and budget>0,"invalid reservation budget")
    # Refuse to start another attempt while an earlier reservation is unresolved,
    # including a reservation under another linked project in this installation.
    for scope_dir in state.install.path.iterdir():
        if not scope_dir.is_dir() or not sha_value(scope_dir.name):
            continue
        root=private(scope_dir)
        require(not any(root.path.glob("preview-*")),"previous preview custody unresolved")
        folder=root.path/"reservations"
        if not folder.exists():
            continue
        reservations=private(folder)
        for file in reservations.path.glob("*.json"):
            old=read(reservations,file.name)
            require((reservations.path==state.reservations.path and file.stem==ref)
                    or (reservations.path/(file.stem+".released")).exists(),
                    "previous reservation unresolved")
    require(shutil.disk_usage(state.install.path).free>=budget,"insufficient free disk")
    write(state.reservations,ref+".json",{"ref":record["ref"],"bytes":budget})


def release(state,record,reason):
    """Only after verified publication or confirmed local stop; keep referenced files."""
    require(reason in {"published","stopped","parked"},"invalid release")
    ref=record["ref"]["id"]
    read(state.reservations,ref+".json")
    write(state.reservations,ref+".released",{"reason":reason})


MIB=1024*1024
FREE_FLOOR=128*MIB


def budget_for(envelope):
    """Eugenia #54 policy, not a measured physical upper bound."""
    inputs=envelope["sources"]
    require(len({x["representation_id"] for x in inputs})==len(inputs),"duplicate inputs")
    staged=sum(s["size_bytes"] for s in inputs)
    snapshot=envelope["snapshot"]
    seconds=(frame_snapshot(snapshot,full_song=envelope.get("profile")==SONG_FRAME_PROFILE,
                           original_budget=max(1,staged))/30 if snapshot.get("schema")==2 else
             sum(s["end_ms"]-s["start_ms"] for s in snapshot["shots"])/1000)
    candidate=max(envelope["max_candidate_bytes"],math.ceil((seconds+20.2)*18_192_000/8))
    scratch=max(512*MIB,6*candidate+256*MIB)
    return staged+scratch+FREE_FLOOR


def within_budget(state,ref,budget,*,pending=None):
    # Before the exclusive-create callback, never inspect a foreign workspace.
    # After .staged, verify identity and journal on every scan, including recovery.
    if shutil.disk_usage(state.install.path).free<FREE_FLOOR:
        return False
    try:
        path=workspace_path(state,ref,allow_cleaned=True)
    except FileNotFoundError:
        if pending is None:
            return False
        # The staging thread may be between exclusive mkdir and durable record.
        # No scanning/authority until the callback has persisted the identity.
        return not os.path.lexists(state.attempts.path/(ref+".staged"))
    except (LocalError,ValueError,KeyError,TypeError,OSError):
        return False
    if pending is not None and path!=pending:
        return False
    if not path.exists():
        return True
    total=0
    count=0
    for parent,dirs,files in os.walk(path,followlinks=False):
        for entry in dirs+files:
            count+=1
            if count>8192:
                return False
            try:
                info=(Path(parent)/entry).lstat()
            except FileNotFoundError:
                continue # concurrent engine temp rename
            # Linux's pinned runner has directory links to read-only donor
            # checkouts. POSIX accounting never follows them or counts target
            # bytes; keep the entry count and lstat semantics. Windows still
            # rejects reparse points (including symlinks).
            if getattr(info,"st_file_attributes",0)&0x400 or (os.name=="nt" and stat.S_ISLNK(info.st_mode)):
                return False
            if stat.S_ISREG(info.st_mode):
                total+=info.st_size
            if total>budget-FREE_FLOOR:
                return False
    return True


class Watch:
    """Independent authorization heartbeat. The supervisor reads a cheap predicate."""
    def __init__(self,lease,*,check_resources=lambda:True):
        self.lease=lease
        self.check_resources=check_resources
        self.done=threading.Event()
        self.thread=None

    def __enter__(self):
        def loop():
            while not self.done.wait(1):
                try:
                    if not self.check_resources():
                        self.lease.denied=True
                except (OSError,LocalError,ValueError,KeyError,TypeError):
                    self.lease.denied=True
                if self.should_stop():
                    return
                if self.lease.due():
                    try:
                        self.lease.refresh()
                    except Exception:
                        self.lease.denied=True
                        return
                    if self.lease.stop():
                        return
                    # Failed network renewals are spaced, not a tight retry.
                    if self.lease.due() and self.done.wait(5):
                        return
        self.thread=threading.Thread(target=loop,daemon=True)
        self.thread.start()
        return self

    def __exit__(self,*args):
        self.done.set()
        self.thread.join(35)
        require(not self.thread.is_alive(),"authorization heartbeat did not stop")

    def should_stop(self):
        return self.lease.stop()


def parked(state,ref):
    return (state.attempts.path/(name(ref)+".parked")).exists()


def no_engine(state,ref):
    """New journal only: lock excludes live staging; engine marker precedes adapter."""
    try:
        phase=read(state.attempts,ref+".pre-engine")
    except FileNotFoundError:
        return False
    return phase in ({"attempt":ref},{"attempt":ref,"layout":SHORT_LAYOUT}) and not (state.attempts.path/(ref+".engine-started")).exists()


def confirmed_stop(state,ref):
    try:
        stopped=read(state.attempts,ref+".stopped")
    except FileNotFoundError:
        return False
    return stopped in ({"reason":"engine-drained"},{"reason":"before-engine"},
                       {"reason":"engine-timeout-drained"},{"reason":"engine-failed-drained"})


def exact_manifest(record,manifest):
    snap=record["envelope"]["snapshot"]
    validated_manifest(manifest,record["ref"],expected_semantics=snap["stage_semantics"],
                       max_candidate_bytes=record["envelope"]["max_candidate_bytes"])
    require((manifest["snapshot_sha256"],manifest["recipe_revision_id"])==
            (record["envelope"]["snapshot_sha256"],snap["recipe_revision_id"]),"manifest snapshot changed")
    return manifest


def safe_outcome(state,record):
    ref=record["ref"]["id"]
    if no_engine(state,ref):
        return "pre-engine"
    if confirmed_stop(state,ref):
        return "confirmed-stop"
    try:
        verified=read(state.attempts,ref+".verified")
    except FileNotFoundError:
        return None
    exact_manifest(record,verified["manifest"])
    started=read(state.attempts,ref+".started")
    require(verified["location_id"]==started["location_id"],"local location changed")
    return "verified-return"


def retire_local(state,attempt,*,consent):
    """Under installation lock: irrevocable local abandonment, not Core status.

    No network, no remote claim/commit/read, no deletion. All retained bytes
    already reduce filesystem free space; no future write obligation remains.
    """
    require(consent is True and uuid4_value(attempt),"explicit exact local consent required")
    record=exact_record(state,attempt)
    ref=validated_ref(record["ref"])
    require(ref["id"]==attempt and record["envelope"]["scope"]==
            {**state.scope,"job":ref["job_id"],"task":ref["task_id"],
             "attempt":attempt,"generation":ref["generation"],"operation":"export"},
            "attempt binding mismatch")
    reservation=read(state.reservations,attempt+".json")
    require(reservation["ref"]==ref,"reservation mismatch")
    try:
        released=read(state.reservations,attempt+".released")
    except FileNotFoundError:
        released=None
    require(released is None or released=={"reason":"parked"},"reservation already settled")
    outcome=safe_outcome(state,record)
    require(outcome is not None,"local process outcome unknown")
    write(state.attempts,attempt+".parked",{"ref":ref,"outcome":outcome,"future_bytes":0,
                                          "retained_bytes":"accounted-in-volume-free"})
    release(state,record,"parked")
    return outcome


def resolve_pre_engine(state,record):
    """No child could have started. Clean only known exclusive partials.
    If identity or cleanup is uncertain, retain bytes and retire the attempt.
    A failure to persist the retirement keeps admission blocked.
    """
    ref=record["ref"]["id"]
    require(no_engine(state,ref),"engine may have started")
    if (state.attempts.path/(ref+".staged")).exists():
        try:
            clean_workspace(state,record)
        except (OSError,LocalError,ValueError):
            pass  # retained, never treat a foreign/missing path as ours
    # This is local automatic resolution of a proven pre-engine failure,
    # not a user claim that the device was revoked or Core cancelled.
    retire_local(state,ref,consent=True)


def staged_identity(state,ref):
    return private(workspace_path(state,ref))


def clean_workspace(state,record):
    """Only our recorded exclusive workspace, after stop or verified receipt.
    Preserve journals, selections, originals and the confirmed final hardlink.
    A failed or unconfirmed cleanup retains reservation.
    """
    ref=record["ref"]["id"]
    require((state.attempts.path/(ref+".verified")).exists() or
            no_engine(state,ref) or confirmed_stop(state,ref),"local process outcome unknown")
    row,parent=staged_record(state,ref)
    path=workspace_path(state,ref,allow_cleaned=True)
    if not path.exists():
        return
    root=staged_identity(state,ref)
    write(state.attempts,ref+".cleanup",row)
    if os.name=="nt":
        # No junction/symlink traversals; generated files are within a private root.
        for parent,dirs,files in os.walk(root.path,followlinks=False):
            for entry in dirs+files:
                info=(Path(parent)/entry).lstat()
                require(not stat.S_ISLNK(info.st_mode) and not getattr(info,"st_file_attributes",0)&0x400,
                        "unexpected reparse in workspace")
        shutil.rmtree(root.path)
    else:
        require(shutil.rmtree.avoids_symlink_attacks,"safe cleanup unavailable")
        with parent.open() as fd:
            shutil.rmtree(ref,dir_fd=fd)
            sync_dir(fd)


def prepare_verified(state,record):
    ref=record["ref"]["id"]
    env=record["envelope"]
    pub=state.publication(env["max_candidate_bytes"])
    verified=read(state.attempts,ref+".verified")
    manifest=exact_manifest(record,verified["manifest"])
    started=read(state.attempts,ref+".started")
    require(verified["location_id"]==started["location_id"],"local location changed")
    if (pub.root.path/(ref+".json")).exists():
        intent=pub.read_intent(ref)
        require(intent["manifest"]==manifest and intent["location_id"]==verified["location_id"],
                "local intent changed")
    else:
        workspace=staged_identity(state,ref)
        pub.prepare(scope=env["scope"],envelope_sha256=record["envelope_sha256"],
                    request_id=record["request_id"],manifest=manifest,workspace=workspace.path,
                    location_id=verified["location_id"])


def finish(state,client,record):
    ref=record["ref"]["id"]
    require(not parked(state,ref),"attempt retired locally")
    prepare_verified(state,record)
    result=recover(client,state,record)
    clean_workspace(state,record)
    release(state,record,"published")
    return result


def record_verified(state,record,spec,location_id,candidate):
    """Only called after the Engine has verified all bytes and returned."""
    ref=record["ref"]["id"]
    require(spec.workspace==workspace_path(state,ref),"candidate workspace mismatch")
    engine=spec.workspace/"engine"
    if os.name=="nt":
        from native_fs import own_new
        for path in (engine,engine/"candidate-manifest.json",engine/"candidate.mp4"):
            own_new(path)
    manifest=read(private(engine),"candidate-manifest.json")
    exact_manifest(record,manifest)
    require((manifest["snapshot_sha256"],manifest["recipe_revision_id"])==
            (spec.snapshot_sha256,spec.recipe_revision_id),"manifest snapshot changed")
    require((candidate.sha256,candidate.size_bytes)==
            (manifest["candidate"]["sha256"],manifest["candidate"]["size_bytes"]),
            "candidate mismatch")
    state.publication(record["envelope"]["max_candidate_bytes"])._candidate(spec.workspace,manifest["candidate"])
    write(state.attempts,ref+".verified",{"manifest":manifest,"location_id":location_id})
    prepare_verified(state,record)


def execute_new(client,state,record,execute):
    """Only the coordinated Engine adapter supervises children.
    The caller holds installation_lock. A durable start marker prevents automatic
    re-execution even if the process died before recording an outcome.
    """
    ref=record["ref"]["id"]
    env=record["envelope"]
    require(not parked(state,ref) and not (state.attempts.path/(ref+".started")).exists(),
            "attempt already started or retired")
    registry=state.registry(env["sources"])
    publication=state.publication(env["max_candidate_bytes"])
    location_id=str(uuid4())
    parent,workspace=preflight_workspace(state,record,registry,publication,location_id)
    lease=Lease(client,record)
    require(lease.refresh(),"no current authorization")
    budget=budget_for(env)
    phase={"attempt":ref}
    if state.workspace_layout==SHORT_LAYOUT:
        phase["layout"]=SHORT_LAYOUT
    write(state.attempts,ref+".pre-engine",phase)
    reserve(state,record,budget)
    write(state.attempts,ref+".started",{"ref":record["ref"],"location_id":location_id})
    context=tuple(state.scope[k] for k in ("environment","owner","project","device"))
    # Check free headroom at each heartbeat as an additional fail-closed guard;
    # never promise a physical reservation or prevent unrelated apps writing.
    try:
        with Watch(lease,check_resources=lambda:within_budget(state,ref,budget,pending=workspace)) as watch:
            def created(created_root):
                require(created_root.path==workspace and created_root.identity[0]==parent.identity[0],
                        "unexpected staged workspace")
                row={"identity":list(created_root.identity)}
                if state.workspace_layout==SHORT_LAYOUT:
                    row=short_workspace_record(record,created_root.identity)
                write(state.attempts,ref+".staged",row)
            spec,_=registry.stage(context,env["sources"],env["snapshot"],env["snapshot_sha256"],
                                  env["scope"],parent.path,on_created=created,
                                  full_song=env.get("profile")==SONG_FRAME_PROFILE,
                                  original_budget=getattr(state,"original_budget",SONG_DEFAULT_BUDGET),
                                  still_allowed=(lambda:not watch.should_stop()) if env.get("profile")==SONG_FRAME_PROFILE else None)
            if watch.should_stop() or not within_budget(state,ref,budget):
                raise LocalError("authorization lost before execution")
            # Durable boundary immediately before adapter invocation. A crash
            # after this marker is ambiguous unless confirmed stop/return exists.
            write(state.attempts,ref+".engine-started",{"attempt":ref})
            try:
                candidate=execute(spec,stop_requested=watch.should_stop,**(
                    {"full_song":True} if env.get("profile")==SONG_FRAME_PROFILE else {}))
            except Exception as exc:
                from montara_core.adapters import zucker_engine
                # Optional type: compatible with Engine releases predating
                # WORK-004. Never infer drainage from TimeoutExpired or text.
                timeout_drained=getattr(zucker_engine,"EngineTimeoutDrained",())
                stopped=getattr(zucker_engine,"EngineStopped",())
                failed_drained=getattr(zucker_engine,"EngineFailedDrained",())
                if isinstance(exc,failed_drained):
                    write(state.attempts,ref+".stopped",{"reason":"engine-failed-drained"})
                elif isinstance(exc,timeout_drained):
                    write(state.attempts,ref+".stopped",{"reason":"engine-timeout-drained"})
                elif isinstance(exc,stopped):
                    write(state.attempts,ref+".stopped",{"reason":"engine-drained"})
                raise
    except Exception:
        if no_engine(state,ref):
            resolve_pre_engine(state,record)
        raise
    record_verified(state,record,spec,location_id,candidate)
    require(not lease.stop() and within_budget(state,ref,budget),"authorization or budget lost; candidate retained")
    return finish(state,client,record)


def run_once(client,state,execute):
    """Discover from Core; resume own journal before requesting fresh work."""
    for path in sorted(state.attempts.path.glob("*.json")):
        record=read(state.attempts,path.name)
        ref=record["ref"]["id"]
        if (state.reservations.path/(ref+".released")).exists():
            continue
        # A legacy invocation must not recover or clean up a frame journal.
        record=exact_record(state,ref)
        if parked(state,ref):
            require(not (state.attempts.path/(ref+".fixture-retirement")).exists(),
                    "fixture retirement requires explicit maintenance continuation")
            retire_local(state,ref,consent=True)
            continue
        if no_engine(state,ref) and (state.reservations.path/(ref+".json")).exists():
            resolve_pre_engine(state,record)
            continue
        if (state.attempts.path/(ref+".verified")).exists():
            status=client.status(record["ref"])
            if status["state"] in {"failed","cancelled","interrupted","superseded"}:
                require(status["ref"]==record["ref"] and status["request_id"]==record["request_id"],
                        "terminal assignment mismatch")
                clean_workspace(state,record)
                release(state,record,"stopped")
                raise LocalError("attempt no longer publishable")
            return finish(state,client,record)
        if (state.attempts.path/(ref+".stopped")).exists():
            require(confirmed_stop(state,ref),"unrecognized local stop outcome")
            status=client.status(record["ref"])
            require(status["ref"]==record["ref"] and status["request_id"]==record["request_id"]
                    and status["state"] in {"failed","cancelled","interrupted","superseded"},
                    "stopped attempt awaits Core resolution")
            clean_workspace(state,record)
            release(state,record,"stopped")
            continue
        if (state.attempts.path/(ref+".started")).exists():
            raise LocalError("interrupted execution; no verified candidate; Core must resolve")
    assignments=client.discover()
    if not assignments:
        return None
    record=state.attempt(assignments[0])
    return execute_new(client,state,record,execute)


def poll_delay(failures=0,rng=random.uniform,*,idle_profile="legacy"):
    """Idle only; no change to active authority, grants or offline deadline."""
    require(idle_profile in ("legacy","attended"),"unknown idle profile")
    if failures:
        return min(60,10*2**min(max(failures,0),3)*rng(.75,1.25))
    return rng(5,15) if idle_profile=="legacy" else rng(12,18)


def main():
    parser=argparse.ArgumentParser(description="Companion V2 H3.6 laboratorio")
    parser.add_argument("--state",required=True,type=Path)
    parser.add_argument("--credential-dir",type=Path)
    parser.add_argument("--credential-profile",type=Path,help="H3.9b managed remote credential profile")
    parser.add_argument("--issuer-ca",type=Path,help="explicit client CA for managed profile")
    parser.add_argument("--ca",type=Path)
    parser.add_argument("--host")
    parser.add_argument("--port",type=int)
    parser.add_argument("--remote-lab",action="store_true")
    parser.add_argument("--service-name",help="explicit laboratory DNS service identity")
    parser.add_argument("--service-port",type=int,help="logical HTTPS service port (default 443)")
    parser.add_argument("--pilot-endpoint",help="explicit fixed public IPv4:port, future authorized pilot only")
    parser.add_argument("--idle-profile",choices=("legacy","attended"),default="legacy",
                        help="experimental remote wait cadence only")
    parser.add_argument("--short-workspace",action="store_true",help="managed compatible slot only")
    sub=parser.add_subparsers(dest="command",required=True)
    select=sub.add_parser("select")
    select.add_argument("source",type=Path)
    select.add_argument("kind",choices=["video","audio"])
    reg=sub.add_parser("register")
    reg.add_argument("selection_id")
    dest=sub.add_parser("destination")
    dest.add_argument("path",type=Path)
    sub.add_parser("discover")
    sub.add_parser("wait")
    run=sub.add_parser("run-once")
    run.add_argument("--renderer",required=True,type=Path)
    run.add_argument("--engine",required=True,type=Path)
    resume=sub.add_parser("recover")
    resume.add_argument("attempt")
    retire=sub.add_parser("retire-local")
    retire.add_argument("binding")
    retire.add_argument("attempt")
    args=parser.parse_args()
    service=remote_service_option(args.service_name,args.service_port,args.pilot_endpoint)
    require(service is None or not args.remote_lab,"conflicting laboratory profiles")
    require(args.credential_profile is None or (args.credential_dir is None and service is not None and args.issuer_ca is not None),
            "managed profile requires remote service and client CA, no legacy directory")
    require(args.issuer_ca is None or args.credential_profile is not None,"client CA requires managed profile")
    require(args.pilot_endpoint is None or args.credential_profile is not None,
            "pilot requires managed credential profile")
    require(args.idle_profile=="legacy" or (service is not None and args.command=="wait"),
            "attended profile is only for explicit remote wait")
    if args.command=="retire-local":
        require(service is None and args.credential_profile is None,"local retirement requires no remote configuration")
        require(sha_value(args.binding) and uuid4_value(args.attempt),"exact local binding/attempt required")
        root=private(args.state)
        with installation_lock(root):
            scope=read(private(root.path/args.binding),"scope.json")
            require(binding_id(scope)==args.binding,"binding identity mismatch")
            require(sys.stdin.isatty(),"interactive consent required")
            require(input("¿Retirar localmente este intento, conservar sus datos y renunciar a publicarlo? [s/N] ").strip().lower()=="s",
                    "retirement denied")
            retire_local(State(root.path,scope),args.attempt,consent=True)
        print("Intento retirado localmente; sin cambio en Core ni publicación.")
        return
    require(all(v is not None for v in (args.ca,args.host,args.port)) and
            (args.credential_dir is not None or args.credential_profile is not None),"channel configuration required")
    profile=None
    if args.credential_profile is None:
        credential=private(args.credential_dir)
        scope=load_scope(credential.path,credential.path/"device.crt")
    else:
        from credentials import CredentialProfile
        profile=CredentialProfile(args.credential_profile,args.state,args.ca,args.issuer_ca,service)
        with installation_lock(profile.state):
            directory,scope=profile.selected()
            credential=private(directory)
    state=State(args.state,scope,workspace_layout=SHORT_LAYOUT if args.short_workspace else LEGACY_LAYOUT)
    def require_current_credential():
        if profile is not None:
            # Called only under installation_lock. A rotation may have
            # occurred since the initial selection or during idle sleep.
            require(profile.selected()==(credential.path,scope),"credential changed; reopen command")
    if args.command=="select":
        require(sys.stdin.isatty(),"interactive consent required")
        require(input("¿Autorizar este original para el proyecto vinculado? [s/N] ").strip().lower()=="s",
                "selection denied")
        with installation_lock(state.install):
            require_current_credential()
            result=state.selection(str(uuid4()),args.source,args.kind,True)
        print(result["selection_id"])
        return
    if args.command=="destination":
        require(sys.stdin.isatty(),"interactive consent required")
        require(input("¿Autorizar este destino local? [s/N] ").strip().lower()=="s","destination denied")
        with installation_lock(state.install):
            require_current_credential()
            state.destination(args.path,True)
        return
    client=LifecycleClient(args.host,args.port,args.ca,credential.path/"device.crt",
                           credential.path/"device.key",scope,remote_lab=args.remote_lab,timeout=5,
                           **({"remote_service":service} if service is not None else {}))
    # A managed credential can be superseded between CLI startup and
    # network I/O. Serialize its hello with local rotation/recovery too.
    with installation_lock(state.install) if profile is not None else nullcontext():
        require_current_credential()
        client.hello()
    if args.command=="register":
        with installation_lock(state.install):
            require_current_credential()
            print(canonical_json(state.register(client,args.selection_id)))
    elif args.command in {"discover","wait"}:
        failures=0
        while True:
            # Managed wait must not send requests with an earlier selected
            # generation after recovery starts. Hold the same lock only for
            # this bounded operation, never over the idle sleep. Legacy
            # callers retain their original network/lock ordering.
            with installation_lock(state.install) if profile is not None else nullcontext():
                require_current_credential()
                try:
                    assignments=client.discover()
                    failures=0
                except ChannelRejected as exc:
                    if exc.status in {400,401,403,409} or args.command=="discover":
                        raise
                    assignments=[]
                    failures+=1
                except ChannelError:
                    if args.command=="discover":
                        raise
                    assignments=[]
                    failures+=1
                with installation_lock(state.install) if profile is None else nullcontext():
                    for assignment in assignments:
                        record=state.attempt(assignment)
                        print(record["ref"]["id"])
            if assignments or args.command=="discover" or failures>=5:
                break
            time.sleep(poll_delay(failures,idle_profile=args.idle_profile))
    elif args.command=="recover":
        with installation_lock(state.install):
            require_current_credential()
            record=read(state.attempts,name(args.attempt)+".json")
            finish(state,client,record)
        print("Resultado local reconciliado.")
    elif args.command=="run-once":
        from montara_core.adapters.zucker_engine import ZuckerEngineAdapter
        adapter=ZuckerEngineAdapter(args.renderer,args.engine)
        if sys.platform in {"win32","darwin"}:
            adapter.preflight_native()
        with installation_lock(state.install):
            require_current_credential()
            result=run_once(client,state,adapter.execute)
        print("Resultado local reconciliado." if result else "Sin trabajo asignado.")


if __name__=="__main__":
    try:
        main()
    except (ChannelError,LocalError,OSError,ValueError,KeyError,TypeError):
        print("Operación detenida; comprobar estado y autorización. No repetir render automáticamente.",file=sys.stderr)
        raise SystemExit(1)
    except Exception as exc:
        # The typed timeout preserves its native cause for internal diagnosis,
        # but the CLI must not expose the chained renderer argv/local paths.
        from montara_core.adapters import zucker_engine
        timeout_drained=getattr(zucker_engine,"EngineTimeoutDrained",())
        uncertain=getattr(zucker_engine,"EngineStopUnconfirmed",())
        failed_drained=getattr(zucker_engine,"EngineFailedDrained",())
        path_budget=getattr(zucker_engine,"EnginePathBudgetError",())
        if isinstance(exc,failed_drained):
            print("Fallo de Engine con parada confirmada. Resolver el intento en Core antes de reconciliar.",file=sys.stderr)
        elif isinstance(exc,path_budget):
            print("Presupuesto de rutas Windows excedido; revisar raíz privada. No repetir automáticamente.",file=sys.stderr)
        elif isinstance(exc,timeout_drained):
            print("Tiempo de ejecución agotado; parada confirmada. Resolver el intento en Core antes de reconciliar.",file=sys.stderr)
        elif isinstance(exc,uncertain):
            print("Parada no confirmada; conservar reserva y workspace. No repetir ejecución.",file=sys.stderr)
        else:
            raise
        raise SystemExit(1) from None
