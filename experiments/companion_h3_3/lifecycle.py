"""H3.6 local lifecycle. Lab only, one explicit association per invocation.

Persistent state is private, append-only, and contains no grants. Never discover
paths from Core; never repeat an execution after an ambiguous start.
"""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import random
import shutil
import stat
import sys
import time
from uuid import uuid4

from client import (LifecycleClient,ChannelError,ChannelRejected,validate_scope,
                    validated_ref,uuid4_value,sha_value)
from pairing import load_scope
from local import (Root,Registry,Publication,LocalError,require,name,locator,
                   regular,exclusive,hash_stream,link_at,unlink_at,sync_dir,
                   mkdir_at,validate_envelope,verify_portable_receipt)
from montara_core.domain.companion import envelope_digest
from montara_core.domain.execution import canonical_json

MAX_FILE=32*1024*1024
MAX_RECORD=1024*1024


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
    def __init__(self,root,scope):
        self.scope=validate_scope(scope)
        self.root=child(private(root),binding_id(self.scope))
        write(self.root,"scope.json",self.scope)
        self.selections=child(self.root,"selections")
        self.attempts=child(self.root,"attempts")
        self.work=child(self.root,"work")

    def selection(self,selection_id,source,kind,consent):
        require(consent is True and uuid4_value(selection_id),"explicit local consent required")
        p=Path(source)
        require(p.is_absolute() and p.resolve()==p,"canonical local selection required")
        require(kind in {"video","audio"} and p.suffix.lower() in
                ({".mp4",".mov"} if kind=="video" else {".wav"}),"unsupported original")
        root=Root(p.parent)
        with root.open() as fd,regular(fd,locator(p.name)) as stream:
            digest,size=hash_stream(stream,limit=MAX_FILE)
        record={"selection_id":selection_id,"root":str(root.path),"identity":list(root.identity),
                "filename":p.name,"kind":kind,"sha256":digest,"size_bytes":size}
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

    def registry(self,sources):
        registry=Registry()
        context=tuple(self.scope[k] for k in ("environment","owner","project","device"))
        files=list(self.selections.path.glob("*.registered"))
        require(len(files)<=256,"selection capacity")
        for source in sources:
            match=[]
            for path in files:
                row=read(self.selections,path.name)
                if (row["representation_id"],row["revision"])==(source["representation_id"],source["revision"]):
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
        require(root.identity[0]==self.work.identity[0],"destination must share workspace volume")
        record={"root":str(root.path),"identity":list(root.identity)}
        write(self.root,"destination.json",record)
        return root

    def publication(self,limit):
        row=read(self.root,"destination.json")
        root=private(row["root"])
        require(list(root.identity)==row["identity"],"destination changed")
        return Publication(root.path,max_candidate=limit)

    def attempt(self,assignment):
        ref=validated_ref(assignment["ref"])
        require(assignment["state"]=="running","assignment not running")
        scope={**self.scope,"job":ref["job_id"],"task":ref["task_id"],
               "attempt":ref["id"],"generation":ref["generation"],"operation":"export"}
        envelope=assignment["envelope"]
        digest=envelope_digest(envelope)
        validate_envelope(envelope,digest,scope,assignment["request_id"])
        record={"ref":ref,"request_id":assignment["request_id"],"envelope":envelope,
                "envelope_sha256":digest}
        write(self.attempts,ref["id"]+".json",record)
        return record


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
        try:
            status=self.client.status(self.record["ref"])
            if not same_running(self.record,status):
                self.denied=True
                return False
            grant,envelope=self.client.issue_execution(self.record["ref"],self.record["request_id"])
            require(envelope==self.record["envelope"],"renewal changed envelope")
            require(self.client.authorize_execution(self.record["ref"],grant,self.record["envelope_sha256"])==envelope,
                    "authorization changed")
        except ChannelRejected:
            self.denied=True
            return False
        except ChannelError:
            return False
        self.grant=grant
        self.last=self.clock()
        return True

    def stop(self):
        return self.denied or self.last is None or self.clock()-self.last>=60

    def due(self):
        return self.last is None or self.clock()-self.last>=30


def recover(client,state,record):
    """Same attempt only. Never invoke Engine; retry commit only after fresh status."""
    ref=record["ref"]
    env=record["envelope"]
    pub=state.publication(env["max_candidate_bytes"])
    intent=pub.read_intent(ref["id"])
    require((intent["scope"],intent["request_id"],intent["envelope_sha256"])==
            (env["scope"],record["request_id"],record["envelope_sha256"]),"intent mismatch")
    workspace=state.work.path/ref["id"]
    status=client.status(ref)
    if status["state"]=="running":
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


def poll_delay(failures=0,rng=random.uniform):
    return min(60,10*2**min(max(failures,0),3))*rng(.75,1.25) if failures else rng(5,15)


def main():
    parser=argparse.ArgumentParser(description="Companion V2 H3.6 laboratorio")
    parser.add_argument("--state",required=True,type=Path)
    parser.add_argument("--credential-dir",required=True,type=Path)
    parser.add_argument("--ca",required=True,type=Path)
    parser.add_argument("--host",required=True)
    parser.add_argument("--port",required=True,type=int)
    parser.add_argument("--remote-lab",action="store_true")
    sub=parser.add_subparsers(dest="command",required=True)
    select=sub.add_parser("select")
    select.add_argument("source",type=Path)
    select.add_argument("kind",choices=["video","audio"])
    reg=sub.add_parser("register")
    reg.add_argument("selection_id")
    dest=sub.add_parser("destination")
    dest.add_argument("path",type=Path)
    sub.add_parser("discover")
    resume=sub.add_parser("recover")
    resume.add_argument("attempt")
    args=parser.parse_args()
    credential=private(args.credential_dir)
    scope=load_scope(credential.path,credential.path/"device.crt")
    state=State(args.state,scope)
    if args.command=="select":
        require(sys.stdin.isatty(),"interactive consent required")
        require(input("¿Autorizar este original para el proyecto vinculado? [s/N] ").strip().lower()=="s",
                "selection denied")
        result=state.selection(str(uuid4()),args.source,args.kind,True)
        print(result["selection_id"])
        return
    if args.command=="destination":
        require(sys.stdin.isatty(),"interactive consent required")
        require(input("¿Autorizar este destino local? [s/N] ").strip().lower()=="s","destination denied")
        state.destination(args.path,True)
        return
    client=LifecycleClient(args.host,args.port,args.ca,credential.path/"device.crt",
                           credential.path/"device.key",scope,remote_lab=args.remote_lab)
    client.hello()
    if args.command=="register":
        print(canonical_json(state.register(client,args.selection_id)))
    elif args.command=="discover":
        for assignment in client.discover():
            record=state.attempt(assignment)
            print(record["ref"]["id"])
    elif args.command=="recover":
        record=read(state.attempts,name(args.attempt)+".json")
        recover(client,state,record)
        print("Resultado local reconciliado.")


if __name__=="__main__":
    try:
        main()
    except (ChannelError,LocalError,OSError,ValueError,KeyError,TypeError):
        print("Operación detenida; comprobar estado y autorización. No repetir render automáticamente.",file=sys.stderr)
        raise SystemExit(1)
