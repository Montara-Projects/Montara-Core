"""Opt-in client-side frame slice. No UI, provider, credentials or new authority.
The trusted installed launcher must supply the already admitted adapter and
active local scope. This module is NOT wired into the old physical launcher.
"""
import hashlib
import os
import time
from client import validated_ref,uuid4_value,sha_value,FRAME_CAPABILITY,check
from local import frame_snapshot,frame_sources,validate_envelope,hash_stream,regular,verify_portable_receipt,SONG_FRAME_PROFILE,SONG_CAPABILITY
from lifecycle import (installation_lock,exact_record,read,run_once,workspace_path)
from montara_core.domain.companion import envelope_digest
from montara_core.domain.execution import canonical_json

CORRELATION={"scope","recipe_revision_id","snapshot_sha256"}

def correlate(body,scope):
    check(type(body) is dict and set(body)==CORRELATION and body["scope"]==scope and
          uuid4_value(body["recipe_revision_id"]) and sha_value(body["snapshot_sha256"]),
          "frame export correlation")
    return dict(body)

class ExactDiscovery:
    def __init__(self,client,expected):
        self.client,self.expected=client,expected
    def __getattr__(self,key):
        return getattr(self.client,key)
    def discover(self):
        rows=self.client.discover()
        check(rows==[self.expected],"frame assignment changed")
        return rows

class FrameSession:
    """One explicit, admitted frame export; uses existing run_once/recovery.
    No replay after lost ACK. A STOP never becomes a second job.
    """
    def __init__(self,state,client,consented,*,admit_adapter,execute,preview_closed,
                 clock=time.monotonic,preview_authority=None):
        check(state.frame_enabled is True and client.frame_enabled is True and
              state.scope==client.expected_scope,"frame client/state not enabled")
        check(callable(admit_adapter) and callable(execute) and callable(preview_closed),"trusted adapter required")
        self.state,self.client,self.consented=state,client,tuple(dict(x) for x in consented)
        self.admit_adapter,self.execute,self.preview_closed=admit_adapter,execute,preview_closed
        self.clock=clock
        self.preview_authority=preview_authority
        self.authorized=None
        self.phase="idle"
        self.ready=None
    def prepare(self,body,*,consent):
        check(self.phase=="idle","frame session already used")
        self.phase="stopped"
        choice=correlate(body,self.state.scope)
        check(consent is True and self.preview_closed() is True,"local export consent or preview still active")
        # No frame advertisement until the actual selected adapter is admitted.
        with installation_lock(self.state.install):
            if not getattr(self.client,"mix_enabled",False):
                check(not list(self.state.attempts.path.iterdir()),"new attempt context required")
            if getattr(self.client,"mix_enabled",False):self.state.ensure_idle_reservations()
            check(self.admit_adapter()==FRAME_CAPABILITY,"frame adapter unavailable")
            started=self.clock()
            response=self.client.hello()
            check(response["scope"]==self.state.scope and FRAME_CAPABILITY in self.client.negotiated,
                  "frame capability unavailable")
            if getattr(self.client,"mix_enabled",False):
                self.authorized=self.client.read_preview(choice["recipe_revision_id"],choice["snapshot_sha256"])
                check(callable(self.preview_authority) and self.preview_authority()==self.authorized,
                      "export must match the closed authorized preview")
                self.state.registry(self.authorized["sources"])
        self.ready=choice
        self.ready_until=(self.clock() if getattr(self.client,"song_enabled",False) else started)+120
        self.phase="ready"
        return dict(choice)
    def validate_assignment(self,body,row):
        check(type(body) is dict and set(body)==CORRELATION|{"ref","request_id"},"frame assignment fields")
        choice=correlate({k:body[k] for k in CORRELATION},self.state.scope)
        check(choice==self.ready and self.clock()<self.ready_until,"frame readiness expired or changed")
        ref=validated_ref(body["ref"])
        check(type(body["request_id"]) is str and body["request_id"].startswith("h42-") and
              uuid4_value(body["request_id"][4:]),"frame request identity")
        check(row["state"]=="running" and row["ref"]==ref and row["request_id"]==body["request_id"],
              "frame assignment identity")
        env=row["envelope"]
        scope={**self.state.scope,"job":ref["job_id"],"task":ref["task_id"],
               "attempt":ref["id"],"generation":ref["generation"],"operation":"export"}
        validate_envelope(env,envelope_digest(env),scope,body["request_id"],frame_enabled=True,
                          song_enabled=getattr(self.client,"song_enabled",False) and SONG_CAPABILITY in self.client.negotiated,
                          original_budget=getattr(self.state,"original_budget",8*1024**3))
        snap=env["snapshot"]
        check(snap["schema"]==2 and env["capability"]==FRAME_CAPABILITY and
              (snap["recipe_revision_id"],env["snapshot_sha256"])==
              (choice["recipe_revision_id"],choice["snapshot_sha256"]),"frame snapshot changed")
        frame_sources(snap,env["sources"],full_song=env["profile"]==SONG_FRAME_PROFILE,
                      original_budget=getattr(self.state,"original_budget",8*1024**3))
        if env["profile"]==SONG_FRAME_PROFILE:
            frames=sum(s["frame_count"] for s in snap["shots"])
            check(self.client.close_at-time.time()>(4*frames+29)//30+300+120,"insufficient song export horizon")
        metadata={m["representation_id"]:m for m in self.consented}
        check(len(metadata)==len(self.consented),"duplicate consented source")
        if self.authorized is not None:
            check((snap,env["sources"])==(self.authorized["snapshot"],self.authorized["sources"]),
                  "export differs from closed Core preview")
        for source in env["sources"]:
            if source["role"]=="derived-master":
                check(self.authorized is not None,"derived master not authorized")
                continue
            rep=source["representation_id"]
            check(rep in metadata and all(source[k]==metadata[rep][k] for k in
                ("representation_id","revision","sha256","size_bytes","kind")),"unconsented frame source")
        return row
    def assign(self,body):
        check(self.phase=="ready","frame session not ready")
        # Irreversible session fence before reading or mutating state.
        self.phase="stopped"
        with installation_lock(self.state.install):
            check(self.preview_closed() is True,"unexpected local work")
            if not getattr(self.client,"mix_enabled",False):
                check(not list(self.state.attempts.path.iterdir()),"new attempt context required")
            rows=self.client.discover()
            check(len(rows)==1,"one Core assignment required")
            row=self.validate_assignment(body,rows[0])
            check(not os.path.lexists(self.state.attempts.path/(row["ref"]["id"]+".json")),"attempt already recorded")
            # Previous published journals may exist, but never let run_once
            # choose a different unresolved attempt from this association.
            for old in self.state.attempts.path.glob("*.json"):
                check(read(self.state.reservations,old.stem+".released")["reason"] in ("published","stopped","parked"),"previous attempt unresolved")
            self.state.attempt(row)
            result=run_once(ExactDiscovery(self.client,row),self.state,self.execute)
            check(result is not None,"no frame result")
            ref=row["ref"];request=row["request_id"]
            record=exact_record(self.state,ref["id"])
            pub=self.state.publication(record["envelope"]["max_candidate_bytes"])
            intent=pub.read_intent(ref["id"])
            status=self.client.status(ref)
            check(status["state"]=="succeeded" and status["ref"]==ref and status["request_id"]==request,
                  "frame terminal status")
            receipt=self.client.read_receipt(ref,self.client.issue_receipt(ref,request))
            check(verify_portable_receipt(intent,receipt),"frame receipt mismatch")
            final=pub.root.path/intent["filename"]
            check(result==final and read(self.state.reservations,ref["id"]+".released")=={"reason":"published"}
                  and not workspace_path(self.state,ref["id"],allow_cleaned=True).exists(),"frame publication incomplete")
            with pub.root.open() as fd,regular(fd,intent["filename"]) as stream:
                check(hash_stream(stream,limit=record["envelope"]["max_candidate_bytes"])==
                      (receipt["sha256"],receipt["size_bytes"]),"frame publication changed")
        self.phase="result"
        return {"scope":self.state.scope,"ref":ref,"status":"succeeded",
                "receipt_sha256":hashlib.sha256(canonical_json(receipt).encode("utf-8")).hexdigest(),
                "output_sha256":receipt["sha256"],"output_bytes":receipt["size_bytes"]}
