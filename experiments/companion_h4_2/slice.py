"""Composition point AFTER existing private pairing and consented selection.

Trusted launcher supplies clients/State/admitted adapter. Old physical
launcher does not import this module. Reuse H4.1 authenticated Rpc/handler
and opener; no second transport, no server-side media proxy.
"""
from client import check,validated_ref,uuid4_value,sha_value,ChannelRejected
from lifecycle import (installation_lock,read,write,private,child,exact_record,finish,ensure_idle_reservations,
                       pending_owner_intents)
from pathlib import Path
import os
from frame_session import correlate

class FrameSlice:
    def __init__(self,channel,frame,preview,*,export_consent,mix=None,mix_consent=None,existing=False,managed=False):
        check(frame.state is preview.state and callable(export_consent),"frame slice scope")
        self.channel,self.frame,self.preview,self.export_consent=channel,frame,preview,export_consent
        self.mix,self.mix_consent=mix,mix_consent
        if mix is not None:
            check(mix.state is frame.state and callable(mix_consent),"MIX composition")
        self.phase="media";self.existing=existing;self.managed=managed
        self.owner_work=None
    def record_owner(self,body):
        """One local authenticated RPC, before each next remote mutation.
        All data are correlation metadata; Core still authorizes execution."""
        state=self.frame.state
        kind="mix" if self.phase=="mix-ready" else "export"
        check(self.phase in ("mix-ready","ready") and self.managed and self.preview.closed,"owner journal phase")
        ready=self.mix.ready if kind=="mix" else self.frame.ready
        rk,dk=("mix_revision_id","mix_plan_sha256") if kind=="mix" else ("recipe_revision_id","snapshot_sha256")
        request=body.get("request_id");step=body.get("step")
        check(type(request) is str and request.startswith("h42-") and uuid4_value(request[4:]) and
              step in ("intent","job","ref") and
              set(body)=={"scope","operation","request_id","revision","digest","step"}|({"value"} if step!="intent" else set()) and
              body["scope"]==state.scope and body["operation"]==kind and
              ready=={"scope":state.scope,rk:body["revision"],dk:body["digest"]},"owner work correlation")
        row={k:v for k,v in body.items() if k not in ("step","value")}
        from montara_core.adapters.zucker_engine import check_windows_path_budget
        journal=state.root.path/"owner-intents"
        for name in (request+".json",request+".job",request+".ref",request+".done","state-"+"a"*32+".partial"):
            check_windows_path_budget(journal/name)
        check(self.mix.clock()<self.mix.until if kind=="mix" else self.frame.clock()<self.frame.ready_until,
              "owner admission expired")
        with installation_lock(state.install):
            if step=="intent":
                ensure_idle_reservations(state.install)
                root=child(state.root,"owner-intents")
                check(self.owner_work is None and not os.path.lexists(root.path/(request+".json")),"owner request already recorded")
                write(root,request+".json",row)
                self.owner_work=(root,row,None)
            else:
                check(self.owner_work is not None,"missing owner intent")
                root,expected,ref=self.owner_work
                check(row==expected and read(root,request+".json")==row and ref is None,"owner request changed")
                if step=="job":
                    check(uuid4_value(body["value"]) and not os.path.lexists(root.path/(request+".job")),"owner job identity")
                    write(root,request+".job",body["value"])
                else:
                    ref=validated_ref(body["value"])
                    check(ref["job_id"]==read(root,request+".job") and not os.path.lexists(root.path/(request+".ref")),"owner attempt identity")
                    write(root,request+".ref",ref)
                    self.owner_work=(root,row,ref)
        return body
    def check_owner_assignment(self,body):
        if not self.managed:return
        check(self.owner_work is not None,"owner request not durably recorded")
        root,row,ref=self.owner_work
        check(ref==body["ref"] and row["request_id"]==body["request_id"] and
              read(root,row["request_id"]+".ref")==ref,"owner assignment journal")
    def owner_done(self,result):
        if not self.managed:return
        root,row,ref=self.owner_work
        check(result["ref"]==ref and result["status"]=="succeeded","owner terminal correlation")
        with installation_lock(self.frame.state.install):
            write(root,row["request_id"]+".done",{"ref":ref,"state":"succeeded"})
        self.owner_work=None
    def reopen_work(self):
        """Exact discovery/status and journal recovery, never invoke executor.
        User has explicitly consented to reopening and reconciling without DSP.
        Unassigned/unknown/ambiguous effects are fenced, not inferred."""
        state=self.frame.state;peer=self.frame.client
        with installation_lock(state.install):
            check(self.frame.admit_adapter()=="export.stage-frame-v1","frame adapter")
            peer.hello()
            assigned=peer.discover()
            intents=pending_owner_intents(state.root)
            pending=[]
            for file in state.reservations.path.glob("*.json"):
                row=read(state.reservations,file.name);ref=validated_ref(row["ref"])
                check(file.stem==ref["id"],"reservation identity")
                if not os.path.lexists(state.reservations.path/(ref["id"]+".released")):pending.append(ref)
            check(len(pending)<=1 and len(assigned)<=1 and len(intents)<=1,"ambiguous existing work")
            if not pending and not assigned and not intents:
                ensure_idle_reservations(state.install)
                return None
            if intents:
                owner_root,intent,owner_ref=intents[0]
                # Create/claim may have committed without a response. Existing
                # APIs cannot query a not-yet-assigned attempt by request alone.
                if owner_ref is None:
                    check(not pending and not assigned,"unexpected uncorrelated assignment")
                    self.phase="recovery"
                    return {"ref":None,"request_id":intent["request_id"],"state":"unknown","journal":False}
            else:owner_ref=None
            ref=pending[0] if pending else assigned[0]["ref"] if assigned else owner_ref
            check(ref is not None and (owner_ref is None or ref==owner_ref),"owner/ref changed")
            try:status=peer.status(ref)
            except ChannelRejected:
                if not intents or assigned or pending:raise
                self.phase="recovery"
                return {"ref":ref,"request_id":intent["request_id"],"state":"unknown","journal":False}
            check(status["ref"]==ref and (not assigned or assigned[0]==status),"discovery/status identity")
            request=status["request_id"]
            mid=state.mixes.path/ref["id"]
            ex=state.attempts.path/(ref["id"]+".json")
            check(not (os.path.lexists(mid) and os.path.lexists(ex)),"ambiguous operation")
            record=state.mix_record(state.mix_root(ref["id"])) if os.path.lexists(mid) else exact_record(state,ref["id"]) if os.path.lexists(ex) else None
            if record is not None:
                check(record["ref"]==ref and record["request_id"]==request and
                      (status["state"]!="running" or record["envelope"]==status["envelope"]),"pending exact record")
            if intents:
                check(intent["request_id"]==request,"owner request mismatch")
                env=record["envelope"] if record is not None else status["envelope"]
                if env is not None:
                    rk="mix_revision_id" if intent["operation"]=="mix" else "recipe_revision_id"
                    check(env["scope"]["operation"]==intent["operation"] and
                          env["snapshot"][rk]==intent["revision"] and env["snapshot_sha256"]==intent["digest"],"owner revision correlation")
            # Only the existing immutable verified-candidate recovery path can
            # publish. Nothing here creates a job or executes Mixer/Engine.
            if record is not None and status["state"] in ("running","succeeded"):
                if os.path.lexists(mid) and os.path.lexists(mid/"verified.json"):
                    self.mix.client.hello()
                    self.mix._finish(record,state.mix_root(ref["id"]))
                    status=peer.status(ref)
                elif os.path.lexists(ex) and os.path.lexists(state.attempts.path/(ref["id"]+".verified")):
                    finish(state,peer,record)
                    status=peer.status(ref)
                if status["state"]=="succeeded" and read(state.reservations,ref["id"]+".released")=={"reason":"published"}:
                    if intents:write(owner_root,request+".done",{"ref":ref,"state":"succeeded"})
                    ensure_idle_reservations(state.install)
                    return None
            self.phase="recovery"
            return {"ref":ref,"request_id":request,"state":status["state"],"journal":record is not None}
    def dispatch(self,packet):
        try:
            check(type(packet) is dict and set(packet)=={"v","channel","type","body"} and
                  type(packet["v"]) is int and packet["v"]==1 and packet["channel"]==self.channel and
                  type(packet["body"]) is dict,"frame slice envelope")
            kind,body=packet["type"],packet["body"]
            if kind=="work-record":
                out=self.record_owner(body);response="work-recorded"
            elif kind in ("restore-mix","restore-master") and self.phase=="media" and self.existing and self.mix is not None:
                with installation_lock(self.mix.state.install):
                    out=(self.mix.state.restore_mix if kind=="restore-mix" else self.mix.state.restore_master)(self.mix.client,body)
                response="mix-restored"
            elif kind in {"preview-open","preview-read","preview-check","preview-close"} and self.phase=="media":
                response,out=self.preview.dispatch(kind,body)
            elif kind=="prepare-mix" and self.phase=="media" and self.mix is not None:
                check(self.preview.closed,"preview close not confirmed")
                check(body.get("local_consent") is True,"explicit local MIX consent")
                body={k:v for k,v in body.items() if k!="local_consent"}
                out=self.mix.prepare(body,consent=self.mix_consent())
                self.phase="mix-ready";response="mix-ready"
            elif kind=="mix-assignment" and self.phase=="mix-ready" and self.mix is not None:
                self.check_owner_assignment(body)
                self.phase="running"
                out=self.mix.assign(body)
                self.owner_done(out)
                self.preview.last_authorized=None
                self.phase="media";response="mix-result"
            elif kind=="prepare-export" and self.phase=="media":
                check(self.preview.closed,"preview close not confirmed")
                if self.mix is not None:
                    check(body.get("local_consent") is True,"explicit local export consent")
                    body={k:v for k,v in body.items() if k!="local_consent"}
                correlate(body,self.frame.state.scope)
                out=self.frame.prepare(body,consent=self.export_consent())
                self.phase="ready";response="export-ready"
            elif kind=="assignment" and self.phase=="ready":
                self.check_owner_assignment(body)
                self.phase="running"
                out=self.frame.assign(body)
                self.owner_done(out)
                self.phase="result";response="result"
            elif kind=="stop" and body=={"reason":"STOP"} and self.phase not in {"running","result","stop"}:
                self.preview.close();self.phase="stop";response,out="stop",{"reason":"STOP","phase":"stop","code":"OWNER_STOP"}
            else:
                raise ValueError("frame slice phase")
            return {"v":1,"channel":self.channel,"type":response,"body":out}
        except Exception:
            self.preview.close()
            self.phase="stop"
            raise
