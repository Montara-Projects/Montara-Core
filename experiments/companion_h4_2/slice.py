"""Composition point AFTER existing private pairing and consented selection.

Trusted launcher supplies clients/State/admitted adapter. Old physical
launcher does not import this module. Reuse H4.1 authenticated Rpc/handler
and opener; no second transport, no server-side media proxy.
"""
from client import check,validated_ref,uuid4_value,sha_value
from lifecycle import installation_lock,read,write,private,exact_record,finish,ensure_idle_reservations
from pathlib import Path
import os
from frame_session import correlate

class FrameSlice:
    def __init__(self,channel,frame,preview,*,export_consent,mix=None,mix_consent=None,existing=False):
        check(frame.state is preview.state and callable(export_consent),"frame slice scope")
        self.channel,self.frame,self.preview,self.export_consent=channel,frame,preview,export_consent
        self.mix,self.mix_consent=mix,mix_consent
        if mix is not None:
            check(mix.state is frame.state and callable(mix_consent),"MIX composition")
        self.phase="media";self.existing=existing
    def reopen_work(self):
        """Exact discovery on current certificate. Never invoke an executor.
        If assignment exists without journal or a result is uncertain, report
        its identity and fence the session for operator resolution.
        """
        state=self.frame.state;peer=self.frame.client
        with installation_lock(state.install):
            check(self.frame.admit_adapter()=="export.stage-frame-v1","frame adapter")
            peer.hello()
            assigned=peer.discover()
            pending=[]
            for file in state.reservations.path.glob("*.json"):
                row=read(state.reservations,file.name);ref=validated_ref(row["ref"])
                check(file.stem==ref["id"],"reservation identity")
                if not os.path.lexists(state.reservations.path/(ref["id"]+".released")):pending.append(ref)
            check(len(pending)<=1 and len(assigned)<=1,"ambiguous existing work")
            if not pending and not assigned:
                ensure_idle_reservations(state.install)
                return None
            ref=pending[0] if pending else assigned[0]["ref"]
            status=peer.status(ref)
            check(status["ref"]==ref and (not assigned or assigned[0]==status),"discovery/status identity")
            request=status["request_id"]
            mid=state.mixes.path/ref["id"]
            ex=state.attempts.path/(ref["id"]+".json")
            check(not (os.path.lexists(mid) and os.path.lexists(ex)),"ambiguous operation")
            record=state.mix_record(state.mix_root(ref["id"])) if os.path.lexists(mid) else exact_record(state,ref["id"]) if os.path.lexists(ex) else None
            if record is not None:
                check(record["ref"]==ref and record["request_id"]==request and
                      (status["state"]!="running" or record["envelope"]==status["envelope"]),"pending exact record")
            # No re-execution even if assigned and no local journal. User sees
            # ref and state from authenticated status, not a fabricated failure.
            return {"ref":ref,"request_id":request,"state":status["state"],
                    "journal":record is not None}
    def dispatch(self,packet):
        try:
            check(type(packet) is dict and set(packet)=={"v","channel","type","body"} and
                  type(packet["v"]) is int and packet["v"]==1 and packet["channel"]==self.channel and
                  type(packet["body"]) is dict,"frame slice envelope")
            kind,body=packet["type"],packet["body"]
            if kind=="restore-mix" and self.phase=="media" and self.existing and self.mix is not None:
                with installation_lock(self.mix.state.install):out=self.mix.state.restore_mix(self.mix.client,body)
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
                self.phase="running"
                out=self.mix.assign(body)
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
                self.phase="running"
                out=self.frame.assign(body)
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
