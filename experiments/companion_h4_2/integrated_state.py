"""Local custody of Core-authorized immutable derived masters.
Never register a mix as an original. Both preview and export use registry().
"""
import os
from client import check,uuid4_value,sha_value,validated_ref
from local import Registry,derived_binding,regular,hash_stream
from lifecycle import (State,private,read,write,child,SHORT_LAYOUT,short_workspace_record,
                       resolve_short_workspace,admit_short_workspace)
from montara_core.domain.companion import envelope_digest
from integrated_client import validate_mix_envelope
from mix_pcm import verify_bound_master,verify_master
from integrated_client import binding,LIMIT

class IntegratedState(State):
    def __init__(self,*args,**kwargs):
        check(kwargs.get("frame_enabled") is True,"explicit integrated frame mode")
        super().__init__(*args,**kwargs)
        self.mixes=child(self.root,"mix-attempts")
        self.derived=child(self.root,"derived-masters")
    def ensure_idle_reservations(self):
        """Under installation lock, reject unresolved work before advertising readiness."""
        for scope_dir in self.install.path.iterdir():
            if not scope_dir.is_dir() or not sha_value(scope_dir.name):
                continue
            folder=private(scope_dir).path/"reservations"
            if not folder.exists():
                continue
            reservations=private(folder)
            for file in reservations.path.glob("*.json"):
                read(reservations,file.name)
                released=read(reservations,file.stem+".released")
                check(released in ({"reason":"published"},{"reason":"stopped"},{"reason":"parked"}),
                      "previous reservation unresolved")
    def mix_root(self,attempt):
        check(uuid4_value(attempt),"MIX attempt identity")
        return private(self.mixes.path/attempt)
    def mix_record(self,root):
        raw=read(root,"attempt.json")
        check(set(raw) in ({"ref","request_id","envelope","envelope_sha256"},
                           {"ref","request_id","envelope","envelope_sha256","layout"})
              and raw.get("layout",SHORT_LAYOUT)==SHORT_LAYOUT,"MIX journal layout")
        record={k:v for k,v in raw.items() if k!="layout"}
        ref=validated_ref(record["ref"]);env=record["envelope"]
        scope={**self.scope,"job":ref["job_id"],"task":ref["task_id"],"attempt":ref["id"],
               "generation":ref["generation"],"operation":"mix"}
        check(root.path==self.mixes.path/ref["id"] and set(record)=={"ref","request_id","envelope","envelope_sha256"}
              and record["envelope_sha256"]==envelope_digest(env),"MIX journal identity")
        validate_mix_envelope(env,scope,record["request_id"])
        return record
    def mix_workspace(self,root):
        """Read only the journal-selected layout; never guess from directory existence."""
        record=self.mix_record(root)
        raw=read(root,"attempt.json")
        if "layout" not in raw:
            check(not os.path.lexists(root.path/"workspace.json"),"MIX layout intent absent")
            # Exact historical record has no layout field. Never search w/ for it.
            return root
        check(raw["layout"]==SHORT_LAYOUT,"MIX layout intent changed")
        row=read(root,"workspace.json")
        return private(resolve_short_workspace(self,record,row))
    def create_mix_workspace(self,root,parent,record):
        """Reserve and journal first, exclusive mkdir, identity before any bytes."""
        from local import mkdir_at,sync_dir
        check(read(root,"attempt.json")=={**record,"layout":SHORT_LAYOUT},"MIX layout intent changed")
        with parent.open() as fd:
            mkdir_at(fd,record["ref"]["id"]);sync_dir(fd)
        scratch=private(parent.path/record["ref"]["id"])
        check(scratch.identity[0]==parent.identity[0],"MIX workspace volume")
        write(root,"workspace.json",short_workspace_record(record,scratch.identity))
        return self.mix_workspace(root)
    def _verify_master(self,root,record,manifest):
        exact=self.mix_record(root)
        if "ref" in record:check(record["ref"]==exact["ref"],"MIX derived ref changed")
        if "plan" in record:check(record["plan"]==exact["envelope"]["snapshot"],"MIX derived plan changed")
        worker=private(self.mix_workspace(root).path/"worker")
        check(list(worker.identity)==record["worker_identity"],"MIX worker root changed")
        with worker.open() as fd,regular(fd,"master.wav") as inp:
            check(hash_stream(inp,limit=LIMIT)==
                  (manifest["master"]["sha256"],manifest["master"]["size_bytes"]),"MIX bytes changed")
        return worker
    def retain_master(self,record,receipt,authority):
        """Under installation lock after receipt and independent mTLS read."""
        b=binding(receipt["binding"]);env=record["envelope"];plan=env["snapshot"]
        root=self.mix_root(record["ref"]["id"])
        verified=read(root,"verified.json");manifest=verified["manifest"]
        check(authority=={"scope":self.scope,"binding":b,"manifest":manifest},"Core derived binding changed")
        worker=self._verify_master(root,verified,manifest)
        check(verify_bound_master(worker.path/"master.wav",manifest,plan,env["snapshot_sha256"],b)==b["sha256"],
              "MIX verification")
        row={"scope":self.scope,"ref":record["ref"],"binding":b,"receipt":receipt,
             "manifest":manifest,"plan":plan,"worker_identity":verified["worker_identity"]}
        write(self.derived,b["representation_id"]+".json",row)
        return b
    def registry(self,sources):
        originals=[s for s in sources if s["role"]=="original"]
        registry=super().registry(originals)
        context=tuple(self.scope[k] for k in ("environment","owner","project","device"))
        for source in sources:
            if source["role"]=="original":continue
            b=derived_binding(source)
            row=read(self.derived,b["representation_id"]+".json")
            check(row["scope"]==self.scope and row["binding"]==b and
                  row["receipt"]["binding"]==b and row["receipt"]["location"]["device"]==self.scope["device"] and
                  source["revision"]==1 and source["catalog_location_ids"]==[row["receipt"]["location"]["id"]],
                  "derived source not locally authorized")
            root=self.mix_root(row["ref"]["id"])
            worker=self._verify_master(root,row,row["manifest"])
            check(verify_bound_master(worker.path/"master.wav",row["manifest"],row["plan"],b["mix_plan_sha256"],b)==b["sha256"],
                  "MIX master identity changed")
            registry.register_derived(context,source,worker.path,"master.wav")
        return registry
