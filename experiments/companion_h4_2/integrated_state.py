"""Local custody of Core-authorized immutable derived masters.
Never register a mix as an original. Both preview and export use registry().
"""
import os
from client import check,uuid4_value,sha_value,validated_ref
from local import Registry,derived_binding,regular,hash_stream,Root,SONG_DEFAULT_BUDGET,SONG_MASTER_BYTES,song_budget
from lifecycle import (State,private,read,write,child,binding_id,SHORT_LAYOUT,short_workspace_record,
                       resolve_short_workspace,admit_short_workspace,ensure_idle_reservations)
from montara_core.domain.companion import envelope_digest
from integrated_client import validate_mix_envelope
from mix_pcm import verify_bound_master,verify_master
from integrated_client import binding,LIMIT,SONG_MIX_PROFILE,MIX_PROFILE

class IntegratedState(State):
    def __init__(self,*args,**kwargs):
        check(kwargs.get("frame_enabled") is True,"explicit integrated frame mode")
        super().__init__(*args,**kwargs)
        self.mixes=child(self.root,"mix-attempts")
        self.derived=child(self.root,"derived-masters")
    @classmethod
    def open_existing(cls,install,scope,*,song_enabled=False,original_budget=SONG_DEFAULT_BUDGET):
        """Read exact existing binding without State constructor mkdir/write."""
        self=cls.__new__(cls)
        self.install=private(install);self.scope=scope
        self.workspace_layout=SHORT_LAYOUT;self.frame_enabled=True
        check(type(song_enabled) is bool,"explicit song state")
        self.song_enabled=song_enabled;self.original_budget=song_budget(original_budget)
        self.root=private(self.install.path/binding_id(scope))
        check(read(self.root,"scope.json")==scope,"existing state scope")
        for attr,name in (("selections","selections"),("attempts","attempts"),("work","work"),
                          ("reservations","reservations"),("mixes","mix-attempts"),("derived","derived-masters")):
            setattr(self,attr,private(self.root.path/name))
        return self

    def reopen_originals(self,sources,export):
        from pathlib import Path
        from client import exact_dict
        rows=[];used=set()
        dest=private(export)
        check(read(self.root,"destination.json")=={"root":str(dest.path),"identity":list(dest.identity)}
              and dest.identity[0]==self.install.identity[0],"existing destination")
        files=list(self.selections.path.iterdir())
        names={p.name for p in files}
        check((len(names)==8 or self.song_enabled and len(names)==16) and all(p.suffix in (".json",".registered") and uuid4_value(p.stem) for p in files)
              and {p.stem for p in files if p.suffix==".json"}=={p.stem for p in files if p.suffix==".registered"},
              "existing original selection journals")
        regs=[]
        for path,kind,sha,size in sources:
            match=[]
            for file in files:
                if file.suffix!=".registered":continue
                sel=read(self.selections,file.stem+".json");reg=read(self.selections,file.name)
                check(exact_dict(sel,{"selection_id","root","identity","filename","kind","sha256","size_bytes"})
                      and sel["selection_id"]==file.stem and
                      exact_dict(reg,{"representation_id","revision","sha256","size_bytes","kind","role","location_id"})
                      and uuid4_value(reg["representation_id"]) and uuid4_value(reg["location_id"]) and
                      reg["revision"]==1 and reg["role"]=="original","registered selection")
                if Path(sel["root"])/sel["filename"]==Path(path):
                    check((sel["kind"],sel["sha256"],sel["size_bytes"])==(kind,sha,size) and
                          (reg["kind"],reg["sha256"],reg["size_bytes"])==(kind,sha,size),"existing original changed")
                    match.append(reg)
            check(len(match)==1 and match[0]["representation_id"] not in used,"existing source path/identity")
            reg=match[0];used.add(reg["representation_id"]);regs.append(reg)
            rows.append({k:reg[k] for k in ("kind","representation_id","revision","sha256","size_bytes")})
        check(len(rows)==4 and len({x["location_id"] for x in regs})==4,"existing originals distinct")
        self.registry(regs) # exact directory identity and rehash, no registration
        return rows

    def append_song_originals(self,sources,export,peer):
        """Under installation lock, append exactly four preflighted originals.

        Existing complete journals are never overwritten. An uncertain partial
        registration fences this operation; do not generate replacement IDs.
        """
        from pathlib import Path
        from uuid import uuid4
        from local import locator
        from client import exact_dict
        check(self.song_enabled and getattr(peer,"song_enabled",False) and
              "song.full.v1" in peer.negotiated,"negotiated song scope required")
        self.ensure_idle_reservations()
        dest=private(export)
        check(read(self.root,"destination.json")=={"root":str(dest.path),"identity":list(dest.identity)}
              and dest.identity[0]==self.install.identity[0],"existing destination")
        files=list(self.selections.path.iterdir())
        names={p.name for p in files}
        check(len(names) in (8,16) and all(p.suffix in (".json",".registered") and uuid4_value(p.stem) for p in files)
              and {p.stem for p in files if p.suffix==".json"}=={p.stem for p in files if p.suffix==".registered"},
              "existing selection reconciliation required")
        check(len(sources)==4 and tuple(s[1] for s in sources)==("video","video","audio","audio")
              and sum(s[3] for s in sources)<=self.original_budget,"song selection budget")
        old=[read(self.selections,p.name) for p in files if p.suffix==".json"]
        paths={Path(x["root"])/x["filename"] for x in old}
        selected=[Path(x[0]) for x in sources]
        check(len(set(selected))==4,"distinct source paths")
        overlap=set(selected)&paths
        if overlap:
            check(len(overlap)==4,"mixed historical/new selection denied")
            return self.reopen_originals(sources,export)
        check(len(names)==8,"first song catalogue quota exhausted")
        # Validate all four exact bytes and directory identities before the first
        # append. State.selection/register repeat the mandatory identity check.
        for path,kind,digest,size in sources:
            root=Root(Path(path).parent)
            limit=min(self.original_budget,2**32+7) if kind=="audio" else self.original_budget
            with root.open() as fd,regular(fd,locator(Path(path).name)) as stream:
                check(hash_stream(stream,limit=limit)==(digest,size),"song source changed")
        rows=[]
        for path,kind,digest,size in sources:
            sel=str(uuid4())
            local=self.selection(sel,Path(path),kind,True)
            check((local["sha256"],local["size_bytes"])==(digest,size),"song selection changed")
            reg=self.register(peer,sel)
            check(exact_dict(reg,{"representation_id","revision","sha256","size_bytes","kind","role","location_id"})
                  and reg["revision"]==1 and reg["role"]=="original" and
                  (reg["sha256"],reg["size_bytes"],reg["kind"])==(digest,size,kind),"song registration changed")
            rows.append({k:reg[k] for k in ("kind","representation_id","revision","sha256","size_bytes")})
        return rows

    def restore_master(self,peer,body):
        # A saved frame revision may refer to a retained master older than
        # latest MIX. Select ONLY its exact representation, not a basename,
        # source hash, or most recent mix.
        from client import exact_dict
        check(exact_dict(body,{"scope","representation_id"}) and body["scope"]==self.scope and
              uuid4_value(body["representation_id"]),"restore master identity")
        row=read(self.derived,body["representation_id"]+".json")
        b=binding(row["binding"],profile=row["plan"]["profile"])
        check(b["representation_id"]==body["representation_id"],"retained representation changed")
        return self.restore_mix(peer,{"scope":self.scope,"mix_revision_id":b["mix_revision_id"],
                                      "mix_plan_sha256":b["mix_plan_sha256"],"binding":b})

    def restore_mix(self,peer,choice):
        from mix_session import mix_choice,exact_receipt
        from client import exact_dict
        check(exact_dict(choice,{"scope","mix_revision_id","mix_plan_sha256","binding"}),"restore mix correlation")
        check(isinstance(choice["binding"],dict) and uuid4_value(choice["binding"].get("representation_id")),"restore binding identity")
        row=read(self.derived,choice["binding"]["representation_id"]+".json")
        b=binding(choice["binding"],profile=row["plan"]["profile"])
        check(choice["scope"]==self.scope and b["mix_revision_id"]==choice["mix_revision_id"]
              and b["mix_plan_sha256"]==choice["mix_plan_sha256"],"restore mix binding")
        root=self.mix_root(row["ref"]["id"]);rec=self.mix_record(root)
        verified=read(root,"verified.json")
        check(exact_receipt(rec,verified,row["receipt"])==b and read(root,"receipt.json")==row["receipt"] and
              read(self.reservations,rec["ref"]["id"]+".released")=={"reason":"published"},"retained receipt")
        peer.hello()
        check(peer.read_mix_binding(b["mix_revision_id"])=={"scope":self.scope,"binding":b,"manifest":row["manifest"]},
              "retained master authority")
        source={**{k:b[k] for k in ("representation_id","sha256","size_bytes")},"kind":"audio",
                "role":"derived-master","revision":1,"mix_binding":b,
                "catalog_location_ids":[row["receipt"]["location"]["id"]]}
        self.registry([source])
        return choice

    def ensure_idle_reservations(self):
        ensure_idle_reservations(self.install)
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
        validate_mix_envelope(env,scope,record["request_id"],song_enabled=getattr(self,"song_enabled",False),
                              original_budget=getattr(self,"original_budget",SONG_DEFAULT_BUDGET))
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
            check(hash_stream(inp,limit=exact["envelope"]["max_candidate_bytes"])==
                  (manifest["master"]["sha256"],manifest["master"]["size_bytes"]),"MIX bytes changed")
        return worker
    def retain_master(self,record,receipt,authority):
        """Under installation lock after receipt and independent mTLS read."""
        env=record["envelope"];plan=env["snapshot"];b=binding(receipt["binding"],profile=plan["profile"])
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
