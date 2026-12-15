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
        """Under installation lock, precommit all four selection IDs.

        Individual register-original is idempotent on its exact selection ID.
        A lost ACK is reconciled with that ID, not a new one. Historic pairs
        and previous attempts remain untouched.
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
        check(len(sources)==4 and tuple(s[1] for s in sources)==("video","video","audio","audio")
              and all(type(s[3]) is int and s[3]>0 for s in sources)
              and sum(s[3] for s in sources)<=self.original_budget,"song selection budget")
        selected=[];paths=set();identities=set()
        from local import file_identity
        for path,kind,digest,size in sources:
            path=Path(path)
            check(path.is_absolute() and path.resolve(strict=True)==path and path not in paths,
                  "canonical distinct selected original")
            check(path.suffix.lower() in ({".mp4",".mov"} if kind=="video" else {".wav"}),"song source format")
            root=Root(path.parent)
            limit=min(self.original_budget,2**32-1) if kind=="audio" else self.original_budget
            with root.open() as fd,regular(fd,locator(path.name)) as stream:
                identity=tuple(file_identity(stream))
                check(identity not in identities and hash_stream(stream,limit=limit)==(digest,size),"song source changed")
                identities.add(identity)
            paths.add(path)
            selected.append({"root":str(root.path),"identity":list(root.identity),"filename":path.name,
                             "kind":kind,"sha256":digest,"size_bytes":size})
        files=list(self.selections.path.iterdir())
        check(all(p.suffix in (".json",".registered") and uuid4_value(p.stem) for p in files),
              "unexpected selection journals")
        present={p.stem for p in files if p.suffix==".json"}
        registered={p.stem for p in files if p.suffix==".registered"}
        check(registered<=present,"registration without selection journal")
        try:plan=read(self.root,"song-selection.json")
        except FileNotFoundError:
            check(len(present)==4 and present==registered,"historical selection reconciliation required")
            old=[read(self.selections,x+".json") for x in sorted(present)]
            check(not paths&{Path(x["root"])/x["filename"] for x in old},"historical/new selection overlap")
            plan={"schema":1,"scope":self.scope,"historical":sorted(present),
                  "selected":[{"selection_id":str(uuid4()),**row} for row in selected]}
            write(self.root,"song-selection.json",plan)
        check(exact_dict(plan,{"schema","scope","historical","selected"}) and plan["schema"]==1 and
              plan["scope"]==self.scope and type(plan["historical"]) is list and
              len(plan["historical"])==4 and len(set(plan["historical"]))==4 and
              all(uuid4_value(x) for x in plan["historical"]) and
              type(plan["selected"]) is list and len(plan["selected"])==4,"song selection plan")
        rows=plan["selected"]
        ids=[r.get("selection_id") for r in rows]
        history=set(plan["historical"])
        check(all(uuid4_value(x) for x in ids) and len(set(ids))==4 and not history&set(ids) and
              history<=registered and present<=history|set(ids) and
              [{k:v for k,v in row.items() if k!="selection_id"} for row in rows]==selected,
              "song selection plan changed")
        # Commit all local intents before issuing any new registration. A crash
        # during this phase reuses the already durable four IDs and exact rows.
        for row in rows:
            sel=row["selection_id"]
            if sel in present:
                check(read(self.selections,sel+".json")==row,"selection intent changed")
            else:
                local=self.selection(sel,Path(row["root"])/row["filename"],row["kind"],True)
                check(local==row,"song selection changed")
        results=[]
        for row in rows:
            sel=row["selection_id"]
            if sel in registered:reg=read(self.selections,sel+".registered")
            else:reg=self.register(peer,sel)
            check(exact_dict(reg,{"representation_id","revision","sha256","size_bytes","kind","role","location_id"})
                  and uuid4_value(reg["representation_id"]) and uuid4_value(reg["location_id"]) and
                  reg["revision"]==1 and reg["role"]=="original" and
                  all(reg[k]==row[k] for k in ("sha256","size_bytes","kind")),"song registration changed")
            results.append(reg)
        check(len({x["representation_id"] for x in results})==4 and
              len({x["location_id"] for x in results})==4,"duplicate song binding")
        self.registry(results)
        return [{k:reg[k] for k in ("kind","representation_id","revision","sha256","size_bytes")} for reg in results]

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
    def registry(self,sources,*,still_allowed=None):
        originals=[s for s in sources if s["role"]=="original"]
        registry=super().registry(originals,still_allowed=still_allowed)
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
            check(still_allowed is None or still_allowed(),"derived verification stopped")
            worker=self._verify_master(root,row,row["manifest"])
            check(verify_bound_master(worker.path/"master.wav",row["manifest"],row["plan"],b["mix_plan_sha256"],b)==b["sha256"],
                  "MIX master identity changed")
            check(still_allowed is None or still_allowed(),"derived verification stopped")
            registry.register_derived(context,source,worker.path,"master.wav")
        return registry
