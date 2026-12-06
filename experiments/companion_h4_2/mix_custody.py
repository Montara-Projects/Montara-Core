"""MIX laboratory custody; no Core MIX grant, no remote invocation or publication.

Use Eugenia's exact verifier. The future Core-derived binding is mandatory;
a local candidate is NOT an original, receipt, or authorized representation.
"""
import json
from pathlib import Path
from client import check
from local import Root,regular,exclusive,hash_stream,sync_dir
from lifecycle import installation_lock,private,read,write
from mix_pcm import validate_plan,verify_master,verify_bound_master

def stage_stems(state,request,consented,root,*,local_consent,lab_only=False):
    """Only explicit synthetic lab scratch; product requires Core MIX grant,
    shared attempt/reservation and the admitted supervised worker first."""
    check(lab_only is True and local_consent is True,"MIX not authorized")
    check(type(request) is dict and set(request)=={"scope","plan","mix_plan_sha256"} and
          request["scope"]==state.scope,"MIX scope")
    plan=request["plan"];digest=request["mix_plan_sha256"]
    validate_plan(plan,digest)
    choices={m["representation_id"]:m for m in consented}
    check(len(choices)==len(consented),"duplicate MIX consent")
    sources=[]
    for track in plan["tracks"]:
        rep=track["representation_id"]
        check(rep in choices,"MIX source not consented")
        source={**choices[rep],"role":"original"}
        check(source["kind"]=="audio" and
              (source["sha256"],source["size_bytes"])==(track["sha256"],track["size_bytes"]) and
              source["size_bytes"]<=32*1024**2,"MIX source identity")
        sources.append(source)
    scratch=private(root)
    check(scratch.identity[0]==state.install.identity[0],"MIX scratch volume")
    context=tuple(state.scope[k] for k in ("environment","owner","project","device"))
    with installation_lock(state.install):
        check(not any(scratch.path.iterdir()),"MIX scratch not exclusive")
        registry=state.registry(sources)
        # Intent before copying; a partial scratch is preserved, never reused.
        write(scratch,"mix-intent.json",{"scope":state.scope,"plan":plan,"mix_plan_sha256":digest,"sources":sources})
        paths={}
        with scratch.open() as dst:
            for source in sources:
                rep=source["representation_id"]
                binding=registry.bindings[registry.key(context,source)]
                name=rep+".wav"
                check(binding.filename.lower().endswith(".wav"),"MIX PCM source required")
                with binding.root.open() as src,regular(src,binding.filename) as inp,exclusive(dst,name) as out:
                    check(hash_stream(inp,limit=source["size_bytes"],target=out)==
                          (source["sha256"],source["size_bytes"]),"MIX staged source changed")
                    out.flush()
                    import os
                    os.fsync(out.fileno())
                paths[rep]=scratch.path/name
            sync_dir(dst)
    return paths

def candidate(state,scratch,worker_root,*,local_consent):
    """Verify a returned local-only worker artifact, without new DSP."""
    check(local_consent is True,"MIX candidate consent")
    source_root=private(scratch);root=private(worker_root)
    check(source_root.identity[0]==root.identity[0]==state.install.identity[0],"MIX candidate volume")
    with installation_lock(state.install):
        intent=read(source_root,"mix-intent.json")
        check(intent["scope"]==state.scope,"MIX intent scope")
        manifest=read(root,"master-manifest.json")
        with root.open() as fd,regular(fd,"master.wav") as inp:
            check(hash_stream(inp,limit=32*1024**2)==
                  (manifest["master"]["sha256"],manifest["master"]["size_bytes"]),"MIX master identity")
        check(verify_master(root.path/"master.wav",manifest,intent["plan"],intent["mix_plan_sha256"])==
              manifest["master"]["sha256"],"MIX master verification")
        record={"scope":state.scope,"mix_revision_id":intent["plan"]["mix_revision_id"],
                "mix_plan_sha256":intent["mix_plan_sha256"],"master":manifest["master"],
                "manifest":manifest,"status":"pending_core_derived_binding","worker_identity":list(root.identity)}
        write(source_root,"mix-candidate.json",record)
    return {k:record[k] for k in ("scope","mix_revision_id","mix_plan_sha256","master","status")}

def verify_consumer_binding(state,scratch,worker_root,snapshot,binding,*,authorized_scope,local_consent):
    """Pure trusted-consumer boundary for the future derived-MIX contract.

    Caller must independently obtain Core's authorized immutable binding.
    This module has NO endpoint that obtains it and cannot publish/register.
    """
    check(local_consent is True and authorized_scope==state.scope,"MIX binding scope")
    source_root=private(scratch);root=private(worker_root)
    with installation_lock(state.install):
        intent=read(source_root,"mix-intent.json")
        record=read(source_root,"mix-candidate.json")
        check(intent["scope"]==record["scope"]==state.scope and
              list(root.identity)==record["worker_identity"],"MIX candidate context")
        master=snapshot["master_representation_id"]
        expected=[x for x in snapshot["inputs"] if x["representation_id"]==master]
        check(len(expected)==1 and
              expected[0]=={k:binding[k] for k in ("representation_id","sha256","size_bytes")} and
              binding["representation_id"]==master and binding["mix_revision_id"]==record["mix_revision_id"] and
              binding["mix_plan_sha256"]==record["mix_plan_sha256"],"MIX snapshot master mismatch")
        with root.open() as fd,regular(fd,"master.wav") as inp:
            check(hash_stream(inp,limit=32*1024**2)==
                  (binding["sha256"],binding["size_bytes"]),"MIX master changed")
        check(verify_bound_master(root.path/"master.wav",record["manifest"],intent["plan"],
                                  intent["mix_plan_sha256"],binding)==binding["sha256"],"MIX binding mismatch")
    return root.path/"master.wav"
