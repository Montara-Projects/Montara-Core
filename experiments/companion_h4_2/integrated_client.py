"""H4.2 negotiated MIX/derived-frame transport; existing mTLS and grants.
Separate explicit experimental subclass keeps H3/H4.1 callers unchanged.
"""
import time
from client import (LifecycleClient,TLSMetadataTransport,ALL_CAPS,EXPORT_CAPS,LIFECYCLE,
    FRAME_CAPABILITY,check,exact_dict,validated_ref,bounded_key,uuid4_value,sha_value)
from local import frame_sources,derived_binding,SONG_CAPABILITY,SONG_DEFAULT_BUDGET,SONG_MASTER_BYTES,song_budget
from mix_pcm import validate_plan
from montara_core.domain.execution import snapshot_digest
from montara_core.domain.companion import envelope_digest

MIX_CAP="mix.pcm.v1"
MIX_PROFILE="mix-pcm-lab-v1"
SONG_MIX_PROFILE="mix-pcm-song-v1"
LIMIT=32*1024**2
BINDING_KEYS={"representation_id","mix_revision_id","mix_plan_sha256","sha256","size_bytes"}
def binding(value,*,profile=MIX_PROFILE):
    check(profile in (MIX_PROFILE,SONG_MIX_PROFILE),"known MIX profile")
    check(exact_dict(value,BINDING_KEYS) and uuid4_value(value["representation_id"]) and
          uuid4_value(value["mix_revision_id"]) and sha_value(value["mix_plan_sha256"]) and
          sha_value(value["sha256"]) and type(value["size_bytes"]) is int and
          0<value["size_bytes"]<=(SONG_MASTER_BYTES if profile==SONG_MIX_PROFILE else LIMIT),"invalid MIX binding")
    return value

def validate_mix_envelope(env,scope,request,*,song_enabled=False,original_budget=SONG_DEFAULT_BUDGET):
    profile=env.get("profile") if isinstance(env,dict) else None
    full_song=profile==SONG_MIX_PROFILE
    check(not full_song or song_enabled is True,"song capability not enabled")
    if full_song:song_budget(original_budget)
    check(exact_dict(env,{"schema","protocol","capability","profile","scope","request_id",
                         "snapshot","snapshot_sha256","sources","max_candidate_bytes"}) and
          type(env["schema"]) is int and env["schema"]==1 and type(env["protocol"]) is int and env["protocol"]==1 and
          env["capability"]==MIX_CAP and profile in (MIX_PROFILE,SONG_MIX_PROFILE) and env["scope"]==scope and
          scope["operation"]=="mix" and env["request_id"]==request and env["max_candidate_bytes"]==(SONG_MASTER_BYTES if full_song else LIMIT),
          "MIX envelope identity")
    plan=env["snapshot"];validate_plan(plan,env["snapshot_sha256"])
    check(plan["profile"]==profile,"MIX plan profile mismatch")
    check(uuid4_value(plan["mix_revision_id"]),"MIX revision")
    sources=env["sources"]
    check(type(sources) is list and len(sources)==2,"MIX source set")
    expected={t["representation_id"]:t for t in plan["tracks"]}
    seen=set()
    for s in sources:
        rid=s["representation_id"]
        check(rid in expected and rid not in seen and s["role"]=="original" and s["kind"]=="audio" and
              "mix_binding" not in s and type(s["revision"]) is int and s["revision"]>0 and
              (s["sha256"],s["size_bytes"])==(expected[rid]["sha256"],expected[rid]["size_bytes"]) and
              type(s["size_bytes"]) is int and 0<s["size_bytes"]<=(min(original_budget,2**32-1) if full_song else LIMIT),"MIX original identity")
        seen.add(rid)
    check(not full_song or sum(s["size_bytes"] for s in sources)<=original_budget,"MIX source budget")
    return env

class IntegratedClient(LifecycleClient):
    operations=LifecycleClient.operations|{"read-preview","read-mix-binding"}
    def __init__(self,*args,mix_enabled=False,close_at=None,song_enabled=False,original_budget=SONG_DEFAULT_BUDGET,**kwargs):
        check(type(song_enabled) is bool and (not song_enabled or mix_enabled is True),"explicit song mode")
        self.song_enabled=song_enabled
        self.original_budget=song_budget(original_budget)
        check(type(mix_enabled) is bool,"explicit MIX mode")
        check(close_at is None or (type(close_at) is int and close_at>time.time()),"invalid local deadline")
        self.close_at=close_at
        self.mono_until=None if close_at is None else time.monotonic()+close_at-time.time()
        self.mix_enabled=mix_enabled
        self._mix_running=None
        super().__init__(*args,**kwargs)
    def hello(self,capabilities=None,*,protocol_min=1,protocol_max=1):
        self.negotiated=frozenset()
        self._mix_running=None;self._running_manifest=None
        allowed=ALL_CAPS+(LIFECYCLE,)+((FRAME_CAPABILITY,) if self.frame_enabled else ())+((MIX_CAP,) if self.mix_enabled else ())+((SONG_CAPABILITY,) if self.song_enabled else ())
        if capabilities is None:capabilities=allowed
        check(protocol_min==protocol_max==1 and set(capabilities)==set(allowed),"explicit capability negotiation")
        result=self._exchange("hello",{"protocol_min":1,"protocol_max":1,
            "capabilities":list(capabilities),"issued_at":int(time.time())})
        check(exact_dict(result,{"protocol","capabilities","scope"}) and type(result["protocol"]) is int and
              result["protocol"]==1 and result["scope"]==self.expected_scope and
              type(result["capabilities"]) is list and set(result["capabilities"])==set(allowed),
              "required capability unavailable")
        self.negotiated=frozenset(result["capabilities"])
        return result
    def _exchange(self,operation,payload,**kwargs):
        check(self.close_at is None or (time.time()<self.close_at-5 and time.monotonic()<self.mono_until-5),"local window closed")
        if operation!="hello":
            check(LIFECYCLE in self.negotiated,"lifecycle not negotiated")
            # Core grants the new capabilities only with the full base
            # protocol on EVERY request, including receipt and read-only.
            caps=list(ALL_CAPS)+[LIFECYCLE]
            if operation in {"read-preview","read-mix-binding"}:
                check(self.mix_enabled,"MIX read not enabled")
                caps.append(MIX_CAP)
            elif operation=="register-original":
                # Four originals require explicit MIX negotiation on this
                # request; registration never advertises frame readiness.
                if self.mix_enabled:caps.append(MIX_CAP)
            else:
                if self.frame_enabled:caps.append(FRAME_CAPABILITY)
                if self.mix_enabled:caps.append(MIX_CAP)
            if self.song_enabled:caps.append(SONG_CAPABILITY)
            check(set(caps)<=self.negotiated,"operation capability not negotiated")
            payload={**payload,"protocol":1,"capabilities":caps,"issued_at":int(time.time())}
        return TLSMetadataTransport._exchange(self,operation,payload,**kwargs)
    def _assignment(self,value):
        check(exact_dict(value,{"ref","request_id","state","envelope"}))
        ref=validated_ref(value["ref"])
        env=value["envelope"]
        if value["state"]=="running" and isinstance(env,dict) and env.get("capability")==MIX_CAP:
            check(self.mix_enabled and MIX_CAP in self.negotiated and bounded_key(value["request_id"]),"MIX not negotiated")
            scope={**self.expected_scope,"job":ref["job_id"],"task":ref["task_id"],
                   "attempt":ref["id"],"generation":ref["generation"],"operation":"mix"}
            validate_mix_envelope(env,scope,value["request_id"],song_enabled=self.song_enabled and SONG_CAPABILITY in self.negotiated,
                                  original_budget=self.original_budget)
            identity=(ref,env)
            check(self._mix_running is None or self._mix_running==identity,"MIX assignment changed")
            self._mix_running=identity
            return value
        result=super()._assignment(value)
        if value["state"]!="running" and self._mix_running is not None and self._mix_running[0]==ref:
            self._mix_running=None
        if value["state"]=="running" and any(s["role"]=="derived-master" for s in env["sources"]):
            check(self.mix_enabled and MIX_CAP in self.negotiated,"derived MIX capability unavailable")
        return result
    def _validate_commit_manifest(self,manifest,ref):
        if self._mix_running is not None and self._mix_running[0]==ref:
            env=self._mix_running[1]
            check(self.mix_enabled and MIX_CAP in self.negotiated and
                  exact_dict(manifest,{"schema","profile","mix_revision_id","mix_plan_sha256","mixer_revision",
                                      "wrapper_revision","master","meter","applied_controls_sha256"}) and
                  manifest["mix_revision_id"]==env["snapshot"]["mix_revision_id"] and
                  manifest["mix_plan_sha256"]==env["snapshot_sha256"] and manifest["profile"]==env["profile"] and
                  type(manifest["master"]["size_bytes"]) is int and 0<manifest["master"]["size_bytes"]<=env["max_candidate_bytes"],"MIX manifest mismatch")
            return
        return super()._validate_commit_manifest(manifest,ref)
    def read_mix_binding(self,revision):
        check(uuid4_value(revision),"MIX revision")
        out=self._exchange("read-mix-binding",{"mix_revision_id":revision})
        check(exact_dict(out,{"scope","binding","manifest"}) and out["scope"]==self.expected_scope,
              "MIX binding scope")
        m=out["manifest"]
        profile=m.get("profile")
        check(profile!=SONG_MIX_PROFILE or self.song_enabled and SONG_CAPABILITY in self.negotiated,"song binding not negotiated")
        b=binding(out["binding"],profile=profile)
        check(b["mix_revision_id"]==revision and m["mix_revision_id"]==revision and
              m["mix_plan_sha256"]==b["mix_plan_sha256"] and
              (m["master"]["sha256"],m["master"]["size_bytes"])==(b["sha256"],b["size_bytes"]),
              "MIX binding identity")
        return out
    def read_preview(self,revision,digest):
        check(uuid4_value(revision) and sha_value(digest),"preview identity")
        out=self._exchange("read-preview",{"recipe_revision_id":revision})
        check(exact_dict(out,{"scope","snapshot","snapshot_sha256","sources"}) and
              out["scope"]==self.expected_scope and out["snapshot_sha256"]==digest and
              out["snapshot"]["recipe_revision_id"]==revision and snapshot_digest(out["snapshot"])==digest,
              "Core preview identity")
        masters=[s for s in out["sources"] if s["role"]=="derived-master"]
        check(len(masters)==1,"one authorized derived master required")
        b=derived_binding(masters[0])
        # Profile is derived from the exact authorized master, never the web snapshot.
        full_song=False
        if self.song_enabled:
            master=self.read_mix_binding(b["mix_revision_id"])
            check(master["binding"]==b,"preview master binding changed")
            full_song=master["manifest"]["profile"]==SONG_MIX_PROFILE
        frame_sources(out["snapshot"],out["sources"],full_song=full_song,original_budget=self.original_budget)
        return out
