"""Bounded local preview of an explicitly consented saved-recipe proposal.
No Job/Task/Attempt, no export authority, no remote media, no local path on wire.
Existing authenticated H4.1 Rpc/HTTP transport is reused by the experiment.
"""
import base64
import hashlib
import io
import secrets
import time
import wave
from client import check,uuid4_value,sha_value,FRAME_CAPABILITY
from local import frame_snapshot,frame_sources,hash_stream,regular
from lifecycle import installation_lock
from montara_core.domain.execution import snapshot_digest

CORRELATION={"scope","recipe_revision_id","snapshot_sha256"}
MAX_SOURCE=8*1024**2
MAX_TOTAL=16*1024**2
CHUNK=32*1024
TTL=90
CHECK_INTERVAL=5

class PreviewSession:
    """Local-only bytes, single active view, bounded authorization lease.
    peer MUST be the ordinary (non-frame-advertising) mTLS client; preview
    cannot establish readiness for export. The browser proposal is not a
    Core-attested snapshot at this boundary; local consent is indispensable.
    """
    def __init__(self,state,peer,consented,*,clock=time.monotonic):
        check(peer.expected_scope==state.scope and peer.frame_enabled is False,
              "preview peer must not announce export frame")
        self.state,self.peer,self.consented=state,peer,tuple(dict(x) for x in consented)
        self.clock=clock
        self.integrated=getattr(peer,"mix_enabled",False) is True
        self.last_authorized=None
        self._active=None
        self._last_closed=None
    @property
    def closed(self):
        if self._active is not None and self.clock()>=self._active["deadline"]:
            self.close()
        return self._active is None
    def _hello(self):
        response=self.peer.hello()
        check(response["scope"]==self.state.scope and FRAME_CAPABILITY not in self.peer.negotiated,
              "preview scope no longer active")
    def authority(self,request):
        out=self.peer.read_preview(request["recipe_revision_id"],request["snapshot_sha256"])
        check(out["snapshot"]==request["snapshot"] and out["scope"]==self.state.scope,
              "preview not the saved Core revision")
        return out

    def open(self,request,*,consent):
        check(consent is True and self.closed,"explicit local preview consent required")
        self.last_authorized=None
        check(type(request) is dict and set(request)==CORRELATION|{"snapshot"} and
              request["scope"]==self.state.scope and uuid4_value(request["recipe_revision_id"]) and
              sha_value(request["snapshot_sha256"]),"preview scope or identity")
        snap=request["snapshot"];frames=frame_snapshot(snap)
        check((snap["recipe_revision_id"],snapshot_digest(snap))==
              (request["recipe_revision_id"],request["snapshot_sha256"]),"preview snapshot changed")
        choices={m["representation_id"]:m for m in self.consented}
        check(len(choices)==len(self.consented),"duplicate consented media")
        context=tuple(self.state.scope[k] for k in ("environment","owner","project","device"))
        with installation_lock(self.state.install):
            self._hello()
            authority=None
            if self.integrated:
                authority=self.authority(request)
                sources=authority["sources"]
                for source in sources:
                    if source["role"]=="original":
                        rep=source["representation_id"]
                        check(rep in choices and all(source[k]==choices[rep][k] for k in
                              ("representation_id","revision","sha256","size_bytes","kind")),"preview original not consented")
            else:
                sources=[]
                for item in snap["inputs"]:
                    rep=item["representation_id"]
                    check(rep in choices,"preview source not consented")
                    sources.append({**choices[rep],"role":"original"})
            frame_sources(snap,sources)
            check(all(s["size_bytes"]<=MAX_SOURCE for s in sources) and
                  sum(s["size_bytes"] for s in sources)<=MAX_TOTAL,"preview bounded fixture limit")
            registry=self.state.registry(sources)
            blobs={};meta=[]
            for source in sources:
                binding=registry.bindings[registry.key(context,source)]
                out=io.BytesIO()
                with binding.root.open() as fd,regular(fd,binding.filename) as stream:
                    check(hash_stream(stream,limit=MAX_SOURCE,target=out)==
                          (source["sha256"],source["size_bytes"]),"preview source changed")
                raw=out.getvalue();rep=source["representation_id"]
                if source["kind"]=="audio":
                    if source["role"]=="derived-master":
                        # Preserve native PCM24 or FLOAT bytes. Registry already
                        # verified the authorized manifest; no conversion for preview.
                        from montara_core.adapters.pcm_wav import pcm_master_info
                        info=pcm_master_info(binding.root.path/binding.filename)
                        check(info["codec"] in ("pcm_s24le","pcm_f32le") and info["sample_rate"]==48000 and
                              info["channels"]==2 and info["frames"]>=frames*1600,
                              "derived preview PCM coverage")
                    else:
                        with wave.open(io.BytesIO(raw),"rb") as wav:
                            rate=wav.getframerate()
                            required=(frames*rate+29)//30
                            check(rate>0 and wav.getnchannels() in (1,2) and
                                  wav.getcomptype()=="NONE" and wav.getnframes()>=required and
                                  len(wav.readframes(required))==required*wav.getnchannels()*wav.getsampwidth(),
                                  "preview master coverage")
                    mime="audio/wav"
                else:
                    # Browser must separately prove actual decode readiness and
                    # coverage; this is not the HQ PTS/frame oracle.
                    check(binding.filename.lower().endswith((".mp4",".mov")),"preview camera format")
                    mime="video/mp4" if binding.filename.lower().endswith(".mp4") else "video/quicktime"
                blobs[rep]=raw
                meta.append({**{k:source[k] for k in ("representation_id","sha256","size_bytes","kind")},"mime":mime})
            if self.integrated:
                check(self.authority(request)==authority,"preview authority changed")
            else:self._hello()
        now=self.clock()
        self._active={"id":secrets.token_hex(32),"deadline":now+TTL,"checked":now,
                      "blobs":blobs,"offsets":{rep:0 for rep in blobs},
                      "authority":authority,"request":request}
        self.last_authorized=None
        return {"session":self._active["id"],"remaining_ms":TTL*1000,"sources":meta,"frames":frames}
    def _current(self,body,*,check_peer=False):
        check(not self.closed and body["session"]==self._active["id"],"preview session expired")
        a=self._active
        try:
            if check_peer or self.clock()-a["checked"]>=CHECK_INTERVAL:
                if self.integrated:
                    check(self.authority(a["request"])==a["authority"],"preview authority revoked or changed")
                else:self._hello()
                a["checked"]=self.clock()
            check(self.clock()<a["deadline"],"preview deadline")
        except Exception:
            self.close()
            raise
        return a
    def chunk(self,body):
        check(type(body) is dict and set(body)=={"session","representation_id","offset"},"preview chunk fields")
        a=self._current(body)
        rep=body["representation_id"];offset=body["offset"]
        check(rep in a["blobs"] and type(offset) is int and offset==a["offsets"][rep] and
              offset<len(a["blobs"][rep]),"preview chunk identity or replay")
        data=a["blobs"][rep][offset:offset+CHUNK]
        a["offsets"][rep]+=len(data)
        return {"session":a["id"],"representation_id":rep,"offset":offset,
                "bytes_b64":base64.b64encode(data).decode("ascii"),
                "done":a["offsets"][rep]==len(a["blobs"][rep])}
    def check_live(self,body):
        check(type(body) is dict and set(body)=={"session"},"preview check fields")
        a=self._current(body,check_peer=True)
        return {"session":a["id"],"remaining_ms":max(0,int((a["deadline"]-self.clock())*1000))}
    def close(self,*,preserve_authority=False):
        # Drop all local-only copies. No durable media or remote mutation.
        if self._active is not None:
            self._last_closed=self._active["id"]
        self._active=None
        if not preserve_authority:
            self.last_authorized=None
    def dispatch(self,kind,body):
        # Called ONLY by the existing authenticated loopback Rpc; owner page
        # never receives these return values, only correlation/status.
        try:
            if kind=="preview-open":
                check(type(body) is dict and set(body)=={"request","consent"},"preview open fields")
                return "preview-opened",self.open(body["request"],consent=body["consent"])
            if kind=="preview-read":
                return "preview-bytes",self.chunk(body)
            if kind=="preview-check":
                return "preview-live",self.check_live(body)
            if kind=="preview-close":
                check(type(body) is dict and (set(body)=={"session"} or
                      set(body)=={"session","qualify"} and type(body["qualify"]) is bool),"preview close fields")
                typed="qualify" in body
                qualified=False
                if self.closed:
                    check(body["session"]==self._last_closed and self._last_closed is not None,"preview close identity")
                    if typed:
                        self.last_authorized=None
                else:
                    check(body["session"]==self._active["id"],"preview close identity")
                    a=self._active
                    # Only an explicit, live, completely transferred exact view
                    # may authorize export. Check the deadline after authority I/O too.
                    if body.get("qualify",True) and self.integrated and all(a["offsets"][k]==len(v) for k,v in a["blobs"].items()):
                        check(self.authority(a["request"])==a["authority"],"preview close authority")
                        if self.clock()<a["deadline"]:
                            self.last_authorized=a["authority"]
                            qualified=True
                    self.close(preserve_authority=qualified)
                return "preview-closed",({"outcome":"qualified" if qualified else "unqualified"} if typed else {})
            raise ValueError("preview operation unavailable")
        except Exception:
            self.close()
            raise

def preview_handler(base):
    """Reuse exact Host/Origin/HMAC/sequence/no-CORS handler.
    Only the local page CSP needs blob playback. No new GET or media endpoint.
    """
    class Handler(base):
        def send_header(self,keyword,value):
            if keyword.lower()=="content-security-policy":
                check("default-src 'none'" in value and "connect-src 'self'" in value and
                      "frame-ancestors 'none'" in value and "media-src" not in value,
                      "unexpected base CSP")
                value+="; media-src blob:"
            super().send_header(keyword,value)
    return Handler
