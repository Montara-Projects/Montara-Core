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

class SongPreviewSession(PreviewSession):
    """Opt-in song view. Preparation and media reads never own the RPC lock.
    Only the existing consented saved-revision path can instantiate this.
    """
    def __init__(self,state,peer,consented,*,cutoff,clock=time.monotonic):
        super().__init__(state,peer,consented,clock=clock)
        check(getattr(state,"song_enabled",False) and getattr(peer,"song_enabled",False)
              and self.integrated and callable(cutoff),"explicit song preview")
        self.cutoff=cutoff
        self.job=None

    @property
    def closed(self):
        return self.job is None

    def _allowed(self,job):
        return not job["stop"].is_set() and not self.cutoff() and self.clock()<job["deadline"]

    def open(self,request,*,consent):
        import threading
        from local import frame_snapshot
        check(consent is True and self.closed and not self.cutoff() and
              type(request) is dict and set(request)==CORRELATION|{"snapshot"} and
              request["scope"]==self.state.scope and uuid4_value(request["recipe_revision_id"]) and
              sha_value(request["snapshot_sha256"]),"song preview consent or scope")
        snap=request["snapshot"]
        frames=frame_snapshot(snap,full_song=True,original_budget=self.state.original_budget)
        check((snap["recipe_revision_id"],snapshot_digest(snap))==
              (request["recipe_revision_id"],request["snapshot_sha256"]),"song snapshot changed")
        duration=frames/30
        remaining=self.peer.close_at-time.time()-5
        # A phase watchdog is not authorization. Session must cover preparation
        # and a complete play-through, otherwise do not allocate scratch.
        prep=(4*frames+29)//30+300
        check(remaining>prep+duration+120,"song preview session horizon")
        self.last_authorized=None
        job={"id":secrets.token_hex(32),"request":request,"frames":frames,
             "deadline":self.clock()+min(remaining,prep+duration+300),
             "prepare_until":self.clock()+prep,"stop":threading.Event(),"done":threading.Event(),
             "status":"preparing","view":None,"handles":None,"scratch":None,"ready":False}
        self.job=job
        job["thread"]=threading.Thread(target=self._prepare_song,args=(job,),name="local-song-preview",daemon=True)
        job["thread"].start()
        return {"session":job["id"],"remaining_ms":int(prep*1000)}

    def _prepare_song(self,job):
        from contextlib import ExitStack
        import os,shutil
        from uuid import uuid4
        from local import exclusive,mkdir_at,sync_dir,frame_sources,derived_binding
        from lifecycle import private,write,FREE_FLOOR
        from song_range import RangeView,copy_verified
        handles=ExitStack()
        job["handles"]=handles
        try:
            request=job["request"];snap=request["snapshot"]
            with installation_lock(self.state.install):
                self.state.ensure_idle_reservations()
                check(not any(self.state.root.path.glob("preview-*")),"previous preview custody requires reconciliation")
                self._hello()
                authority=self.authority(request)
                sources=authority["sources"]
                master=next(s for s in sources if s["role"]=="derived-master")
                b=derived_binding(master)
                bound=self.peer.read_mix_binding(b["mix_revision_id"])
                check(bound["binding"]==b and bound["manifest"]["profile"]=="mix-pcm-song-v1",
                      "song master profile")
                frame_sources(snap,sources,full_song=True,original_budget=self.state.original_budget)
                choices={m["representation_id"]:m for m in self.consented}
                check(len(choices)==len(self.consented),"song consent ambiguity")
                for source in sources:
                    if source["role"]=="original":
                        rep=source["representation_id"]
                        check(rep in choices and all(source[k]==choices[rep][k] for k in
                              ("representation_id","revision","sha256","size_bytes","kind")),"song original not consented")
                total=sum(s["size_bytes"] for s in sources)
                check(shutil.disk_usage(self.state.root.path).free>=total+FREE_FLOOR,"preview disk budget")
                registry=self.state.registry(sources,still_allowed=lambda:self._allowed(job) and self.clock()<job["prepare_until"])
                context=tuple(self.state.scope[k] for k in ("environment","owner","project","device"))
                label="preview-"+uuid4().hex
                with self.state.root.open() as fd:
                    mkdir_at(fd,label);sync_dir(fd)
                scratch=private(self.state.root.path/label)
                job["scratch"]=scratch
                write(scratch,"intent.json",{"scope":self.state.scope,"recipe_revision_id":request["recipe_revision_id"],
                      "snapshot_sha256":request["snapshot_sha256"],"sources":sources,"bytes":total})
                view=RangeView(deadline=job["deadline"],clock=self.clock,still_live=lambda:self._allowed(job))
                checked=[self.clock()]
                def allowed():
                    if not self._allowed(job) or self.clock()>=job["prepare_until"] or shutil.disk_usage(scratch.path).free<FREE_FLOOR:
                        return False
                    if self.clock()-checked[0]>=CHECK_INTERVAL:
                        check(self.authority(request)==authority,"song preview authority changed")
                        checked[0]=self.clock()
                    return self._allowed(job)
                meta=[];names=[]
                for source in sources:
                    check(allowed(),"song preview preparation stopped")
                    binding=registry.bindings[registry.key(context,source)]
                    rep=source["representation_id"]
                    suffix=binding.filename.lower().rsplit(".",1)[-1]
                    check(suffix in ("mp4","mov","wav"),"song media format")
                    mime={"mp4":"video/mp4","mov":"video/quicktime","wav":"audio/wav"}[suffix]
                    filename=rep+"."+suffix
                    with binding.root.open() as fd,regular(fd,binding.filename) as inp,scratch.open() as dst,exclusive(dst,filename) as out:
                        copy_verified(inp,out,size=source["size_bytes"],digest=source["sha256"],still_allowed=allowed)
                    with scratch.open() as fd:sync_dir(fd)
                    # Hold the exact verified native handle for the entire view.
                    fd=handles.enter_context(scratch.open())
                    stream=handles.enter_context(regular(fd,filename))
                    url=view.add_verified(rep,mime,stream,size=source["size_bytes"],digest=source["sha256"],still_allowed=allowed)
                    if source["role"]=="derived-master":
                        from montara_core.adapters.pcm_wav import pcm_master_info
                        info=pcm_master_info(scratch.path/filename)
                        check(info["codec"] in ("pcm_s24le","pcm_f32le") and info["sample_rate"]==48000 and
                              info["channels"]==2 and info["frames"]==job["frames"]*1600,"song master coverage")
                    names.append(filename)
                    meta.append({**{k:source[k] for k in ("representation_id","sha256","size_bytes","kind")},"mime":mime,"url":url})
                check(allowed() and self.authority(request)==authority,"song preview final authority")
                check(self._allowed(job),"song preview stopped before publication")
                view.authorize_ready()
                job.update(view=view,authority=authority,meta=meta,names=names,status="ready")
        except Exception:
            job["status"]="failed"
            if job["view"] is not None:job["view"].close(timeout=0)
            handles.close()
        finally:
            job["done"].set()

    def check_live(self,body):
        job=self.job
        check(job is not None and type(body) is dict and set(body) in ({"session"},{"session","ready"})
              and body["session"]==job["id"] and self._allowed(job),"song preview identity")
        if not job["done"].is_set():
            check("ready" not in body and self.clock()<job["prepare_until"],"song preparation deadline")
            return "preview-preparing",{"session":job["id"],"remaining_ms":max(1,int((job["prepare_until"]-self.clock())*1000))}
        check(job["status"]=="ready" and self.authority(job["request"])==job["authority"],"song preview unavailable")
        job["view"].refresh()
        if "ready" in body:
            check(body["ready"] is True and not job["ready"],"song decode readiness")
            job["ready"]=True
        remaining=max(1,int((job["deadline"]-self.clock())*1000))
        if not job.get("reported"):
            check("ready" not in body,"song readiness before response")
            job["reported"]=True
            return "preview-opened",{"session":job["id"],"remaining_ms":remaining,
                                    "sources":job["meta"],"frames":job["frames"],"transport":"range-v1"}
        return "preview-live",{"session":job["id"],"remaining_ms":remaining}

    def media_view(self):
        job=self.job
        return job["view"] if job is not None and job["status"]=="ready" and self._allowed(job) else None

    def close(self,*,preserve_authority=False):
        from local import unlink_at,sync_dir
        job=self.job
        if not preserve_authority:self.last_authorized=None
        if job is None:return
        job["stop"].set()
        check(not job.get("closing"),"song preview close already attempted; preserve")
        job["closing"]=True
        view=job["view"]
        if view is not None:view.close(timeout=0)
        check(job["done"].wait(9),"song preview preparation drain uncertain")
        view=job["view"]
        check(view is None or view.close(timeout=9),"song preview reader drain uncertain")
        if job["scratch"] is None and job["status"]=="failed":
            job["handles"].close();self._last_closed=job["id"];self.job=None;return
        check(job["status"]=="ready","song preparation stopped; preserve scratch")
        job["handles"].close()
        # Delete only this completed view's private verified copies; do not
        # traverse arbitrary trees, remove originals or clear uncertain state.
        scratch=job["scratch"]
        names=set(job["names"])|{"intent.json"}
        with installation_lock(self.state.install),scratch.open() as fd:
            check({p.name for p in scratch.path.iterdir()}==names,"preview scratch inventory changed")
            for name in sorted(names):unlink_at(fd,name)
            sync_dir(fd)
        scratch.path.rmdir()
        self._last_closed=job["id"];self.job=None

    def dispatch(self,kind,body):
        try:
            if kind=="preview-open":
                check(type(body) is dict and set(body)=={"request","consent"},"song preview open fields")
                return "preview-preparing",self.open(body["request"],consent=body["consent"])
            if kind=="preview-check":return self.check_live(body)
            if kind=="preview-close":
                check(type(body) is dict and set(body)=={"session","qualify"} and type(body["qualify"]) is bool,
                      "song close fields")
                job=self.job
                check(job is not None and body["session"]==job["id"],"song close identity")
                qualified=(body["qualify"] and job["ready"] and self._allowed(job) and
                           job["view"] is not None and self.authority(job["request"])==job["authority"])
                authority=job["authority"] if qualified else None
                self.close()
                if qualified and not self.cutoff() and self.clock()<job["deadline"] and self.authority(job["request"])==authority:self.last_authorized=authority
                return "preview-closed",{"outcome":"qualified" if self.last_authorized is not None else "unqualified"}
            raise ValueError("song preview operation unavailable")
        except Exception:
            self.last_authorized=None
            try:self.close()
            except Exception:pass # uncertain scratch remains fenced
            raise


def preview_handler(base,*,view_provider=None):
    """Reuse exact Host/Origin/HMAC/sequence/no-CORS handler.
    Only the local page CSP needs blob playback. No new GET or media endpoint.
    """
    class Handler(base):
        def send_header(self,keyword,value):
            if keyword.lower()=="content-security-policy":
                check("default-src 'none'" in value and "connect-src 'self'" in value and
                      "frame-ancestors 'none'" in value and "media-src" not in value,
                      "unexpected base CSP")
                value+="; media-src "+("'self' blob:" if view_provider is not None else "blob:")
            super().send_header(keyword,value)
        def do_POST(self):
            if view_provider is None:return super().do_POST()
            # RPC is always serialized, independent of bounded media readers.
            if not self.server.control_lock.acquire(blocking=False):
                self.output(409,b"Unavailable");return
            try:return super().do_POST()
            finally:self.server.control_lock.release()
        def do_GET(self):
            if view_provider is None or not self.path.startswith("/preview-media/"):
                return super().do_GET()
            from song_range import media_request,RangeDenied,RangeUnsatisfiable
            if not self.local():
                self.output(403,b"Unavailable");return
            try:
                token,header=media_request(self.headers,self.server.server_port,self.path)
                view=view_provider()
                if view is None:raise RangeDenied("preview unavailable")
                reader=view.acquire(token,header)
            except RangeUnsatisfiable as exc:
                self.send_response(416);self.send_header("Content-Range","bytes */"+str(exc.size))
                self.send_header("Content-Length","0");self.send_header("Cache-Control","no-store")
                self.end_headers();return
            except (ValueError,OSError):
                self.output(403,b"Unavailable");return
            with reader:
                try:
                    self.send_response(reader.status)
                    self.send_header("Content-Type",reader.item.mime)
                    self.send_header("Content-Length",str(reader.end-reader.start))
                    self.send_header("Accept-Ranges","bytes")
                    self.send_header("Cross-Origin-Resource-Policy","same-origin")
                    if reader.status==206:self.send_header("Content-Range",f"bytes {reader.start}-{reader.end-1}/{reader.item.size}")
                    self.send_header("Cache-Control","no-store")
                    self.send_header("Referrer-Policy","no-referrer")
                    self.send_header("X-Content-Type-Options","nosniff")
                    self.end_headers()
                    while data:=reader.read():self.wfile.write(data)
                except (ValueError,OSError):
                    self.close_connection=True
    return Handler
