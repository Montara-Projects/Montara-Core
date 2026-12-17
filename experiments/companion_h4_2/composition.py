"""Real H4.2 composition, after the accredited pairing ceremony.

Only an explicit synthetic Linux lab configuration. No new installer, no live
server, no credential issuance bypass, no media proxy or stub executor.
The operator/QA supplies an already constructed accredited Ceremony with
real profile.prepare/install/confirm/selected, and exact private paths/pins.
"""
import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import sys
import time
from urllib.parse import urlsplit
from uuid import uuid4

from client import check,FRAME_CAPABILITY,RemoteService,uuid4_value
from lifecycle import installation_lock,private,SHORT_LAYOUT
from local import regular,hash_stream,mkdir_at,sync_dir
from integrated_client import IntegratedClient,MIX_CAP
from integrated_state import IntegratedState
from mix_session import MixSession,MixWorker
from preview import PreviewSession,SongPreviewSession,preview_handler
from frame_session import FrameSession
from slice import FrameSlice

H41_BLOBS={"bridge.py":"816959e669cbc3eebf8649575d16999117e73334",
           "local.js":"09b3ae0ac2cb78797e7c97bf75b73bcf6ba73b28",
           "local.html":"d0ca264a99e65cfa8a4fa7c656bc21d78757c34b"}

def git_blob(data):return hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
def file_sha(path):
    with Path(path).open("rb") as stream:return hashlib.file_digest(stream,"sha256").hexdigest()
def pinned_bytes(path,blob):
    raw=Path(path).read_bytes()
    check(git_blob(raw)==blob,"donor blob changed")
    return raw

def accepted_bridge(folder):
    path=Path(folder)/"bridge.py"
    pinned_bytes(path,H41_BLOBS["bridge.py"])
    spec=importlib.util.spec_from_file_location("h41_accepted_bridge",path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module

from local_page import local_assets

class FrameAdapter:
    """Admission is exact imported module bytes, pinned donors and tools,
    not a stub callback or merely the presence of the schema2 model.
    """
    def __init__(self,renderer,engine,ffmpeg,ffprobe,*,module_blobs,tool_sha256,native_platform=None):
        from montara_core.adapters import zucker_engine,frame_export,pcm_wav
        self.modules={"zucker_engine":zucker_engine,"frame_export":frame_export,"pcm_wav":pcm_wav}
        check(set(module_blobs)==set(self.modules),"exact frame-adapter-v1 profile required")
        self.blobs=dict(module_blobs)
        check(set(tool_sha256)=={"ffmpeg","ffprobe"},"exact media tool profile")
        self.tool_sha256=dict(tool_sha256)
        self.renderer,self.engine,self.ffmpeg,self.ffprobe=map(Path,(renderer,engine,ffmpeg,ffprobe))
        check(native_platform is None or native_platform==sys.platform and native_platform in ("win32","darwin"),
              "explicit native frame profile required")
        self.native_platform=native_platform
        self._native_preflight_done=False
        self.adapter=zucker_engine.ZuckerEngineAdapter(self.renderer,self.engine,enable_frame_recipes=True)
    def admit(self):
        from montara_core.domain.execution import RENDERER_REVISION,ENGINE_REVISION
        from montara_core.adapters.zucker_engine import _checked_checkout
        check((sys.platform=="linux" and self.native_platform is None or
               self.native_platform==sys.platform and sys.platform in ("win32","darwin")) and
              self.adapter.enable_frame_recipes is True,"explicit frame profile")
        for key,module in self.modules.items():pinned_bytes(Path(module.__file__).resolve(),self.blobs[key])
        _checked_checkout(self.renderer,RENDERER_REVISION);_checked_checkout(self.engine,ENGINE_REVISION)
        for name,path in (("ffmpeg",self.ffmpeg),("ffprobe",self.ffprobe)):
            check(path.is_absolute() and path.resolve(strict=True)==path and Path(shutil.which(name) or "").resolve()==path and
                  file_sha(path)==self.tool_sha256[name],
                  "frame tool resolution changed")
        if self.native_platform is not None and not self._native_preflight_done:
            self.adapter.preflight_native()
            self._native_preflight_done=True
        return FRAME_CAPABILITY
    def execute(self,spec,*,stop_requested,full_song=False):
        check(self.admit()==FRAME_CAPABILITY and not stop_requested(),"frame admission/authority")
        return self.adapter.execute(spec,stop_requested=stop_requested,**({"full_song":True} if full_song else {}))

class LabPhysical:
    """Synthetic fixture adapter for the accepted Ceremony and real credentials.
    No real physical profile, CA, server or WAN values accepted. The owner
    must authenticate normally to Core, then explicitly invite this scope.
    """
    def __init__(self,accepted,*,root,origin,approved_owner,trust,service,port,close_at,lab_only=False):
        parsed=urlsplit(origin)
        check(lab_only is True and sys.platform=="linux" and uuid4_value(approved_owner) and
              parsed.scheme=="https" and parsed.hostname in ("localhost","127.0.0.1","montara.test") and
              origin=="https://"+parsed.netloc and not parsed.path and not parsed.query and not parsed.fragment and
              type(service) is RemoteService and service.pilot_endpoint is None and
              type(port) is int and 0<port<=65535 and type(close_at) is int and
              time.time()+360<close_at<=time.time()+3600,"explicit private synthetic lab profile")
        self.accepted,self.origin,self.owner=accepted,origin,approved_owner
        self.root=private(root);self.trust=Path(trust)
        self.service,self.host,self.port,self.close_at=service,"127.0.0.1",port,close_at
        self.state=self._new("state").path
        self.export=self._new("export").path
        self.folder=self.root.path/"credential"
        self.scope=None;self.choice=None;self.invite=None
        # The stable lock is part of the existing lifecycle; no profile yet.
        with installation_lock(private(self.state)):pass
    def _new(self,name):
        with self.root.open() as fd:mkdir_at(fd,name);sync_dir(fd)
        return private(self.root.path/name)
    def probe(self,body):
        check(body["owner"]==self.owner and uuid4_value(body["project"]) and
              self.close_at-time.time()>360,"lab owner/project/window")
        with installation_lock(private(self.state)):
            check(not self.folder.exists() and not any(self.export.iterdir()),"lab context already used")
        self.choice=dict(body)
    def begin(self,invite):
        import credentials
        scope=credentials.checked_invitation(invite,int(time.time()))
        check(self.choice and scope["owner"]==self.owner and scope["project"]==self.choice["project"] and
              scope["origin"]==self.origin and scope["environment"]=="h42-lab" and
              time.time()+330<self.close_at and invite["expires_at"]<self.close_at-30,
              "lab invitation scope")
        with installation_lock(private(self.state)):
            folder=self._new("credential")
            self.profile=credentials.CredentialProfile(folder.path,self.state,self.trust/"server-ca.pem",
                          self.trust/"client-ca.pem",self.service)
            packet=self.profile.prepare(invite)
        self.scope,self.invite=scope,invite
        return packet
    def activate(self,bundle):
        import credentials
        with installation_lock(private(self.state)):
            self.accepted.complete(self.profile,self.invite,bundle,self.host,self.port,True,self.profile.now(),credentials)
            _,scope=self.profile.selected()
            check(scope==self.scope,"activated lab scope")
        self.invite=None
        return scope


class IntegratedCeremony:
    """Reuse the accepted early Ceremony; intercept ONLY after active link.
    No alternative pairing method or fabricated scope. Local four-source
    selection is provided by explicit trusted lab configuration, never web.
    """
    def __init__(self,accepted,base,*,sources,frame_adapter,mix_worker,physical_environment=None):
        check(physical_environment is None or
              (physical_environment=="h43-physical" and sys.platform in ("win32","darwin") and
               base.p.environment==physical_environment),"explicit physical synthetic profile")
        self.environment=physical_environment or "h42-lab"
        self.accepted,self.base=accepted,base
        self.sources=tuple(sources);self.frame_adapter,self.mix_worker=frame_adapter,mix_worker
        self.song_enabled=getattr(base.p,"song_enabled",False)
        self.channel=base.channel
        self.slice=None
        check((self.song_enabled and not self.sources) or len(self.sources)==4 and tuple(s[1] for s in self.sources)==("video","video","audio","audio"),
              "four synthetic sources required")
    @property
    def phase(self):
        return self.base.phase
    def cutoff(self):
        p=self.base.p
        return time.time()>=p.close_at-5 or (self.song_enabled and (p.stop_event.is_set() or time.monotonic()>=p.mono_until-5))
    def waiting_stop(self,first_deadline):
        return "WINDOW_CLOSED" if self.cutoff() else self.base.waiting_stop(first_deadline)
    def _prepare(self):
        p=self.base.p
        check(not self.cutoff() and p.scope["environment"]==self.environment,"synthetic active scope required")
        existing=getattr(p,"mode","initial")=="existing"
        if self.song_enabled:check(len(self.sources)==4 and p.source_meta is not None,"complete local song selection required")
        # Selected credential is checked under the same lock as custody.
        with installation_lock(private(p.state)):
            folder,scope=p.profile.selected()
            check(scope==p.scope,"selected credential scope changed")
        args=(p.host,p.port,p.trust/"server-ca.pem",folder/"device.crt",folder/"device.key",scope)
        kw={"timeout":5,"remote_service":p.service}
        if self.song_enabled:kw.update(song_enabled=True,original_budget=p.original_budget)
        cutoff=lambda:self.cutoff()
        with installation_lock(private(p.state)):
            check(p.profile.selected()==(folder,scope),"selected credential changed")
            registration=IntegratedClient(*args,**kw,mix_enabled=True,close_at=p.close_at)
            registration.hello()
            if existing:
                state=IntegratedState.open_existing(p.state,scope,song_enabled=self.song_enabled,
                                                    original_budget=getattr(p,"original_budget",8*1024**3))
                rows=(state.append_song_originals(self.sources,p.export,registration) if self.song_enabled else
                      state.reopen_originals(self.sources,p.export))
            else:
                state=IntegratedState(p.state,scope,workspace_layout=SHORT_LAYOUT,frame_enabled=True)
                check(not any(state.selections.path.iterdir()) and not any(state.mixes.path.iterdir()) and
                      not any(state.attempts.path.iterdir()),"new explicit lab media context")
                state.destination(p.export,True)
                rows=[]
                for path,kind,sha,size in self.sources:
                    sel=str(uuid4());local=state.selection(sel,Path(path),kind,True)
                    check((local["sha256"],local["size_bytes"])==(sha,size),"local source changed")
                    reg=state.register(registration,sel)
                    check(reg["revision"]==1 and (reg["sha256"],reg["size_bytes"],reg["kind"])==(sha,size,kind),
                          "registered original mismatch")
                    rows.append({k:reg[k] for k in ("kind","representation_id","revision","sha256","size_bytes")})
        preview_peer=IntegratedClient(*args,**kw,mix_enabled=True,close_at=p.close_at)
        frame_peer=IntegratedClient(*args,**kw,mix_enabled=True,frame_enabled=True,close_at=p.close_at)
        mix_peer=IntegratedClient(*args,**kw,mix_enabled=True,close_at=p.close_at)
        preview=(SongPreviewSession(state,preview_peer,rows,cutoff=cutoff) if self.song_enabled else PreviewSession(state,preview_peer,rows))
        mix=MixSession(state,mix_peer,rows,self.mix_worker,preview_closed=lambda:preview.closed,cutoff=cutoff)
        frame=FrameSession(state,frame_peer,rows,admit_adapter=self.frame_adapter.admit,
            execute=lambda spec,stop_requested,**policy:self.frame_adapter.execute(spec,stop_requested=lambda:stop_requested() or cutoff(),**policy),
            preview_closed=lambda:preview.closed,preview_authority=lambda:preview.last_authorized)
        # Both individual operation consents additionally require explicit
        # signed local_consent from local-page dialog; no owner-supplied flag.
        self.slice=FrameSlice(self.channel,frame,preview,export_consent=lambda:True,mix=mix,mix_consent=lambda:True,
                              existing=existing,managed=self.environment=="h43-physical")
        out={"scope":scope,"representations":rows}
        if self.song_enabled:
            check(len(self.sources)==4 and len(p.source_meta)==4,"exact local selection")
            out["song"]={"profile":"full-song-v1","budget_bytes":p.original_budget,
                         "sources":[{**{k:r[k] for k in ("representation_id","sha256","size_bytes","kind")},
                                     "units":m["units"]} for r,m in zip(rows,p.source_meta,strict=True)]}
        if existing:out["recovery"]=self.slice.reopen_work()
        return out
    def dispatch(self,packet):
        check(not self.cutoff(),"window closed")
        if self.base.phase=="idle" and packet.get("type")=="info":
            reply=self.base.dispatch(packet)
            if getattr(self.base.p,"mode","initial")=="existing":
                reply["body"]["mode"]="existing"
            if self.song_enabled:reply["body"]["persistent_context"]=self.base.p.persistent_context()
            cutoff=getattr(self.base.p,"close_at",None)
            if type(cutoff) is int and reply["body"].get("link_until")==cutoff-330:
                reply["body"]["operation_until"]=cutoff-5
            context=getattr(self.base.p,"admission_context",None)
            if context is not None:
                check(self.environment=="h43-physical" and sys.platform=="darwin" and
                      "operation_until" in reply["body"],"signed Mac admission context")
                reply["body"]["admission_context"]=dict(context)
            return reply
        if getattr(self.base.p,"mode","initial")=="existing":
            if self.base.phase=="ready" and packet.get("type")=="resume":
                check(packet==self.accepted.message(self.channel,"resume",packet["body"]),"existing resume packet")
                self.base.phase="confirming"
                scope=self.base.p.resume(packet["body"])
                self.base.phase="active"
                if self.song_enabled:
                    return self.accepted.message(self.channel,"active-persistent",{"scope":scope,"window_id":self.base.p.admission_ticket["window_id"],"session_until":self.base.p.session_until})
                return self.accepted.message(self.channel,"active",scope)
            check(packet.get("type") not in {"probe","invite","certificate"},"existing cannot invite")
        if self.song_enabled and packet==self.accepted.message(self.channel,"stop",{"reason":"STOP"}) and self.base.phase in ("active","media"):
            # Local attended idle closure; never revoke the durable link or
            # claim an unresolved reservation/owner intent has stopped.
            if self.slice is not None:
                check(self.slice.phase in ("media","mix-ready","ready") and self.slice.preview.closed,"song close not idle")
            from lifecycle import ensure_idle_reservations
            install=private(self.base.p.state)
            with installation_lock(install):ensure_idle_reservations(install)
            self.base.phase="session-closed"
            return self.accepted.message(self.channel,"session-closed",{})
        if self.song_enabled and self.base.phase=="active" and packet.get("type")=="select-song":
            check(packet==self.accepted.message(self.channel,"select-song",{"scope":self.base.p.scope}),"song picker scope")
            result=self.base.p.select_song(self.frame_adapter)
            if result is None:return self.accepted.message(self.channel,"selection-cancelled",{})
            self.sources=tuple(self.base.p.sources)
            return self.accepted.message(self.channel,"song-selected",result)
        if self.base.phase=="active" and packet.get("type")=="prepare-av":
            check(packet==self.accepted.message(self.channel,"prepare-av",{"scope":self.base.p.scope}),"media scope")
            self.base.phase="registering"
            result=self._prepare()
            self.base.phase="media"
            return self.accepted.message(self.channel,"media",result)
        if self.slice is not None and self.base.phase=="media":
            try:
                result=self.slice.dispatch(packet)
                if self.slice.phase=="result":self.base.phase="result"
                elif self.slice.phase=="stop":self.base.phase="stop"
                return result
            except Exception:
                self.base.phase="stop";raise
        return self.base.dispatch(packet)

def loopback_server(accepted,ceremony,h41_folder,local_folder,*,key,origin,native_platform=None,source_labels=None):
    assets,script_hash=local_assets(h41_folder,local_folder,origin,native_platform=native_platform,source_labels=source_labels)
    rpc=accepted.Rpc(key,ceremony.channel,ceremony.dispatch)
    handler=accepted.handler(rpc,assets,script_hash)
    if ceremony.song_enabled:
        import threading
        from socketserver import ThreadingMixIn
        class SongHTTP(ThreadingMixIn,accepted.ExclusiveHTTP):
            daemon_threads=False
            def __init__(self,*args):
                self.read_slots=threading.BoundedSemaphore(6)
                self.control_lock=threading.Lock()
                super().__init__(*args)
            def process_request(self,request,address):
                if not self.read_slots.acquire(blocking=False):
                    self.shutdown_request(request);return
                try:super().process_request(request,address)
                except BaseException:self.read_slots.release();raise
            def process_request_thread(self,request,address):
                try:super().process_request_thread(request,address)
                finally:self.read_slots.release()
        def view():
            return ceremony.slice.preview.media_view() if ceremony.slice is not None else None
        server=SongHTTP(("127.0.0.1",0),preview_handler(handler,view_provider=view))
    else:
        server=accepted.ExclusiveHTTP(("127.0.0.1",0),preview_handler(handler))
    server.rpc=rpc
    return server
