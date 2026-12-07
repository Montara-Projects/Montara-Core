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
from preview import PreviewSession,preview_handler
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

def exact_replace(text,old,new):
    check(text.count(old)==1,"local composition donor changed")
    return text.replace(old,new)

def local_assets(h41_folder,local_folder,origin,*,native_platform=None,source_labels=None):
    """Derive only local transport/presentation glue, preserve HMAC and pairing.
    The exact origin comes from trusted LAB config and is never wildcard.
    """
    parsed=urlsplit(origin)
    native=native_platform in ("win32","darwin") and native_platform==sys.platform
    check((native_platform is None or native) and parsed.scheme=="https" and
          (native or parsed.hostname in ("localhost","127.0.0.1","montara.test")) and
          bool(parsed.hostname) and parsed.username is None and parsed.password is None and
          origin=="https://"+parsed.netloc and not parsed.path and not parsed.query and not parsed.fragment,
          "exact synthetic HTTPS owner required")
    base=pinned_bytes(Path(h41_folder)/"local.js",H41_BLOBS["local.js"]).decode()
    base=exact_replace(base,'let key,channel,origin,popup,seq=0,phase="idle",busy=false,timer=null,pending=null,linkTimer=null;',
      'let key,channel,origin,popup,seq=0,phase="idle",busy=false,timer=null,pending=null,linkTimer=null;\\nlet integrated=null,localPlayer=null;'.replace("\\n","\n"))
    base=exact_replace(base,'need(url.protocol==="https:"&&url.origin===origin&&!url.port);',
      'need(url.protocol==="https:"&&url.origin===origin&&origin==='+json.dumps(origin)+');')
    base=exact_replace(base,'window.open(origin+"/pairing-auto","_blank")','window.open(origin+"/h42/","_blank")')
    label={"win32":"Companion Windows","darwin":"Companion Mac"}.get(native_platform,"Companion laboratorio Linux")
    base=base.replace("Companion Windows",label)
    base=exact_replace(base,'  if(m.type==="stop"){stop(new LocalStop("OWNER_STOP",phase),false);return;}',
      '''  if(phase==="media"&&integrated){
    if(await integrated.handle(event))return;
    stop();return;
  }
  if(m.type==="stop"){stop(new LocalStop("OWNER_STOP",phase),false);return;}''')
    base=exact_replace(base,'pending=null;phase="media";send(r);$("status").textContent="Originales registrados sin subir archivos. Esperando el trabajo de Montara.";',
      '''pending=null;phase="media";
    localPlayer=new LocalPreview({rpc,audio:$("preview-audio"),video:$("preview-video"),
        alive:()=>phase==="media"&&popup&&!popup.closed,
        report:(kind,body)=>{
          if(kind==="preview-ready"){
            $("preview-controls").hidden=false;$("preview-seek").max=String(localPlayer.frames-1);
          }
          if(kind==="preview-state"){
            $("preview-seek").value=String(body.frame);
            if(body.state==="stopped")$("preview-controls").hidden=true;
          }
          send(message(kind,body));
        }});
    integrated=new FrameOwnerBridge({origin,popup,channel,scope:r.body.scope,rpc,player:localPlayer,
        askPreview:async()=>window.confirm("Autorizar esta previa local de la revisión guardada"),
        askMix:async()=>window.confirm("Autorizar esta revisión de mezcla local"),
        askExport:async()=>window.confirm("Autorizar el montaje local de la misma revisión de previa"),
        onStop:()=>stop(new LocalStop("LOCAL_STATE",phase)),
        send:(kind,body)=>{
          send(message(kind,body));
          if(kind==="mix-result")$("status").textContent="Máster PCM real y recibo confirmados.";
          if(kind==="result"){
            phase="result";$("status").textContent="MP4 local y recibo confirmados.";
            rpc("delivered",{}).catch(()=>{});
          }
        }});
    send(r);$("status").textContent="Cuatro originales registrados. Mezcla y montaje sólo locales.";''')
    # Native attended MIX requires a real click in the local document,
    # not a modal opened asynchronously from a cross-origin message.
    if native:
        base=exact_replace(base,'let integrated=null,localPlayer=null;',
                           'let integrated=null,localPlayer=null,localMixConsent=null;')
        base=exact_replace(base,'    integrated=new FrameOwnerBridge({origin,popup,channel,scope:r.body.scope,rpc,player:localPlayer,',
          '''    localMixConsent=new LocalMixConsent({panel:$("mix-local-consent"),summary:$("mix-local-summary"),
        approve:$("mix-local-approve"),deny:$("mix-local-deny"),
        alive:()=>phase==="media"&&popup&&!popup.closed&&integrated?.phase==="mix-preparing"});
    integrated=new FrameOwnerBridge({origin,popup,channel,scope:r.body.scope,rpc,player:localPlayer,''')
        base=exact_replace(base,'askMix:async()=>window.confirm("Autorizar esta revisión de mezcla local"),',
          'askMix:b=>localMixConsent.ask(b),cancelMixConsent:()=>localMixConsent.cancel(),')
        base=exact_replace(base,'onStop:()=>stop(new LocalStop("LOCAL_STATE",phase)),',
          '''onStop:reason=>{
          stop(new LocalStop("LOCAL_STATE",phase));
          if(reason)$("status").textContent+=" Diagnostico local: "+reason+".";
        },''')
    # Preserve the accepted one response + hashed inline JS technique.
    base=exact_replace(base,"boot();",'''
$("preview-play").addEventListener("click",()=>{if(localPlayer?.ready)localPlayer.play().catch(()=>stop());});
$("preview-pause").addEventListener("click",()=>{if(localPlayer?.ready)localPlayer.pause();});
$("preview-seek").addEventListener("change",()=>{if(localPlayer?.ready)localPlayer.seekFrame(Number($("preview-seek").value)).catch(()=>stop());});
boot();''')
    script="\n".join([(Path(local_folder)/"preview-player.js").read_text(),
                      (Path(local_folder)/"owner-bridge.js").read_text(),base]).encode()
    html=pinned_bytes(Path(h41_folder)/"local.html",H41_BLOBS["local.html"]).decode()
    html=exact_replace(html,"Se utilizarán sólo los tres originales históricos: cámara A, cámara B y audio maestro. No se subirán los archivos.",
        "Se utilizarán dos cámaras y dos pistas PCM sintéticas consentidas. El máster será derivado por Mixer. No se subirán archivos.")
    if source_labels is not None:
        from html import escape
        from local import locator
        check(native and type(source_labels) is tuple and len(source_labels)==4,"local selection labels")
        labels="".join("<li>"+escape(locator(name))+"</li>" for name in source_labels)
        html=exact_replace(html,"No se subirán archivos.","No se subirán archivos.</p><ul>"+labels+"</ul><p>Confirma estos cuatro archivos y el destino local.")
    html=exact_replace(html,'<p id="result"></p>','''<section id="preview-controls" hidden>
<h2>Previa local</h2><video id="preview-video" muted preload="auto"></video><audio id="preview-audio" preload="auto"></audio>
<button id="preview-play">Reproducir</button><button id="preview-pause">Pausa</button>
<label>Fotograma <input id="preview-seek" type="range" min="0" max="0" value="0" step="1"></label>
</section><p id="result"></p>''')
    if native:
        html=exact_replace(html,'<p id="result"></p>', '''<section id="mix-local-consent" hidden>
<h2>Autorizar mezcla local</h2><p id="mix-local-summary"></p>
<button id="mix-local-approve" disabled>Autorizar esta mezcla</button>
<button id="mix-local-deny" disabled>Cancelar mezcla</button></section><p id="result"></p>''')
    check(b"</script" not in script.lower() and b"\r" not in script,"invalid inline assets")
    raw=exact_replace(html,'<script src="/app.js" defer></script>','<script>'+script.decode()+'</script>').encode()
    return {"/":(raw,"text/html; charset=utf-8")},base64.b64encode(hashlib.sha256(script).digest()).decode()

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
    def execute(self,spec,*,stop_requested):
        check(self.admit()==FRAME_CAPABILITY and not stop_requested(),"frame admission/authority")
        return self.adapter.execute(spec,stop_requested=stop_requested)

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
        self.channel=base.channel
        self.slice=None
        check(len(self.sources)==4 and tuple(s[1] for s in self.sources)==("video","video","audio","audio"),
              "four synthetic sources required")
    @property
    def phase(self):
        return self.base.phase
    def cutoff(self):
        return time.time()>=self.base.p.close_at-5
    def waiting_stop(self,first_deadline):
        return self.base.waiting_stop(first_deadline)
    def _prepare(self):
        p=self.base.p
        check(not self.cutoff() and p.scope["environment"]==self.environment,"synthetic active scope required")
        # Selected credential is real and still tied to the accepted scope.
        folder,scope=p.profile.selected()
        check(scope==p.scope,"selected credential scope changed")
        args=(p.host,p.port,p.trust/"server-ca.pem",folder/"device.crt",folder/"device.key",scope)
        kw={"timeout":5,"remote_service":p.service}
        cutoff=lambda:self.cutoff()
        with installation_lock(private(p.state)):
            state=IntegratedState(p.state,scope,workspace_layout=SHORT_LAYOUT,frame_enabled=True)
            check(not any(state.selections.path.iterdir()) and not any(state.mixes.path.iterdir()) and
                  not any(state.attempts.path.iterdir()),"new explicit lab media context")
            state.destination(p.export,True)
            registration=IntegratedClient(*args,**kw,mix_enabled=True,close_at=p.close_at)
            registration.hello()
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
        preview=PreviewSession(state,preview_peer,rows)
        mix=MixSession(state,mix_peer,rows,self.mix_worker,preview_closed=lambda:preview.closed,cutoff=cutoff)
        frame=FrameSession(state,frame_peer,rows,admit_adapter=self.frame_adapter.admit,
            execute=lambda spec,stop_requested:self.frame_adapter.execute(spec,stop_requested=lambda:stop_requested() or cutoff()),
            preview_closed=lambda:preview.closed,preview_authority=lambda:preview.last_authorized)
        # Both individual operation consents additionally require explicit
        # signed local_consent from local-page dialog; no owner-supplied flag.
        self.slice=FrameSlice(self.channel,frame,preview,export_consent=lambda:True,mix=mix,mix_consent=lambda:True)
        return {"scope":scope,"representations":rows}
    def dispatch(self,packet):
        check(not self.cutoff(),"window closed")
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
    server=accepted.ExclusiveHTTP(("127.0.0.1",0),preview_handler(accepted.handler(rpc,assets,script_hash)))
    server.rpc=rpc
    return server
