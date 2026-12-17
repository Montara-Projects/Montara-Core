"use strict";
const $=id=>document.getElementById(id);
const HEX=/^[0-9a-f]{64}$/;
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
let key,channel,origin,popup,seq=0,phase="idle",busy=false,timer=null,pending=null,linkTimer=null;
let integrated=null,localPlayer=null,localMixConsent=null,handoffUntil=0,linkUntilMs=0,linkMode="initial";
const FLOW="ui-flow-v2", ADMISSION="admission-context-v1", PERSISTENT="persistent-v1";
let persistent=false,activeScope=null;
let flowV2=false,flowOffered=false,operationUntil=0,operationMono=0;
let admissionContext=null,admissionSelected=false,admissionReported=false;
function flowRemaining(){return Math.min(operationUntil*1000-Date.now(),operationMono-performance.now());}
function flowAlive(){return phase==="media"&&popup&&!popup.closed&&flowRemaining()>0;}
const pageProfile=document.body.dataset.profile;
const deviceLabel=document.body.dataset.deviceLabel;
const ownerOrigin=document.body.dataset.ownerOrigin;
const STOP_CODES=new Set(["HANDOFF_TIMEOUT","WINDOW_CLOSED","PROBE_WINDOW","PROBE_EXPIRED","PROBE_STATE","PROBE_LOCK","PROFILE_EXISTS","INVITE_WINDOW","INVITE_INVALID","SCOPE_MISMATCH","BEGIN_LOCK","PROFILE_CREATE","PROFILE_PREPARE","RPC_PROTOCOL","RPC_NETWORK","RPC_HTTP","RPC_MAC","RPC_RESPONSE","LOCAL_STATE","OWNER_STOP","POPUP_UNAVAILABLE","UNEXPECTED","PREVIEW_REQUEST","PREVIEW_CONSENT","PREVIEW_STOP","PREVIEW_CLOSE","PREVIEW_EXPIRED","PREVIEW_MEDIA","PREVIEW_RECHECK","PREVIEW_OPEN_TIMEOUT","EXPORT_PREPARE_TIMEOUT","EXPORT_REQUEST","EXPORT_CONSENT","EXPORT_READY","FLOW_PROTOCOL"]);
const STOP_PHASES=new Set(["idle","info","ready","armed","preparing","csr","confirming","active","registering","media","running","result","delivered","stop","opening","handshake","probing","consent"]);
class LocalStop extends Error{constructor(code,at){super("STOP");this.code=code;this.at=at;}}
const enc=new TextEncoder(),dec=new TextDecoder();
function need(ok,code="LOCAL_STATE"){if(!ok)throw new LocalStop(code,phase);}
function diagnostic(error,before){
  return {reason:"STOP",phase:STOP_PHASES.has(error?.at)?error.at:STOP_PHASES.has(before)?before:"stop",
    code:STOP_CODES.has(error?.code)?error.code:"UNEXPECTED"};
}
function fields(o,keys){return o && typeof o==="object"&&!Array.isArray(o)&&Object.keys(o).sort().join(",")===keys.slice().sort().join(",");}
function message(type,body){return {v:1,channel,type,body};}
function valid(m){return fields(m,["v","channel","type","body"])&&m.v===1&&m.channel===channel&&typeof m.type==="string"&&m.body&&typeof m.body==="object"&&!Array.isArray(m.body);}
function hex(bytes){return Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,"0")).join("");}
async function sign(direction,n,raw){
  const digest=hex(await crypto.subtle.digest("SHA-256",raw));
  return hex(await crypto.subtle.sign("HMAC",key,enc.encode(direction+"\n"+n+"\n"+digest)));
}
async function rpc(type,body){
  need(!busy);busy=true;
  const n=++seq,raw=enc.encode(JSON.stringify(message(type,body)));
  try {
    const sig=await sign("request",n,raw);
    let res,data;
    try{
      res=await fetch("/rpc",{method:"POST",headers:{"Content-Type":"application/json","X-Montara-Seq":String(n),"X-Montara-Mac":sig},
        body:raw,credentials:"omit",cache:"no-store",redirect:"error"});
    }catch{throw new LocalStop("RPC_NETWORK",phase);}
    need(res.ok,"RPC_HTTP");
    try{data=new Uint8Array(await res.arrayBuffer());}catch{throw new LocalStop("RPC_NETWORK",phase);}
    need(data.length<=65536 && await sign("response",n,data)===res.headers.get("X-Montara-Mac"),"RPC_MAC");
    let out;
    try{out=JSON.parse(dec.decode(data));}catch{throw new LocalStop("RPC_RESPONSE",phase);}
    need(valid(out),"RPC_RESPONSE");
    if(out.type==="stop"){
      const b=out.body;
      need(fields(b,["reason","phase","code"])&&b.reason==="STOP"&&STOP_PHASES.has(b.phase)&&STOP_CODES.has(b.code),"RPC_RESPONSE");
      throw new LocalStop(b.code,b.phase);
    }
    return out;
  }finally{busy=false;}
}
function send(m){need(popup&&!popup.closed&&valid(m));popup.postMessage(m,origin);}
function stop(error=new LocalStop("LOCAL_STATE",phase),notify=true){
  if(phase==="stop"||phase==="result")return;
  const before=phase,detail=diagnostic(error,before);
  phase="stop";clearInterval(timer);clearTimeout(linkTimer);$("open").disabled=true;$("consent").disabled=true;
  localMixConsent?.cancel();try{localPlayer?.stop(false).catch(()=>{});}catch{}
  $("status").textContent="STOP ("+detail.phase+" / "+detail.code+"). Conserva el estado; no repitas. Consulta a Alfred.";
  try{if(notify&&popup&&!popup.closed)send(message("stop",detail));}catch{}
  // A clean handshake failure can stop the local service without effects.
  // Never send another request after a potentially committed RPC failure.
  if(key&&!busy&&["info","handshake"].includes(before))rpc("stop",{reason:"STOP"}).catch(()=>{});
  // Otherwise the bounded window or operator stops the process.
}
async function boot(){
  try{
    need(location.hostname==="127.0.0.1"&&location.protocol==="http:");
    const fragment=location.hash.slice(1);
    history.replaceState(null,"",location.pathname);
    const parts=fragment.split("-");
    need(parts.length===2&&HEX.test(parts[0])&&HEX.test(parts[1]));
    channel=parts[1];
    key=await crypto.subtle.importKey("raw",Uint8Array.from(parts[0].match(/../g),v=>parseInt(v,16)),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
    const data=await rpc("info",{});
    need(data.type==="info"&&Number.isSafeInteger(data.body.link_until),"RPC_RESPONSE");
    linkUntilMs=data.body.link_until*1000;
    if(Number.isSafeInteger(data.body.operation_until)&&data.body.operation_until===data.body.link_until+325&&
       data.body.operation_until*1000>Date.now()){
      operationUntil=data.body.operation_until;operationMono=performance.now()+operationUntil*1000-Date.now();
    }
    const remaining=linkUntilMs-Date.now();
    need(remaining>0,"PROBE_WINDOW");
    // Single local deadline notification, no periodic network request.
    linkTimer=setTimeout(()=>{
      if(["idle","info","opening","handshake","ready"].includes(phase))stop(new LocalStop("PROBE_WINDOW",phase));
    },remaining);
    need(["initial","existing"].includes(data.body.mode),"RPC_RESPONSE");linkMode=data.body.mode;
    if(Object.hasOwn(data.body,"persistent_context")){
      const a=data.body.persistent_context;
      need(pageProfile==="native"&&linkMode==="existing"&&operationUntil&&
        fields(a,["service_mode","owner","project","association_id","mode","device_id"])&&a.service_mode===PERSISTENT&&
        a.mode==="existing"&&["owner","project","association_id","device_id"].every(k=>UUID.test(a[k])),"RPC_RESPONSE");
      persistent=true;admissionContext=Object.freeze({...a});$("session-close").hidden=false;
    }
    if(Object.hasOwn(data.body,"admission_context")){
      need(!persistent,"RPC_RESPONSE");
      const a=data.body.admission_context;
      need(pageProfile==="native"&&deviceLabel==="Companion Mac"&&operationUntil&&
           fields(a,["window_id","owner","project","association_id","mode","device_id"])&&
           ["window_id","owner","project","association_id"].every(k=>UUID.test(a[k]))&&a.mode===linkMode&&
           (a.mode==="initial"?a.device_id===null:UUID.test(a.device_id)),"RPC_RESPONSE");
      admissionContext=Object.freeze({...a});
    }
    origin=data.body.origin;
    const url=new URL(origin);
    need(url.protocol==="https:"&&url.origin===origin&&origin===ownerOrigin);
    $("device").textContent=deviceLabel+" · Código de este dispositivo: "+channel.slice(0,8);
    $("destination").textContent="Destino privado local: "+data.body.destination;
    $("login").href=origin+"/auth/login";$("login").hidden=false;
    phase="info";$("open").disabled=false;$("status").textContent="Abre Montara y autoriza este dispositivo.";
  }catch(error){stop(error);}
}
$("open").addEventListener("click",async()=>{
  if(phase!=="info"||busy)return;
  $("open").disabled=true;
  popup=window.open(origin+"/h42/","_blank");
  if(!popup){stop(new LocalStop("POPUP_UNAVAILABLE",phase));return;}
  phase="opening";
  try {const r=await rpc("ready",{});need(r.type==="ready");}catch(error){stop(error);return;}
  phase="handshake";let tries=0;
  const budget=Math.min(120000,linkUntilMs-Date.now());
  if(budget<=0){stop(new LocalStop("PROBE_WINDOW",phase));return;}
  handoffUntil=performance.now()+budget;
  const handshake=()=>{
    if(phase!=="handshake"){clearInterval(timer);return;}
    try{
      if(Date.now()>=linkUntilMs){stop(new LocalStop("PROBE_WINDOW",phase));return;}
      if(performance.now()>=handoffUntil||++tries>120||popup.closed){stop(new LocalStop("HANDOFF_TIMEOUT",phase));return;}
      if(operationUntil&&pageProfile==="native"){
        flowOffered=true;
        send(message("init",{device_label:deviceLabel,mode:linkMode,capabilities:admissionContext?[FLOW,persistent?PERSISTENT:ADMISSION]:[FLOW],cutoff:operationUntil}));
      }
      // A signed B descriptor is never downgraded to a legacy owner.
      if(!admissionContext)send(message("init",{device_label:deviceLabel,mode:linkMode}));
    }catch{stop();}
  };
  timer=setInterval(handshake,1000);handshake();
  $("status").textContent="Esperando la página segura de Montara...";
});
window.addEventListener("message",async event=>{
  if(event.origin!==origin||event.source!==popup||!valid(event.data)||phase==="stop"||phase==="result")return;
  const m=event.data;
  if(phase==="media"&&integrated){
    if(await integrated.handle(event))return;
    stop();return;
  }
  if(m.type==="stop"){stop(new LocalStop("OWNER_STOP",phase),false);return;}
  try{
    const readyAdmission=admissionContext&&flowOffered&&fields(m.body,["capability","admission"])&&
      m.body.capability===FLOW&&m.body.admission===(persistent?PERSISTENT:ADMISSION);
    if(m.type==="ready"&&phase==="handshake"){
      need(admissionContext?readyAdmission:(fields(m.body,[])||
           flowOffered&&fields(m.body,["capability"])&&m.body.capability===FLOW),"FLOW_PROTOCOL");
      admissionSelected=!!readyAdmission;flowV2=m.body.capability===FLOW;
      if(Date.now()>=linkUntilMs){stop(new LocalStop("PROBE_WINDOW",phase));return;}
      if(performance.now()>=handoffUntil){stop(new LocalStop("HANDOFF_TIMEOUT",phase));return;}
      clearInterval(timer);phase="ready";$("status").textContent="Autoriza el vínculo en Montara cuando estés listo. Comprobaremos la conexión al pulsar; no hay que darse prisa.";return;
    }
    if(m.type==="ready"){
      if(!(admissionContext?readyAdmission:flowV2?fields(m.body,["capability"])&&m.body.capability===FLOW:fields(m.body,[])))
        stop(new LocalStop("FLOW_PROTOCOL",phase));
      return;
    }
    if(m.type==="admission-context-request"){
      need(phase==="ready"&&admissionSelected&&admissionContext&&!admissionReported&&fields(m.body,[]),"FLOW_PROTOCOL");
      admissionReported=true;send(message("admission-context",admissionContext));return;
    }
    if(m.type==="resume"&&phase==="ready"&&linkMode==="existing"){
      need(!admissionContext||admissionSelected&&admissionReported,"FLOW_PROTOCOL");
      need(fields(m.body,persistent?["owner","project","admission"]:["owner","project"])&&UUID.test(m.body.owner)&&UUID.test(m.body.project),"RPC_PROTOCOL");
      if(persistent)need(m.body.owner===admissionContext.owner&&m.body.project===admissionContext.project&&m.body.admission?.service_mode===PERSISTENT,"RPC_PROTOCOL");
      phase="confirming";clearTimeout(linkTimer);
      const r=await rpc("resume",m.body);
      if(phase!=="confirming")return;
      if(persistent){
        need(r.type==="active-persistent"&&fields(r.body,["scope","window_id","session_until"])&&
          r.body.scope.owner===m.body.owner&&r.body.scope.project===m.body.project&&r.body.scope.device===admissionContext.device_id&&
          r.body.window_id===m.body.admission.window_id&&r.body.session_until===m.body.admission.session_until&&
          Number.isSafeInteger(r.body.session_until)&&r.body.session_until*1000>Date.now(),"RPC_RESPONSE");
        operationUntil=r.body.session_until-5;operationMono=performance.now()+operationUntil*1000-Date.now();activeScope=r.body.scope;
      }else need(r.type==="active"&&r.body.owner===m.body.owner&&r.body.project===m.body.project,"RPC_RESPONSE");
      $("project").textContent="Proyecto elegido en Montara: "+m.body.project;
      phase="active";send(r);$("status").textContent="Vínculo existente autenticado por mTLS.";return;
    }
    if(m.type==="probe"&&phase==="ready"&&linkMode==="initial"){
      need(!admissionContext||admissionSelected&&admissionReported,"FLOW_PROTOCOL");
      need(fields(m.body,["challenge","owner","project"])&&HEX.test(m.body.challenge)&&UUID.test(m.body.owner)&&UUID.test(m.body.project),"RPC_PROTOCOL");
      phase="probing";$("status").textContent="Comprobando que Companion sigue disponible...";
      const r=await rpc("probe",m.body);
      if(phase!=="probing")return; // STOP during an in-flight probe is irreversible.
      need(r.type==="probe-ok"&&fields(r.body,["challenge","owner","project"])&&["challenge","owner","project"].every(k=>r.body[k]===m.body[k]),"RPC_RESPONSE");
      $("project").textContent="Proyecto elegido en Montara: "+m.body.project;
      clearTimeout(linkTimer);phase="armed";send(r);return;
    }
    if(m.type==="invite"&&phase==="armed"){
      phase="preparing";$("status").textContent="Generando la clave local...";
      const r=await rpc("invite",m.body);
      if(phase!=="preparing")return; // An uncertain effect is preserved, never replayed.
      need(r.type==="csr");phase="csr";send(r);return;
    }
    if(m.type==="certificate"&&phase==="csr"){
      phase="confirming";$("status").textContent="Verificando y activando certificado...";
      const r=await rpc("certificate",m.body);need(r.type==="active");phase="active";send(r);
      $("status").textContent="Companion vinculado y autenticado.";return;
    }
    if(m.type==="prepare-av"&&phase==="active"){
      pending=m.body;phase="consent";$("av").hidden=false;$("consent").disabled=false;
      $("status").textContent=linkMode==="existing"?"Confirma reabrir los mismos originales y destino, y consultar un eventual intento pendiente sin repetir procesamiento.":"Autoriza los originales y el destino local.";
      if(persistent){
        need(fields(pending,["scope"])&&Object.keys(activeScope).every(k=>pending.scope[k]===activeScope[k]),"RPC_PROTOCOL");
        $("av-title").textContent="Selecciona tu canción";$("av-help").textContent="Elige dos cámaras H264 CFR30 y dos pistas WAV PCM. La preparación conserva una copia local exacta; no registra ni ejecuta."; 
        $("pick-song").hidden=false;$("pick-song").disabled=false;$("consent").disabled=true;
        $("consent").textContent="Autorizar estas fuentes y el destino local";$("status").textContent="Selecciona o reabre tus cuatro fuentes en Companion.";
      }else if(linkMode==="existing")$("consent").textContent="Reabrir y conciliar (sin nueva ejecución)";
      return;
    }
    if(m.type==="assignment"&&phase==="media"){
      phase="running";$("status").textContent="Montaje autorizado en curso. No cierres Companion.";
      const r=await rpc("assignment",m.body);need(r.type==="result");send(r);phase="result";
      // Local-only acknowledgement of handoff; not proof of owner receipt.
      rpc("delivered",{}).catch(()=>{});
      $("status").textContent="MP4 local y recibo confirmados. Revoca y cierra desde Montara.";
      $("result").textContent="Reproduce el vídeo en la carpeta local abierta por Companion.";return;
    }
    stop();
  }catch(error){stop(error);}
});
$("pick-song").addEventListener("click",async event=>{
  if(!persistent||phase!=="consent"||busy||!event.isTrusted||document.visibilityState!=="visible"||!document.hasFocus())return;
  $("pick-song").disabled=true;$("consent").disabled=true;
  $("status").textContent="Selección y comprobación local de los archivos; cancela en el diálogo si lo necesitas.";
  try{
    const r=await rpc("select-song",{scope:activeScope});
    if(phase!=="consent")return;
    if(r.type==="selection-cancelled"){
      $("pick-song").disabled=false;$("status").textContent="Selección cancelada. No se ha registrado ningún original.";return;
    }
    need(r.type==="song-selected"&&fields(r.body,["sources","budget_bytes"])&&Array.isArray(r.body.sources)&&r.body.sources.length===4,"RPC_RESPONSE");
    const list=$("song-sources");list.replaceChildren();
    for(const [i,m] of r.body.sources.entries()){
      need(fields(m,["name","kind","sha256","size_bytes","units"])&&m.kind===(i<2?"video":"audio")&&
        typeof m.name==="string"&&HEX.test(m.sha256)&&Number.isSafeInteger(m.units)&&m.units>0&&Number.isSafeInteger(m.size_bytes)&&m.size_bytes>0,"RPC_RESPONSE");
      const li=document.createElement("li");li.textContent=m.name+" · "+(m.units/(i<2?30:48000)).toFixed(3)+" s · "+m.size_bytes+" bytes";list.append(li);
    }
    $("status").textContent="Selección compatible y copia verificada. Confirma los cuatro originales y el destino; no se ejecutará aún.";
    $("consent").disabled=false;
  }catch(error){stop(error);}
});
$("consent").addEventListener("click",async event=>{
  if(phase!=="consent"||busy||pageProfile==="native"&&(!event.isTrusted||document.visibilityState!=="visible"||!document.hasFocus()))return;
  $("consent").disabled=true;phase="registering";
  try{
    const r=await rpc("prepare-av",pending);need(r.type==="media");
    pending=null;phase="media";
    localPlayer=new LocalPreview({rpc,audio:$("preview-audio"),video:$("preview-video"),
        alive:()=>phase==="media"&&popup&&!popup.closed&&(!flowV2||flowAlive()),
        report:(kind,body)=>{
          if(kind==="preview-ready"){
            $("preview-controls").hidden=false;$("preview-seek").max=String(localPlayer.frames-1);
          }
          if(kind==="preview-state"){
            $("preview-seek").value=String(body.frame);
            if(body.state==="stopped")$("preview-controls").hidden=true;
          }
          if(!(flowV2&&kind==="preview-ready"))send(message(kind,body));
        }});
    localPlayer.typedClose=flowV2;
    localPlayer.onAutoClose=reason=>{if(flowV2&&integrated?.phase==="preview-active"){
      integrated.closeFlow(false,reason).catch(()=>stop(new LocalStop("PREVIEW_CLOSE",phase)));
    }};
    // Native installed path always needs the real local click. The explicit
    // Linux synthetic fixture retains its historical dialog for lab only.
    if(pageProfile==="native"){
      localMixConsent=new LocalMixConsent({panel:$("mix-local-consent"),summary:$("mix-local-summary"),
        approve:$("mix-local-approve"),deny:$("mix-local-deny"),
        alive:()=>phase==="media"&&popup&&!popup.closed&&(!flowV2||flowAlive())&&["mix-preparing","preview-pending","preparing"].includes(integrated?.phase)});
    }
    integrated=new FrameOwnerBridge({origin,popup,channel,scope:r.body.scope,rpc,player:localPlayer,flowV2,flowAlive,flowRemaining,songEnabled:persistent,
        askPreview:b=>localMixConsent?localMixConsent.ask(b,"preview",flowV2?operationMono:null):window.confirm("Autorizar esta previa local de la revisión guardada"),
        askMix:b=>localMixConsent?localMixConsent.ask(b):window.confirm("Autorizar esta revisión de mezcla local"),
        cancelMixConsent:()=>localMixConsent?.cancel(),
        askExport:b=>localMixConsent?localMixConsent.ask(b,"export",flowV2?operationMono:null):window.confirm("Autorizar el montaje local de la misma revisión de previa"),
        onStop:reason=>{
          stop(new LocalStop(flowV2&&STOP_CODES.has(reason)?reason:"LOCAL_STATE",phase));
          if(reason)$("status").textContent+=" Diagnostico local: "+reason+".";
        },
        send:(kind,body)=>{
          send(message(kind,body));
          if(kind==="preview-ready-v2")$("status").textContent="Previa preparada. Reproduce, pausa o cierra aquí.";
          if(kind==="preview-stopped-v2"&&body.outcome!=="uncertain")
            $("status").textContent=body.outcome==="qualified"?"Previa local cerrada. Vuelve a Stage para verificar y exportar.":"Previa local cerrada sin autorización de exportación. Vuelve a Stage.";
          if(["preview-decision-v2","export-decision-v2"].includes(kind)&&body.decision!=="approved")
            $("status").textContent="Solicitud cancelada sin ejecución. Vuelve a Stage.";
          if(kind==="export-ready-v2")$("status").textContent="Preparación de exportación confirmada; esperando asignación exacta.";
          if(kind==="mix-result")$("status").textContent="Máster PCM real y recibo confirmados.";
          if(kind==="result"){
            phase="result";$("status").textContent="MP4 local y recibo confirmados.";
            rpc("delivered",{}).catch(()=>{});
          }
        }});
    $("preview-close").hidden=!flowV2;
    send(r);$("status").textContent=linkMode==="existing"?"Originales existentes comprobados. Mezcla y montaje sólo locales.":"Cuatro originales registrados. Mezcla y montaje sólo locales.";
  }catch(error){stop(error);}
});
$("preview-close").addEventListener("click",event=>{
  if(flowV2&&event.isTrusted&&document.visibilityState==="visible"&&document.hasFocus())
    integrated?.closeFlow().catch(()=>stop(new LocalStop("PREVIEW_CLOSE",phase)));
});
$("preview-play").addEventListener("click",()=>{if(localPlayer?.ready)localPlayer.play().catch(()=>stop());});
$("preview-pause").addEventListener("click",()=>{if(localPlayer?.ready)localPlayer.pause();});
$("preview-seek").addEventListener("change",()=>{if(localPlayer?.ready)localPlayer.seekFrame(Number($("preview-seek").value)).catch(()=>stop());});
$("session-close").addEventListener("click",async event=>{
  if(!persistent||busy||!event.isTrusted||document.visibilityState!=="visible"||!document.hasFocus())return;
  if(!(["active","consent"].includes(phase)||phase==="media"&&localPlayer?.closed&&["media","mix-ready","ready"].includes(integrated?.phase)))return;
  $("session-close").disabled=true;
  try{
    const r=await rpc("stop",{reason:"STOP"});
    need(r.type==="session-closed"&&fields(r.body,[]),"RPC_RESPONSE");
    phase="stop";clearInterval(timer);clearTimeout(linkTimer);
    $("open").disabled=true;$("consent").disabled=true;$("pick-song").disabled=true;
    $("status").textContent="Sesión local cerrada. Vínculo y originales conservados. Puedes volver a admitir el dispositivo.";
    if(popup&&!popup.closed)send(r);
  }catch(error){stop(error);}
});
boot();
