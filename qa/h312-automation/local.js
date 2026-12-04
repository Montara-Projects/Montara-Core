"use strict";
const $=id=>document.getElementById(id);
const HEX=/^[0-9a-f]{64}$/;
let key,channel,origin,popup,seq=0,phase="idle",busy=false,timer=null,pending=null;
const enc=new TextEncoder(),dec=new TextDecoder();
function need(ok){if(!ok)throw Error("STOP");}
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
    const res=await fetch("/rpc",{method:"POST",headers:{"Content-Type":"application/json","X-Montara-Seq":String(n),"X-Montara-Mac":sig},
      body:raw,credentials:"omit",cache:"no-store",redirect:"error"});
    need(res.ok);
    const data=new Uint8Array(await res.arrayBuffer());
    need(data.length<=65536 && await sign("response",n,data)===res.headers.get("X-Montara-Mac"));
    const out=JSON.parse(dec.decode(data));
    need(valid(out) && out.type!=="stop");
    return out;
  }finally{busy=false;}
}
function send(m){need(popup&&!popup.closed&&valid(m));popup.postMessage(m,origin);}
function stop(){
  if(phase==="stop"||phase==="result")return;
  const before=phase;
  phase="stop";clearInterval(timer);$("open").disabled=true;$("consent").disabled=true;
  $("status").textContent="STOP. Conserva el estado; no repitas la vinculación ni el montaje. Consulta a Alfred.";
  try{if(popup&&!popup.closed)send(message("stop",{reason:"STOP"}));}catch{}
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
    need(data.type==="info");
    origin=data.body.origin;
    const url=new URL(origin);
    need(url.protocol==="https:"&&url.origin===origin&&!url.port);
    $("device").textContent="Companion Windows · Código de este dispositivo: "+channel.slice(0,8);
    $("destination").textContent="Destino privado local: "+data.body.destination;
    $("login").href=origin+"/auth/login";$("login").hidden=false;
    phase="info";$("open").disabled=false;$("status").textContent="Abre Montara y autoriza este dispositivo.";
  }catch{stop();}
}
$("open").addEventListener("click",async()=>{
  if(phase!=="info"||busy)return;
  $("open").disabled=true;
  popup=window.open(origin+"/pairing-auto","_blank");
  if(!popup){stop();return;}
  phase="opening";
  try {const r=await rpc("ready",{});need(r.type==="ready");}catch{stop();return;}
  phase="handshake";let tries=0;
  const handshake=()=>{
    if(phase!=="handshake"){clearInterval(timer);return;}
    try{
      if(++tries>30||popup.closed){stop();return;}
      send(message("init",{device_label:"Companion Windows",mode:"initial"}));
    }catch{stop();}
  };
  timer=setInterval(handshake,1000);handshake();
  $("status").textContent="Esperando la página segura de Montara...";
});
window.addEventListener("message",async event=>{
  if(event.origin!==origin||event.source!==popup||!valid(event.data)||phase==="stop"||phase==="result")return;
  const m=event.data;
  if(m.type==="stop"){stop();return;}
  try{
    if(m.type==="ready"&&phase==="handshake"&&fields(m.body,[])){
      clearInterval(timer);phase="ready";$("status").textContent="Autoriza el vínculo en Montara.";return;
    }
    if(m.type==="ready")return; // identical non-mutating handshake ACK
    if(m.type==="invite"&&phase==="ready"){
      phase="preparing";$("status").textContent="Generando la clave local...";
      const r=await rpc("invite",m.body);need(r.type==="csr");phase="csr";send(r);return;
    }
    if(m.type==="certificate"&&phase==="csr"){
      phase="confirming";$("status").textContent="Verificando y activando certificado...";
      const r=await rpc("certificate",m.body);need(r.type==="active");phase="active";send(r);
      $("status").textContent="Companion vinculado y autenticado.";return;
    }
    if(m.type==="prepare-av"&&phase==="active"){
      pending=m.body;phase="consent";$("av").hidden=false;$("consent").disabled=false;
      $("status").textContent="Autoriza los originales y el destino local.";return;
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
  }catch{stop();}
});
$("consent").addEventListener("click",async()=>{
  if(phase!=="consent"||busy)return;
  $("consent").disabled=true;phase="registering";
  try{
    const r=await rpc("prepare-av",pending);need(r.type==="media");
    pending=null;phase="media";send(r);$("status").textContent="Originales registrados sin subir archivos. Esperando el trabajo de Montara.";
  }catch{stop();}
});
boot();
