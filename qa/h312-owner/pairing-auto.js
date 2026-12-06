"use strict";
// H3.12 owner donor. No local HTTP fetch, credentials, cookies, URLs with secrets,
// media transfer or new Core endpoints. Integrate ONLY under the existing H3 Access.
const $=id=>document.getElementById(id);
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const HEX=/^[0-9a-f]{64}$/;
const CODE=/^[A-Za-z0-9_-]{43}$/;
const ENV="montara-wan-h310b";
const PROJECT="H3.11 Control WAN";
const LABEL="Companion Windows";
const SCOPE=["owner","project","device","origin","environment"];
const REF=["job_id","id","generation","task_id"];
let peer=null, peerOrigin=null, channel=null;
let session=null, project=null, invitation=null, scope=null, ref=null, requestId=null, jobId=null;
let phase="waiting", busy=false, fault=false, workAuthorized=false, approved=false;
let terminalReported=false, revokeAttempted=false, revoking=false;
let deadlineTimer=null;
// One user click, one challenge, one bounded invite attempt. No polling.
const PROBE_BUDGET_MS=10000;
let probeChallenge=null, probeUntil=0, inviteStep=null;
const LOCAL_PHASES=new Set("idle info ready armed preparing csr confirming active registering media running result delivered stop opening handshake probing consent".split(" "));
const LOCAL_CODES=new Set("HANDOFF_TIMEOUT WINDOW_CLOSED PROBE_WINDOW PROBE_EXPIRED PROBE_STATE PROBE_LOCK PROFILE_EXISTS INVITE_WINDOW INVITE_INVALID SCOPE_MISMATCH BEGIN_LOCK PROFILE_CREATE PROFILE_PREPARE RPC_PROTOCOL RPC_NETWORK RPC_HTTP RPC_MAC RPC_RESPONSE LOCAL_STATE OWNER_STOP POPUP_UNAVAILABLE UNEXPECTED".split(" "));
const OWNER_CODES=new Set("SESSION_PRE_PROBE PROBE_SEND PROBE_TIMEOUT PROBE_INVALID PROBE_EXPIRED SESSION_PRE_INVITE INVITE_HTTP_CONTEXT SESSION_POST_INVITE INVITE_RESPONSE INVITE_SEND CSR_TIMEOUT PEER_CLOSED LOCAL_STOP LOCAL_STOP_UNKNOWN UNEXPECTED".split(" "));
function probeFresh(){return probeChallenge!==null&&performance.now()<probeUntil;}
function requireFresh(){if(!probeFresh()){inviteStep="PROBE_EXPIRED";need(false);}}
function localStop(b){
    if(same(b,{reason:"STOP"},["reason"]))return "LOCAL_STOP";
    if(fields(b,["reason","phase","code"])&&b.reason==="STOP"){
        if(LOCAL_PHASES.has(b.phase)&&LOCAL_CODES.has(b.code))return "LOCAL_"+b.phase.toUpperCase()+"_"+b.code;
        return "LOCAL_STOP_UNKNOWN";
    }
    return null;
}
function need(ok){if(!ok)throw new Error("H312_STOP");}
function fields(o,keys){return !!o&&typeof o==="object"&&!Array.isArray(o)&&
    Object.keys(o).sort().join(",")===keys.slice().sort().join(",");}
function same(a,b,keys){return fields(a,keys)&&fields(b,keys)&&keys.every(k=>a[k]===b[k]);}
function uuid(v){return typeof v==="string"&&UUID.test(v);}
function hex(v){return typeof v==="string"&&HEX.test(v);}
function localOrigin(s){const m=/^http:\/\/127\.0\.0\.1:([1-9][0-9]{0,4})$/.exec(s);
    return !!m&&Number(m[1])<=65535;}
function unix(){return Math.floor(Date.now()/1000);}
function live(){return peer!==null&&window.opener===peer&&!peer.closed;}
function guard(){need(location.protocol==="https:"&&(revoking||(!fault&&live())));}
function mayRevoke(){return !!(session&&scope&&approved&&!revokeAttempted&&!revoking&&
    ((!workAuthorized&&(phase==="active"||fault))||terminalReported));}
function validScope(s){return fields(s,SCOPE)&&session&&project&&s.owner===session.account_id&&s.project===project.id&&
    uuid(s.device)&&s.origin===location.origin&&s.environment===ENV;}
function sameScope(s){return validScope(s)&&same(s,scope,SCOPE);}
function text(id,value){$(id).textContent=value;}
function render(){
    $("session").disabled=busy||fault||phase!=="linked";
    $("link").disabled=busy||fault||phase!=="ready";
    $("mount").disabled=busy||fault||phase!=="active";
    $("revoke").disabled=busy||!mayRevoke();
    $("stop").disabled=fault||!workAuthorized||phase==="complete"||phase==="revoked";
}
function send(type,body){
    guard();
    peer.postMessage({v:1,channel,type,body},peerOrigin);
}
function clearTimer(){if(deadlineTimer!==null){clearTimeout(deadlineTimer);deadlineTimer=null;}}
function waitFor(next,ms,code=null){
    clearTimer();phase=next;deadlineTimer=setTimeout(()=>halt(true,code==="PROBE_TIMEOUT"&&phase!=="probing"?(inviteStep||"PROBE_EXPIRED"):code),ms);
}
function halt(notify=true,code=null){
    if(fault)return;
    const diagnostic=code||inviteStep||"UNEXPECTED";
    const safe=OWNER_CODES.has(diagnostic)||[...LOCAL_PHASES].some(p=>[...LOCAL_CODES].some(c=>diagnostic==="LOCAL_"+p.toUpperCase()+"_"+c));
    fault=true;clearTimer();phase="stop";probeChallenge=null;probeUntil=0;inviteStep=null;
    // A STOP message is a request to stop, NOT proof that the engine drained.
    if(notify&&live())try{peer.postMessage({v:1,channel,type:"stop",body:{reason:"STOP"}},peerOrigin);}catch{}
    // No raw exceptions, certificates, invitation, CSR, session_context or tokens in UI.
    invitation=null;
    text("status","STOP "+(safe?diagnostic:"UNEXPECTED")+". Conserva el estado. No repitas la vinculación ni el montaje.");
    if(workAuthorized&&!terminalReported){
        $("recovery").hidden=false;
        text("recovery",ref?"Solicita al operador de Core cancelar y conciliar este intento exacto. Trabajo "+ref.job_id+
          " · intento "+ref.id+" · generación "+ref.generation+". No revocar hasta conocer parada y terminal.":
          "El estado del trabajo puede ser incierto. El operador de Core debe identificarlo y conciliarlo; no repetir.");
    }
    render();
}
async function raw(path,body){
    guard();
    const options={credentials:"same-origin",cache:"no-store",redirect:"error",signal:AbortSignal.timeout(20000)};
    if(body!==undefined){
        need(session!==null);
        options.method="POST";options.headers={"Content-Type":"application/json"};
        options.body=JSON.stringify({...body,session_context:session.session_context});
    }
    const res=await fetch(path,options);
    guard();
    if(path==="/api/me"&&res.status===401&&body===undefined&&session===null)return null;
    need(res.ok);
    const data=await res.json();
    guard();
    const context=res.headers.get("X-Montara-Session-Context");
    need(path==="/api/me"?data&&context===data.session_context:
        session!==null&&context===session.session_context);
    return data;
}
async function checkSession(initial=false){
    const me=await raw("/api/me");
    if(initial&&me===null)return false;
    need(fields(me,["account_id","session_context"])&&uuid(me.account_id)&&
        typeof me.session_context==="string"&&CODE.test(me.session_context));
    if(initial){need(session===null);session=me;}
    else need(session!==null&&me.account_id===session.account_id&&me.session_context===session.session_context);
    return true;
}
async function api(path,body){
    await checkSession();
    const value=await raw(path,body);
    await checkSession();
    return value;
}
async function operation(fn){
    if(busy||fault)return;
    busy=true;render();
    try{guard();await fn();}catch{halt();}finally{busy=false;render();}
}
async function preflight(){
    need(phase==="linked");
    if(!await checkSession(true)){
        text("status","Inicia sesión y vuelve a comprobarla. Todavía no se ha creado ninguna invitación.");
        return;
    }
    const projects=await api("/api/projects");
    // H3.11 control created one exact project, no recipe/job. Do not silently
    // create another project or adopt an unrelated one.
    need(Array.isArray(projects)&&projects.length===1);
    const p=projects[0];
    need(fields(p,["id","owner_id","name"])&&uuid(p.id)&&p.owner_id===session.account_id&&p.name===PROJECT);
    project=p;phase="ready";
    text("owner","Cuenta autenticada: "+session.account_id);
    text("project","Proyecto: "+PROJECT);
    text("status","Comprueba la cuenta y autoriza vincular el Companion de esta sesión.");
}
$("session").addEventListener("click",()=>operation(preflight));
$("link").addEventListener("click",()=>operation(async()=>{
    need(phase==="ready"&&session&&project);
    inviteStep="SESSION_PRE_PROBE";
    await checkSession();
    guard();
    probeChallenge=Array.from(crypto.getRandomValues(new Uint8Array(32)),x=>x.toString(16).padStart(2,"0")).join("");
    probeUntil=performance.now()+PROBE_BUDGET_MS;
    inviteStep="PROBE_SEND";
    waitFor("probing",PROBE_BUDGET_MS,"PROBE_TIMEOUT");
    send("probe",{challenge:probeChallenge});
    text("status","Comprobando que Companion está disponible. Todavía no se ha creado una invitación.");
}));
async function inviteAfterProbe(body){
    inviteStep="PROBE_INVALID";
    need(phase==="probing"&&fields(body,["challenge"])&&hex(body.challenge)&&body.challenge===probeChallenge);
    requireFresh();
    // The local service has armed the exact ceremony for 20s. Keep our
    // entire handoff inside 10s measured FROM sending the challenge.
    // The timer is advisory; the monotonic fence also covers throttled tabs.
    phase="inviting";render();
    inviteStep="SESSION_PRE_INVITE";
    await checkSession();
    guard();requireFresh();
    inviteStep="INVITE_HTTP_CONTEXT";
    // No extra await between the fence and starting this one mutation.
    const iv=await raw("/api/companion/invite",{project_id:project.id,rotate_device_id:null,consent:true});
    guard();requireFresh();
    inviteStep="SESSION_POST_INVITE";
    await checkSession();
    guard();requireFresh();
    inviteStep="INVITE_RESPONSE";
    need(fields(iv,["invitation","expires_at","scope"])&&typeof iv.invitation==="string"&&CODE.test(iv.invitation)&&
        Number.isSafeInteger(iv.expires_at)&&iv.expires_at>unix()&&iv.expires_at<=unix()+305&&validScope(iv.scope));
    invitation=iv;scope=iv.scope;
    inviteStep="INVITE_SEND";requireFresh();
    send("invite",iv);
    probeChallenge=null;probeUntil=0;
    inviteStep="CSR_TIMEOUT";
    waitFor("csr",Math.max(1,(iv.expires_at-unix())*1000),"CSR_TIMEOUT");
    text("status","Generando y aprobando automáticamente la clave de este Companion.");
}
async function approve(p){
    need(phase==="csr"&&invitation&&invitation.expires_at>unix());
    inviteStep=null;clearTimer();phase="approving";render();
    need(fields(p,["invitation","csr","csr_sha256","confirmation_sha256"])&&p.invitation===invitation.invitation&&
        typeof p.csr==="string"&&p.csr.length<=8192&&/^[\x00-\x7f]+$/.test(p.csr)&&
        p.csr.startsWith("-----BEGIN CERTIFICATE REQUEST-----\n")&&hex(p.csr_sha256)&&hex(p.confirmation_sha256));
    const digest=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(p.csr))),
        x=>x.toString(16).padStart(2,"0")).join("");
    guard();need(digest===p.csr_sha256&&invitation.expires_at>unix());
    const bundle=await api("/api/companion/invite-approve",{...p,consent:true});
    need(fields(bundle,["certificate","certificate_sha256","expires_at","scope"])&&
        typeof bundle.certificate==="string"&&bundle.certificate.length<=8192&&
        bundle.certificate.startsWith("-----BEGIN CERTIFICATE-----\n")&&hex(bundle.certificate_sha256)&&
        Number.isSafeInteger(bundle.expires_at)&&bundle.expires_at>unix()&&bundle.expires_at<=unix()+86460&&
        sameScope(bundle.scope)&&invitation.expires_at>unix());
    approved=true;
    waitFor("hello",Math.max(1,(invitation.expires_at-unix())*1000));
    send("certificate",bundle);invitation=null;
    text("status","Confirmando el vínculo mediante mTLS.");
}
async function activated(s){
    need(phase==="hello"&&approved&&sameScope(s));clearTimer();
    await checkSession();
    phase="active";text("status","Companion vinculado y confirmado. Puedes autorizar el montaje.");
}
$("mount").addEventListener("click",()=>operation(async()=>{
    need(phase==="active"&&scope&&!workAuthorized);
    await checkSession();workAuthorized=true;
    waitFor("media",300000);
    send("prepare-av",{scope});
    text("status","Confirma los tres originales sintéticos y el destino local en Companion.");
}));
function positive(v){return Number.isSafeInteger(v)&&v>0;}
function validMedia(m,index){
    return fields(m,["kind","representation_id","revision","sha256","size_bytes"])&&
        m.kind===["video","video","audio"][index]&&uuid(m.representation_id)&&m.revision===1&&hex(m.sha256)&&
        positive(m.size_bytes)&&m.size_bytes<=32*1024*1024;
}
function sameShot(a,b){return same(a,b,["representation_id","start_ms","end_ms"]);}
async function assign(body){
    need(phase==="media"&&workAuthorized&&fields(body,["scope","representations"])&&sameScope(body.scope));
    const media=body.representations;
    need(Array.isArray(media)&&media.length===3&&media.every(validMedia)&&new Set(media.map(m=>m.representation_id)).size===3);
    clearTimer();phase="assigning";render();
    const [a,b,master]=media.map(m=>m.representation_id);
    const shots=[{representation_id:a,start_ms:0,end_ms:2000},
        {representation_id:b,start_ms:2000,end_ms:4000},{representation_id:a,start_ms:4000,end_ms:6000}];
    const recipe=await api("/api/companion/save-recipe",{project_id:project.id,expected_revision:null,master,shots,consent:true});
    need(fields(recipe,["id","project_id","revision","parent_id","master_representation_id","shots","profile"])&&
        uuid(recipe.id)&&recipe.project_id===project.id&&recipe.revision===1&&recipe.parent_id===null&&
        recipe.master_representation_id===master&&Array.isArray(recipe.shots)&&recipe.shots.length===3&&
        recipe.shots.every((s,i)=>sameShot(s,shots[i]))&&
        same(recipe.profile,{width:1920,height:1080,fps:30,video_codec:"h264",audio_codec:"aac",container:"mp4"},
            ["width","height","fps","video_codec","audio_codec","container"]));
    requestId="h312-"+crypto.randomUUID();
    const job=await api("/api/companion/create-job",{project_id:project.id,key:requestId,recipe_id:recipe.id,consent:true});
    need(fields(job,["id","project_id","state","generation","result","attempt_id","task_id"])&&
        uuid(job.id)&&job.project_id===project.id&&job.state==="queued"&&job.generation===0&&job.result===null&&
        job.attempt_id===null&&uuid(job.task_id));
    jobId=job.id;
    const candidate=await api("/api/companion/claim",{job_id:job.id,consent:true});
    need(fields(candidate,REF)&&candidate.job_id===job.id&&candidate.task_id===job.task_id&&uuid(candidate.id)&&candidate.generation===1);
    ref=candidate;
    const assigned=await api("/api/companion/assign",{device_id:scope.device,ref,request_id:requestId,consent:true});
    need(fields(assigned,["assigned"])&&assigned.assigned===true);
    waitFor("running",300000);
    send("assignment",{scope,ref,request_id:requestId});
    text("status","Montaje asignado. Companion comprobará el intento exacto antes de ejecutarlo.");
}
async function finished(body){
    need(phase==="running"&&fields(body,["scope","ref","receipt_sha256","output_sha256","output_bytes","status"])&&
        sameScope(body.scope)&&same(body.ref,ref,REF)&&hex(body.receipt_sha256)&&hex(body.output_sha256)&&
        positive(body.output_bytes)&&body.status==="succeeded");
    clearTimer();await checkSession();terminalReported=true;phase="complete";
    text("status","Companion comunica publicación local con recibo. Comprueba el vídeo en tu equipo.");
    text("result","Montaje de 6 segundos · MP4 local · "+body.output_bytes+" bytes. Pendiente de reproducción y aceptación humana.");
}
$("revoke").addEventListener("click",async()=>{
    if(busy||!mayRevoke())return;
    // The exact approved scope is sufficient for owner revocation; no local
    // bridge needed. Never retry a revocation with an uncertain response.
    busy=true;revokeAttempted=true;revoking=true;phase="revoking";render();
    try{
        const response=await api("/api/companion/revoke",{device_id:scope.device,consent:true});
        need(fields(response,["revoked"])&&response.revoked===true);
        clearTimer();phase="revoked";
        text("status","Revocación confirmada por Core. Puedes cerrar la sesión de trabajo.");
    }catch{
        fault=true;phase="stop";clearTimer();
        text("status","STOP. Revocación incierta o rechazada. No repetir; solicitar conciliación al operador de Core.");
    }finally{revoking=false;busy=false;render();}
});
$("stop").addEventListener("click",()=>{if(workAuthorized&&!terminalReported&&phase!=="revoked")halt();});
window.addEventListener("message",event=>{
    if(!event.source||event.source!==window.opener||!localOrigin(event.origin))return;
    if(peer&&(event.source!==peer||event.origin!==peerOrigin))return;
    const m=event.data;
    if(!fields(m,["v","channel","type","body"])||m.v!==1||!hex(m.channel)||typeof m.type!=="string")return;
    if(!peer){
        if(fault||phase!=="waiting"||m.type!=="init"||!same(m.body,{device_label:LABEL,mode:"initial"},["device_label","mode"]))return;
        peer=event.source;peerOrigin=event.origin;channel=m.channel;
        phase="linked";text("device","Dispositivo: "+LABEL+" · sesión "+channel.slice(0,8));
        try{send("ready",{});}catch{halt(false);return;}
        void operation(preflight);return;
    }
    if(m.channel!==channel||fault||revoking||phase==="revoked")return;
    if(m.type==="init"){
        // A delayed duplicate of the non-mutating handshake cannot create
        // a second invitation or reset the state. ACK only before mutation.
        if(same(m.body,{device_label:LABEL,mode:"initial"},["device_label","mode"])&&
            ["linked","ready"].includes(phase))try{send("ready",{});}catch{halt(false);}
        return;
    }
    if(m.type==="stop"){const code=localStop(m.body);if(!revoking&&phase!=="revoked")halt(false,code||"LOCAL_STOP_UNKNOWN");return;}
    if(busy){halt();return;}
    const handlers={"probe-ok":inviteAfterProbe,csr:approve,active:activated,media:assign,result:finished};
    if(!Object.prototype.hasOwnProperty.call(handlers,m.type)){halt();return;}
    void operation(()=>handlers[m.type](m.body));
});
setInterval(()=>{
    if(peer&&!fault&&!revoking&&!["complete","revoked"].includes(phase)&&!live())halt(false,"PEER_CLOSED");
},1000);
render();
