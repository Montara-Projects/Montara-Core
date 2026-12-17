"use strict";
// H4.2 isolated donor: H4.1 owner security, G14 frame controls. No local HTTP fetch, credentials, cookies, URLs with secrets,
// media transfer or new Core endpoints. Integrate ONLY under the existing H3 Access.
const $=id=>document.getElementById(id);
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const HEX=/^[0-9a-f]{64}$/;
const CODE=/^[A-Za-z0-9_-]{43}$/;
// Attended synthetic physical scope ONLY. No public activation or production pins.
const ENV="h43-physical";
const LABELS=new Set(["Companion Windows","Companion Mac","Companion laboratorio Linux"]);
let deviceLabel=null,linkMode=null;
const FLOW="ui-flow-v2", ADMISSION="admission-context-v1", PERSISTENT="persistent-v1";
let persistent=false,handshakeCutoff=0,persistentTicket=null;
const admissionProfile=document.body.dataset.admission;
const admissionEnabled=admissionProfile==="admission-v1";
let admissionNegotiated=false,admissionPlan=null,admissionWait=null,admissionAttempted=false,admissionChallenge=null;
let flowV2=false,flowCutoff=0,flowMono=0,flowSerial=0,flowRequest=null,queuedClose=null;
const SCOPE=["owner","project","device","origin","environment"];
const REF=["job_id","id","generation","task_id"];
let peer=null, peerOrigin=null, channel=null;
let session=null, project=null, invitation=null, scope=null, ref=null, requestId=null, jobId=null;
let projectCandidates=[],media=null,saved=null,draft=[],dirty=false,loaded=false,outputDuration=0;
let frameParent=null,mixParent=null,restoreMasterId=null;
let pendingExport=null, exportUntil=0, previewIdentity=null;
let localRecordWait=null;
let originals=null,mixRevision=null,masterBinding=null,pendingMix=null,mixUntil=0,closedPreview=null;
let controls=[];
const EXPORT_BUDGET=60000;
const PROFILE={width:1920,height:1080,fps:30,video_codec:"h264",audio_codec:"aac",container:"mp4"};
// Exact experimental schema2 attestation of the existing pinned Core; this is a
// correlation digest, NOT browser authority. Change only with contract.
const STAGE={id:"stage-frame-v1",renderer_revision:"1fb15f87eb8df9e1ac08123fb7a8e79ffad1c24d",
    engine_revision:"9af275b18535005e36bd289a68ceb4a1d2f6c506",engine_version:"2.6.20",
    platform:"youtube",branding:"none",presentation:"in-content-stage-defaults",
    video_color:"stage-default-matching",video_light:"disabled",edge_fades:"stage-default-audio-video",
    extra_bookends:false,manual_effects:false,neutral:false,master:"continuous-from-zero-full-content-coverage",
    padding:"preserve-mux-policy-no-missing-content"};
const PROFILE_KEYS=Object.keys(PROFILE), RECIPE_KEYS=["id","project_id","revision","parent_id","master_representation_id","shots","profile","schema"];
const FIXTURE_FRAMES=180, SONG_MAX_FRAMES=23400;
let sourceUnits=null,songBudget=0;
function songFrames(){return persistent&&mixRevision?mixRevision.plan.sample_count/1600:FIXTURE_FRAMES;}
function phaseBudget(frames){need(Number.isSafeInteger(frames)&&frames>0&&frames<=SONG_MAX_FRAMES);return (Math.ceil(4*frames/30)+300)*1000;}
function enoughSongTime(frames,extra=0){return !persistent||flowRemaining()>phaseBudget(frames)+120000+extra;}
function keepEditForReadmission(){text("status","No queda margen para iniciar esta operación y cerrarla. Conserva la revisión; cierra Companion y vuelve a admitir el mismo vínculo en reposo.");}
let phase="waiting", busy=false, fault=false, workAuthorized=false, approved=false;
let terminalReported=false, revokeAttempted=false, revoking=false;
let deadlineTimer=null;
// One user click, one challenge, one bounded invite attempt. No polling.
const PROBE_BUDGET_MS=10000;
let probeChallenge=null, probeUntil=0, inviteStep=null;
const LOCAL_PHASES=new Set("idle info ready armed preparing csr confirming active registering media running result delivered stop opening handshake probing consent".split(" "));
const LOCAL_CODES=new Set("HANDOFF_TIMEOUT WINDOW_CLOSED PROBE_WINDOW PROBE_EXPIRED PROBE_STATE PROBE_LOCK PROFILE_EXISTS INVITE_WINDOW INVITE_INVALID SCOPE_MISMATCH BEGIN_LOCK PROFILE_CREATE PROFILE_PREPARE RPC_PROTOCOL RPC_NETWORK RPC_HTTP RPC_MAC RPC_RESPONSE LOCAL_STATE OWNER_STOP POPUP_UNAVAILABLE UNEXPECTED PREVIEW_REQUEST PREVIEW_CONSENT PREVIEW_STOP PREVIEW_CLOSE PREVIEW_EXPIRED PREVIEW_MEDIA PREVIEW_RECHECK PREVIEW_OPEN_TIMEOUT EXPORT_PREPARE_TIMEOUT EXPORT_REQUEST EXPORT_CONSENT EXPORT_READY FLOW_PROTOCOL".split(" "));
const OWNER_CODES=new Set("SESSION_PRE_PROBE PROBE_SEND PROBE_TIMEOUT PROBE_INVALID PROBE_EXPIRED SESSION_PRE_INVITE INVITE_HTTP_CONTEXT SESSION_POST_INVITE INVITE_RESPONSE INVITE_SEND CSR_TIMEOUT PEER_CLOSED LOCAL_STOP LOCAL_STOP_UNKNOWN MASTER_NOT_CURRENT UNEXPECTED RESUME_SESSION RESUME_HELLO RESUME_SESSION_POST PREVIEW_REQUEST PREVIEW_OPEN_TIMEOUT PREVIEW_READY_SESSION PREVIEW_STOP_SESSION_PRE PREVIEW_STOP_SEND PREVIEW_CLOSE_TIMEOUT PREVIEW_CLOSE_ACK PREVIEW_STOP_SESSION_POST PREVIEW_CLOSE_UNCERTAIN PREVIEW_AUTHORITY_CHANGED EXPORT_REQUEST EXPORT_PREPARE_TIMEOUT EXPORT_READY FLOW_PROTOCOL FLOW_WINDOW_CLOSED ADMISSION_CONTEXT ADMISSION_PENDING".split(" "));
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
    ((!workAuthorized&&(["active","mix-choice","song-choice","editing"].includes(phase)||fault))||terminalReported));}
function validScope(s){return fields(s,SCOPE)&&session&&project&&s.owner===session.account_id&&s.project===project.id&&
    uuid(s.device)&&s.origin===location.origin&&s.environment===ENV;}
function sameScope(s){return validScope(s)&&same(s,scope,SCOPE);}
function text(id,value){$(id).textContent=value;}
function render(){
    $("session").disabled=busy||fault||phase!=="linked";
    $("choose-project").disabled=busy||fault||phase!=="choose";
    $("project-select").disabled=busy||fault||phase!=="choose";
    $("link").disabled=busy||fault||phase!=="ready";
    $("footage").hidden=!(["active","media","mix-choice","mix-preparing","mix-assigning","mix-running","mix-restoring","song-choice","editing","preview-consent","preview-requested","preview-active","preview-stopping","export-consent","export-preparing","assigning","running","complete"].includes(phase));
    $("mix").hidden=!(["mix-choice","mix-preparing","mix-assigning","mix-running","mix-restoring","song-choice","editing","preview-consent","preview-requested","preview-active","preview-stopping","export-consent","export-preparing","assigning","running","complete"].includes(phase));
    $("cameras").hidden=!(["song-choice","editing","preview-consent","preview-requested","preview-active","preview-stopping","export-consent","export-preparing","assigning","running","complete"].includes(phase));
    $("frames").hidden=!(["editing","preview-consent","preview-requested","preview-active","preview-stopping","export-consent","export-preparing","assigning","running","complete"].includes(phase));
    $("mount").disabled=busy||fault||phase!=="active";
    $("useMix").disabled=busy||fault||phase!=="mix-choice";
    $("changeMix").disabled=busy||fault||phase!=="editing"||!mixRevision||!!previewIdentity;
    for(const element of $("strips").querySelectorAll("input,select,button"))element.disabled=busy||fault||phase!=="mix-choice";
    $("continueCameras").disabled=busy||fault||phase!=="song-choice";
    const editing=!busy&&!fault&&phase==="editing";
    const currentMaster=masterIsCurrent();
    $("save").disabled=!editing||!dirty||!currentMaster;
    text("framesHint",mixRevision&&masterBinding&&!currentMaster?
        "Máster histórico: puedes consultar la receta y su previa guardada. Para guardar o exportar, cambia la mezcla explícitamente.":"");
    $("reopen").disabled=!editing||!saved||!masterBinding||saved.master_representation_id!==masterBinding.representation_id;
    $("renderFrames").disabled=!editing||!currentMaster||!saved||dirty||!loaded||!closedPreview||closedPreview.recipe_revision_id!==saved.id;
    $("preview").disabled=!editing||!saved||dirty||!loaded;
    $("preview-stop").disabled=busy||fault||phase!=="preview-active";
    for(const id of ["musicCuts","frameGrid"])for(const element of $(id).querySelectorAll("input,select,button"))element.disabled=!editing;
    $("revoke").disabled=busy||!mayRevoke();
    $("stop").disabled=fault||!workAuthorized||phase==="complete"||phase==="revoked";
}
function send(type,body){
    guard();
    peer.postMessage({v:1,channel,type,body},peerOrigin);
}
function clearTimer(){if(deadlineTimer!==null){clearTimeout(deadlineTimer);deadlineTimer=null;}}
function flowRemaining(){return Math.min(flowCutoff*1000-Date.now(),flowMono-performance.now());}
function newFlow(kind,choice){
    need(flowV2&&flowRemaining()>0&&!flowRequest);
    const q={...choice,serial:++flowSerial};
    flowRequest={kind,choice:q};return q;
}
function flowBase(b){return {scope:b.scope,recipe_revision_id:b.recipe_revision_id,snapshot_sha256:b.snapshot_sha256};}
function sameFlow(b,extra=[]){
    return flowRequest&&fields(b,["scope","recipe_revision_id","snapshot_sha256","serial",...extra])&&
        b.serial===flowRequest.choice.serial&&sameCorrelation(flowBase(b),flowBase(flowRequest.choice));
}
function waitHuman(next){need(flowRemaining()>0);waitFor(next,Math.max(1,flowRemaining()),"FLOW_WINDOW_CLOSED");}
function waitTechnical(next,budget,code){
    need(flowRemaining()>0);waitFor(next,Math.min(budget,flowRemaining()),code);
}
function waitFor(next,ms,code=null){
    clearTimer();phase=next;deadlineTimer=setTimeout(()=>halt(true,code==="PROBE_TIMEOUT"&&phase!=="probing"?(inviteStep||"PROBE_EXPIRED"):code),ms);
}
function halt(notify=true,code=null){
    if(fault)return;
    if(localRecordWait){const p=localRecordWait;localRecordWait=null;clearTimeout(p.timer);p.reject(new Error("LOCAL_RECORD_STOP"));}
    if(admissionWait){const p=admissionWait;admissionWait=null;clearTimeout(p.timer);p.reject(new Error("ADMISSION_CONTEXT"));}
    const diagnostic=code||(["ready","probing","inviting","csr","approving","hello"].includes(phase)?inviteStep:null)||"UNEXPECTED";
    const safe=OWNER_CODES.has(diagnostic)||[...LOCAL_PHASES].some(p=>[...LOCAL_CODES].some(c=>diagnostic==="LOCAL_"+p.toUpperCase()+"_"+c));
    fault=true;clearTimer();phase="stop";probeChallenge=null;probeUntil=0;inviteStep=null;
    queuedClose=null;flowRequest=null;closedPreview=null;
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
async function prepareAdmission(){
    if(!admissionEnabled)return;
    inviteStep="ADMISSION_CONTEXT";
    const p=await api("/api/companion/admission-context",{project_id:project.id});
    const keys=["schema","window_id","project_id","association_id","mode","device_id"];
    need(fields(p,persistent?[...keys,"service_mode","challenge","challenge_until"]:keys)&&p.schema===1&&
        uuid(p.window_id)&&p.project_id===project.id&&uuid(p.association_id)&&p.mode===linkMode&&
        (p.mode==="initial"?p.device_id===null:uuid(p.device_id)));
    if(persistent)need(p.service_mode===PERSISTENT&&p.mode==="existing"&&hex(p.challenge)&&Number.isSafeInteger(p.challenge_until)&&p.challenge_until>unix()&&p.challenge_until<=unix()+300);
    if(admissionNegotiated){
        const local=await new Promise((resolve,reject)=>{
            need(!admissionWait);
            const timer=setTimeout(()=>{admissionWait=null;reject(new Error("ADMISSION_CONTEXT"));},10000);
            admissionWait={resolve,reject,timer};
            try{send("admission-context-request",{});}catch(e){clearTimeout(timer);admissionWait=null;reject(e);}
        });
        need(fields(local,persistent?["service_mode","owner","project","association_id","mode","device_id"]:["window_id","owner","project","association_id","mode","device_id"])&&
            local.owner===session.account_id&&local.project===project.id&&
            (persistent?["service_mode","association_id","mode","device_id"]:["window_id","association_id","mode","device_id"]).every(k=>local[k]===p[k]));
    }else{
        // Only the already installed Windows existing path has no local
        // descriptor negotiation. Label is UX, never Core authority.
        need(linkMode==="existing"&&deviceLabel==="Companion Windows");
    }
    await checkSession();guard();admissionPlan=Object.freeze({...p});inviteStep=null;
}
async function admitDevice(device){
    if(!admissionEnabled)return;
    inviteStep="ADMISSION_PENDING";
    need(admissionPlan&&!admissionAttempted&&hex(admissionChallenge)&&uuid(device)&&
         admissionPlan.project_id===project.id&&admissionPlan.mode===linkMode&&
         (linkMode==="initial"||admissionPlan.device_id===device));
    admissionAttempted=true;
    const {challenge_until,...plan}=admissionPlan;
    const r=await api("/api/companion/admission",{...plan,device_id:device,challenge:admissionChallenge,consent:true});
    if(persistent){
        need(fields(r,["schema","status","session_until"])&&r.schema===1&&r.status==="pending"&&Number.isSafeInteger(r.session_until)&&r.session_until>unix()+360&&r.session_until<=unix()+28800);
        persistentTicket={service_mode:PERSISTENT,window_id:plan.window_id,association_id:plan.association_id,device_id:device,
            challenge:admissionChallenge,challenge_until,session_until:r.session_until};
    }else need(same(r,{schema:1,status:"pending"},["schema","status"]));guard();
    if(flowV2)need(flowRemaining()>0);
}
async function operation(fn,code=null){
    if(busy||fault)return;
    busy=true;render();
    try{guard();await fn();}catch{halt(true,code);}finally{
        busy=false;render();
        if(!fault&&queuedClose){const b=queuedClose;queuedClose=null;
            if(flowRequest&&sameFlow(b,["outcome"]))void operation(()=>previewStoppedV2(b),"PREVIEW_CLOSE_ACK");
        }
    }
}
async function preflight(){
    need(phase==="linked");
    if(!await checkSession(true)){
        text("status","Inicia sesión y vuelve a comprobarla. Todavía no se ha creado ninguna invitación.");
        return;
    }
    const projects=await api("/api/projects");
    need(Array.isArray(projects)&&projects.every(p=>fields(p,["id","owner_id","name"])&&uuid(p.id)&&
        p.owner_id===session.account_id&&typeof p.name==="string"));
    need(projects.length>0&&new Set(projects.map(p=>p.id)).size===projects.length);
    projectCandidates=projects;
    const select=$("project-select");select.replaceChildren();
    if(projects.length>1){
        const placeholder=document.createElement("option");placeholder.value="";placeholder.textContent="Selecciona un proyecto";
        select.append(placeholder);
    }
    for(const p of projects){
        const option=document.createElement("option");option.value=p.id;option.textContent=p.name;select.append(option);
    }
    phase="choose";
    text("owner","Cuenta autenticada: "+session.account_id);
    text("status","Elige expresamente el proyecto autorizado en Companion.");
}
$("session").addEventListener("click",()=>operation(preflight));
$("choose-project").addEventListener("click",()=>operation(async()=>{
    need(phase==="choose"&&session);
    const chosen=projectCandidates.find(p=>p.id===$("project-select").value);need(chosen);
    const all=await api("/api/projects");
    need(Array.isArray(all)&&all.every(p=>fields(p,["id","owner_id","name"])&&uuid(p.id)&&p.owner_id===session.account_id));
    const matches=all.filter(p=>p.id===chosen.id);
    need(matches.length===1&&canonical(matches[0])===canonical(chosen));
    project=matches[0];
    frameParent=await latestFrame();
    try{if(!persistent)await prepareAdmission();}catch{halt(true,"ADMISSION_CONTEXT");return;}
    phase="ready";
    text("project","Proyecto: "+project.name);
    text("link",linkMode==="existing"?"Reabrir vínculo existente":"Vincular Companion");
    text("status","Proyecto elegido. Autoriza el vínculo; el histórico se conserva.");
}));
$("link").addEventListener("click",event=>operation(async()=>{
    need(phase==="ready"&&session&&project);
    if(admissionEnabled){
        need(event.isTrusted&&document.visibilityState==="visible"&&document.hasFocus()&&!admissionChallenge);
        if(persistent){await prepareAdmission();admissionChallenge=admissionPlan.challenge;}
        else{need(admissionPlan);admissionChallenge=Array.from(crypto.getRandomValues(new Uint8Array(32)),x=>x.toString(16).padStart(2,"0")).join("");}
    }
    inviteStep=linkMode==="existing"?"RESUME_SESSION":"SESSION_PRE_PROBE";
    await checkSession();
    if(linkMode==="existing"){
        if(admissionEnabled)await admitDevice(admissionPlan.device_id);
        inviteStep="RESUME_HELLO";
        waitFor("hello",20000,"RESUME_HELLO");send("resume",{owner:session.account_id,project:project.id,...(persistent?{admission:persistentTicket}:{})});
        text("status","Verificando vínculo existente sin invitar ni renovar.");return;
    }
    guard();
    probeChallenge=Array.from(crypto.getRandomValues(new Uint8Array(32)),x=>x.toString(16).padStart(2,"0")).join("");
    probeUntil=performance.now()+PROBE_BUDGET_MS;
    inviteStep="PROBE_SEND";
    waitFor("probing",PROBE_BUDGET_MS,"PROBE_TIMEOUT");
    send("probe",{challenge:probeChallenge,owner:session.account_id,project:project.id});
    text("status","Comprobando que Companion está disponible. Todavía no se ha creado una invitación.");
}));
async function inviteAfterProbe(body){
    inviteStep="PROBE_INVALID";
    need(phase==="probing"&&fields(body,["challenge","owner","project"])&&hex(body.challenge)&&body.challenge===probeChallenge&&body.owner===session.account_id&&body.project===project.id);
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
    if(admissionEnabled){
        await admitDevice(bundle.scope.device);
        need(invitation&&invitation.expires_at>unix());
    }
    approved=true;
    waitFor("hello",Math.max(1,(invitation.expires_at-unix())*1000));
    send("certificate",bundle);invitation=null;
    text("status","Confirmando el vínculo mediante mTLS.");
}
async function activated(s){
    need(phase==="hello"&&!persistent);
    if(linkMode==="existing"){inviteStep="RESUME_SESSION_POST";need(validScope(s));scope=s;approved=true;}
    need(approved&&sameScope(s));clearTimer();
    await checkSession();
    inviteStep=null;phase="active";text("status","Companion vinculado y confirmado. Prepara las fuentes locales.");
}
async function activatedPersistent(b){
    need(persistent&&phase==="hello"&&persistentTicket&&fields(b,["scope","window_id","session_until"])&&
        validScope(b.scope)&&b.scope.device===persistentTicket.device_id&&b.window_id===persistentTicket.window_id&&
        b.session_until===persistentTicket.session_until&&b.session_until>unix()+5);
    clearTimer();await checkSession();scope=b.scope;approved=true;
    flowCutoff=b.session_until-5;flowMono=performance.now()+flowCutoff*1000-Date.now();
    persistentTicket=null;inviteStep=null;phase="active";
    text("status","Vínculo existente autenticado por mTLS. Selecciona tus originales.");
    text("footageHint","Elige los archivos en Companion. Las copias verificadas y el resultado quedan en tu equipo.");
}
$("mount").addEventListener("click",()=>operation(async()=>{
    need(phase==="active"&&scope&&!workAuthorized);
    await checkSession();
    waitFor("media",persistent?Math.max(1,flowRemaining()):300000);
    send("prepare-av",{scope});
    text("status","Confirma las dos cámaras, las dos pistas PCM y el destino local en Companion.");
}));
function positive(v){return Number.isSafeInteger(v)&&v>0;}
function validMedia(m,index){
    return fields(m,["kind","representation_id","revision","sha256","size_bytes"])&&
        m.kind===["video","video","audio","audio"][index]&&uuid(m.representation_id)&&m.revision===1&&hex(m.sha256)&&
        positive(m.size_bytes)&&m.size_bytes<=(persistent?(index<2?songBudget:Math.min(songBudget,2**32-1)):32*1024*1024);
}
function canonical(v){
    if(Array.isArray(v))return "["+v.map(canonical).join(",")+"]";
    if(v!==null&&typeof v==="object")return "{"+Object.keys(v).sort().map(k=>JSON.stringify(k)+":"+canonical(v[k])).join(",")+"}";
    return JSON.stringify(v);
}
function shotDuration(shots){return shots.reduce((n,s)=>n+s.frame_count,0);}
function editorContext(){return {songFrames:songFrames(),sourceFrames:Object.fromEntries(media.slice(0,2).map(m=>[m.representation_id,persistent?sourceUnits[m.representation_id]:FIXTURE_FRAMES])),...(persistent?{profile:"stage-frame-song-v1"}:{})};}
function validShots(shots){return !!media&&FrameEditor.validate(shots,editorContext());}
function validFrameHistory(r){
    return (fields(r,RECIPE_KEYS)||fields(r,RECIPE_KEYS.filter(k=>k!=="schema")))&&
        (r.schema===undefined||r.schema===1||r.schema===2)&&uuid(r.id)&&r.project_id===project.id&&
        positive(r.revision)&&(r.revision===1?r.parent_id===null:uuid(r.parent_id));
}
async function latestFrame(){
    const latest=await api("/api/projects/"+project.id+"/recipe");
    if(latest===null)return null;
    need(validFrameHistory(latest));
    const exact=await api("/api/recipes/"+latest.id);
    need(validFrameHistory(exact)&&canonical(exact)===canonical(latest));
    return exact;
}
function validRecipe(r){
    return fields(r,RECIPE_KEYS)&&r.schema===2&&uuid(r.id)&&r.project_id===project.id&&positive(r.revision)&&
        (r.revision===1?r.parent_id===null:uuid(r.parent_id))&&r.master_representation_id===media[2].representation_id&&
        validShots(r.shots)&&same(r.profile,PROFILE,PROFILE_KEYS);
}
function editNotice(s){text("edit-status",s);}
function draw(){
    FrameEditor.mount($("musicCuts"),$("frameGrid"),draft,editorContext(),{
        disabled:()=>busy||fault||phase!=="editing",
        change:next=>{need(validShots(next));draft=next;dirty=!saved||saved.master_representation_id!==masterBinding.representation_id||canonical(draft)!==canonical(saved.shots);loaded=!!saved;closedPreview=null;draw();},
        seek:tick=>{const s=FrameEditor.sourceAt(draft,tick);if(s)editNotice("Canción f"+tick+" · plano "+(s.index+1)+" · fuente f"+s.source_frame+" (posición de edición, no previa).");},
        status:s=>text("musicCutStatus",s)
    });
    text("revision",saved?"Revisión guardada "+saved.revision:"Sin revisión guardada");render();
}
function useRecipe(r){need(validRecipe(r));saved=r;draft=r.shots.map(s=>({...s}));dirty=false;loaded=true;closedPreview=null;draw();}
function validBinding(b,r){
    return fields(b,["representation_id","mix_revision_id","mix_plan_sha256","sha256","size_bytes"])&&
        uuid(b.representation_id)&&b.mix_revision_id===r.id&&b.mix_plan_sha256===r.mix_plan_sha256&&
        hex(b.sha256)&&positive(b.size_bytes)&&b.size_bytes<=(r.plan?.profile==="mix-pcm-song-v1"?320*1024*1024:32*1024*1024);
}
function validMixHistory(r){
    return fields(r,["id","project_id","revision","parent_id","device_id","plan","mix_plan_sha256","binding"])&&
        uuid(r.id)&&r.project_id===project.id&&uuid(r.device_id)&&positive(r.revision)&&
        (r.revision===1?r.parent_id===null:uuid(r.parent_id))&&hex(r.mix_plan_sha256)&&r.plan&&
        r.plan.mix_revision_id===r.id&&r.plan.sample_rate===48000&&Number.isSafeInteger(r.plan.song_start_sample)&&
        positive(r.plan.sample_count)&&Array.isArray(r.plan.tracks)&&r.plan.tracks.length===2&&
        (r.binding===null||validBinding(r.binding,r));
}
function validMix(r){
    return validMixHistory(r)&&r.device_id===scope.device&&(persistent?
        r.plan.profile==="mix-pcm-song-v1"&&r.plan.sample_count%1600===0&&r.plan.sample_count<=SONG_MAX_FRAMES*1600&&
        r.plan.song_start_sample>=0&&r.plan.song_start_sample+r.plan.sample_count<=48000*86400:
        r.plan.song_start_sample===0&&r.plan.sample_count===FIXTURE_FRAMES*1600);
}
async function latestMix(){
    const latest=await api("/api/companion/get-mix-recipe",{project_id:project.id,mix_revision_id:null,consent:true});
    if(latest===null)return null;
    need(validMixHistory(latest));
    const exact=await api("/api/companion/get-mix-recipe",{project_id:project.id,mix_revision_id:latest.id,consent:true});
    need(validMixHistory(exact)&&canonical(exact)===canonical(latest));return exact;
}
// The exact retained master is valid for historical viewing/preview, but
// Core requires the latest complete MIX for new frame recipes and jobs.
function masterIsCurrent(){
    return !!(mixRevision&&masterBinding&&mixParent&&validMix(mixRevision)&&
        validBinding(masterBinding,mixRevision)&&canonical(mixRevision.binding)===canonical(masterBinding)&&
        canonical(mixParent)===canonical(mixRevision));
}
async function refreshCurrentMaster(){
    const latest=await latestMix(); // latest plus exact ID readback, not a local guess
    need(latest!==null&&mixRevision&&masterBinding);
    // A changed immutable revision with the same ID is not a normal historical transition.
    if(latest.id===mixRevision.id)need(canonical(latest)===canonical(mixRevision));
    mixParent=latest; // CAS parent only; never replace the retained master or the cuts.
    return masterIsCurrent();
}
function drawMix(){
    $("strips").replaceChildren();
    controls.forEach((c,i)=>{
        const strip=document.createElement("div");strip.className="strip";
        const label=document.createElement("label");label.textContent="Pista "+(i+1)+" · "+c.role+" · ajuste dB ";
        const gain=document.createElement("input");gain.type="range";gain.min="-60";gain.max="12";gain.step="1";
        gain.id="mix-fader-"+i;gain.value=String(c.fader_db);
        const value=document.createElement("output");value.textContent=gain.value+" dB";
        gain.addEventListener("input",()=>{if(phase!=="mix-choice"||busy||fault)return;c.fader_db=Number(gain.value);value.textContent=gain.value+" dB";});
        const mute=document.createElement("input");mute.type="checkbox";mute.id="mix-mute-"+i;mute.checked=c.mute;
        mute.addEventListener("change",()=>{if(phase==="mix-choice"&&!busy&&!fault)c.mute=mute.checked;});
        const muteLabel=document.createElement("label");muteLabel.textContent=" Silenciar ";muteLabel.append(mute);
        label.append(gain,value);strip.append(label,muteLabel);
        if(persistent){const offset=document.createElement("input");offset.type="number";offset.step="1";offset.min=String(-48000*86400);offset.max=String(48000*86400);offset.value=String(c.offset_samples);const l=document.createElement("label");l.textContent=" Desfase (muestras a 48 kHz) ";l.append(offset);offset.oninput=()=>{if(phase==="mix-choice"&&!busy&&!fault)c.offset_samples=offset.value===""?NaN:offset.valueAsNumber;};strip.append(l);}
        $("strips").append(strip);
    });render();
}
async function receiveMedia(body){
    const keys=linkMode==="existing"?["scope","representations","recovery"]:["scope","representations"];
    need(phase==="media"&&fields(body,persistent?[...keys,"song"]:keys)&&sameScope(body.scope));
    const rows=body.representations;
    if(persistent){
        const q=body.song;need(fields(q,["profile","budget_bytes","sources"])&&q.profile==="full-song-v1"&&positive(q.budget_bytes)&&Array.isArray(q.sources)&&q.sources.length===4&&Array.isArray(rows)&&rows.length===4);
        songBudget=q.budget_bytes;sourceUnits=Object.create(null);
        for(const [i,m] of q.sources.entries()){
            need(fields(m,["representation_id","sha256","size_bytes","kind","units"])&&rows[i]&&["representation_id","sha256","size_bytes","kind"].every(k=>m[k]===rows[i][k])&&positive(m.units)&&m.units<=(i<2?86400*30:86400*48000));
            sourceUnits[m.representation_id]=m.units;
        }
        need(rows.reduce((n,r)=>n+r.size_bytes,0)<=songBudget);
        $("song-window").hidden=false;
        const n=q.sources[2].units;
        $("song-length").value=n===q.sources[3].units&&n%1600===0&&n/1600<=SONG_MAX_FRAMES?String(n/1600):"";
        $("song-start").value="0";$("song-tail").checked=false;
    }
    need(Array.isArray(rows)&&rows.length===4&&rows.every(validMedia)&&new Set(rows.map(m=>m.representation_id)).size===4);
    clearTimer();originals=rows;
    if(linkMode==="existing"&&body.recovery!==null){
        const x=body.recovery;
        need(fields(x,["ref","request_id","state","journal"])&&(x.ref===null&&x.state==="unknown"||
             fields(x.ref,REF)&&uuid(x.ref.id)&&uuid(x.ref.job_id)&&uuid(x.ref.task_id)&&positive(x.ref.generation))&&
             typeof x.request_id==="string"&&x.request_id.startsWith("h42-")&&uuid(x.request_id.slice(4))&&typeof x.journal==="boolean"&&
             ["unknown","running","succeeded","failed","cancelled","interrupted","superseded"].includes(x.state));
        ref=x.ref;requestId=x.request_id;jobId=ref?.job_id??null;workAuthorized=true;
        halt(false);text("recovery",ref?"Core comunica "+x.state+" para el intento "+ref.id+" · trabajo "+ref.job_id+". "+
            (x.journal?"Diario local exacto presente.":"No hay diario local de ejecución.")+" Conservar y conciliar; no repetir.":
            "Solicitud local pendiente sin referencia completa. El operador de Core debe conciliar la clave exacta "+requestId+". No repetir.");
        return;
    }
    mixParent=await latestMix();phase="mix-choice";
    $("videoFiles").replaceChildren();$("audioFiles").replaceChildren();
    rows.forEach((m,i)=>{const li=document.createElement("li");li.textContent=(i<2?"Cámara "+(i+1):"Pista PCM "+(i-1))+(persistent?" · "+(sourceUnits[m.representation_id]/(i<2?30:48000)).toFixed(3)+" s":"")+" · "+m.size_bytes+" bytes";$(i<2?"videoFiles":"audioFiles").append(li);});
    controls=rows.slice(2).map((m,i)=>MixLevels.prepare({representation_id:m.representation_id,offset_samples:0,
          role:i===0?"bass":"keys",auto_gain_db:0,fader_db:0,mute:false}));
    drawMix();
    if(linkMode==="existing"&&frameParent!==null&&frameParent.schema===2&&(!persistent||frameParent.shots.every(s=>originals.slice(0,2).some(x=>x.representation_id===s.representation_id)))){
        // Reopening a saved recipe must not substitute the latest MIX.
        // Old sources from a different device are never silently remapped.
        need(uuid(frameParent.master_representation_id)&&Array.isArray(frameParent.shots)&&
             frameParent.shots.every(s=>originals.slice(0,2).some(x=>x.representation_id===s.representation_id)));
        restoreMasterId=frameParent.master_representation_id;
        waitFor("mix-restoring",20000);
        send("restore-master",{scope,representation_id:restoreMasterId});
        text("status","Comprobando el máster exacto de la revisión guardada.");return;
    }
    if(linkMode==="existing"&&mixParent&&validMix(mixParent)&&mixParent.binding!==null&&(!persistent||mixParent.plan.tracks.every(t=>originals.slice(2).some(x=>x.representation_id===t.representation_id)))){
        const r=mixParent;
        need(r.plan.tracks.every(t=>originals.slice(2).some(x=>x.representation_id===t.representation_id&&x.sha256===t.sha256&&x.size_bytes===t.size_bytes))&&
            new Set(r.plan.tracks.map(t=>t.representation_id)).size===2);
        // No new mix/save/job: independently verify the retained master locally.
        waitFor("mix-restoring",20000);send("restore-mix",{...mixCorrelation(r),binding:r.binding});
        text("status","Comprobando el máster guardado de este mismo vínculo.");return;
    }
    text("status","Fuentes consentidas. Configura la mezcla de dos pistas; el máster será derivado y autorizado por Core.");
}
async function mixRestored(body){
    need(phase==="mix-restoring"&&fields(body,["scope","mix_revision_id","mix_plan_sha256","binding"])&&
         sameScope(body.scope)&&uuid(body.mix_revision_id)&&hex(body.mix_plan_sha256));
    if(restoreMasterId!==null)need(body.binding?.representation_id===restoreMasterId);
    else need(mixParent&&validMix(mixParent)&&body.mix_revision_id===mixParent.id&&
              body.mix_plan_sha256===mixParent.mix_plan_sha256&&canonical(body.binding)===canonical(mixParent.binding));
    const exact=await getMix(body.mix_revision_id);
    need(exact.mix_plan_sha256===body.mix_plan_sha256&&validBinding(body.binding,exact)&&
         canonical(exact.binding)===canonical(body.binding)&&
         exact.plan.tracks.every(t=>originals.slice(2).some(x=>x.representation_id===t.representation_id&&x.sha256===t.sha256&&x.size_bytes===t.size_bytes))&&
         new Set(exact.plan.tracks.map(t=>t.representation_id)).size===2);
    clearTimer();mixRevision=exact;masterBinding=exact.binding;restoreMasterId=null;
    // Preserve controls of these exact IDs; no association by filename or hash.
    controls=originals.slice(2).map(m=>{
        const t=exact.plan.tracks.find(x=>x.representation_id===m.representation_id);need(t);
        return MixLevels.prepare({representation_id:m.representation_id,offset_samples:t.offset_samples,
            role:t.role,auto_gain_db:0,fader_db:t.fader_db,mute:t.mute});
    });
    media=[...originals.slice(0,2),{kind:"audio",revision:1,representation_id:masterBinding.representation_id,
          sha256:masterBinding.sha256,size_bytes:masterBinding.size_bytes}];
    if(persistent){$("song-length").value=String(exact.plan.sample_count/1600);$("song-start").value=String(exact.plan.song_start_sample);}
    phase="song-choice";text("mixStatusText","Máster existente verificado sin repetir mezcla.");
    text("status","Reabre la revisión guardada de cámara y fotogramas.");
}
function mixCorrelation(r){return {scope,mix_revision_id:r.id,mix_plan_sha256:r.mix_plan_sha256};}
function sameMix(b,c){return c&&fields(b,["scope","mix_revision_id","mix_plan_sha256"])&&sameScope(b.scope)&&
    b.mix_revision_id===c.mix_revision_id&&b.mix_plan_sha256===c.mix_plan_sha256;}
async function getMix(id){
    const r=await api("/api/companion/get-mix-recipe",{project_id:project.id,mix_revision_id:id,consent:true});
    need(validMix(r)&&r.id===id);return r;
}
$("useMix").addEventListener("click",()=>operation(async()=>{
    need(phase==="mix-choice"&&originals&&!previewIdentity&&!workAuthorized);
    const parent=mixParent;
    // Historical parent is authority for CAS, not an executable revision.
    need(canonical(await latestMix())===canonical(parent));
    const tracks=controls.map(c=>({representation_id:c.representation_id,offset_samples:c.offset_samples,
      role:c.role,fader_db:MixLevels.offset(c),mute:c.mute}));
    let frames=FIXTURE_FRAMES,start=0;
    if(persistent){
        frames=$("song-length").valueAsNumber;start=$("song-start").valueAsNumber;
        const end=start+frames*1600;
        if(!Number.isSafeInteger(frames)||frames<1||frames>SONG_MAX_FRAMES||!Number.isSafeInteger(start)||start<0||end>48000*86400||
            !tracks.every(t=>Number.isSafeInteger(t.offset_samples)&&Math.abs(t.offset_samples)<=48000*86400)){
            text("mixStatusText","Introduce el intervalo real de canción y desfases enteros; no se redondeará.");return;
        }
        const intervals=tracks.filter(t=>!t.mute).map(t=>[Math.max(start,t.offset_samples),Math.min(end,t.offset_samples+sourceUnits[t.representation_id])]).filter(x=>x[1]>x[0]).sort((a,b)=>a[0]-b[0]);
        let cursor=start;for(const [a,b] of intervals){if(a>cursor)break;cursor=Math.max(cursor,b);}
        if(cursor<end&&!(end-cursor<=1599&&$("song-tail").checked)){
            text("mixStatusText","Las pistas activas no cubren la canción. Ajusta el intervalo o los desfases; sólo se permite una cola explícita de hasta 1599 muestras.");return;
        }
        if(originals.slice(0,2).reduce((n,m)=>n+sourceUnits[m.representation_id],0)<frames){
            text("mixStatusText","Cobertura de cámaras insuficiente para la duración elegida.");return;
        }
        if(!enoughSongTime(frames,60000)){keepEditForReadmission();return;}
    }
    const r=await api("/api/companion/save-mix-recipe",{project_id:project.id,expected_revision:parent?parent.id:null,
         device_id:scope.device,song_start_sample:start,sample_count:frames*1600,tracks,consent:true});
    need(validMix(r)&&r.plan.song_start_sample===start&&r.plan.sample_count===frames*1600&&r.binding===null&&r.parent_id===(parent?parent.id:null)&&r.revision===(parent?parent.revision+1:1));
    for(const t of tracks){
        const x=r.plan.tracks.find(v=>v.representation_id===t.representation_id),source=originals.find(v=>v.representation_id===t.representation_id);
        need(x&&source&&Object.keys(t).every(k=>x[k]===t[k])&&x.sha256===source.sha256&&x.size_bytes===source.size_bytes);
    }
    const exact=await getMix(r.id);need(canonical(exact)===canonical(r));
    mixRevision=exact;mixParent=exact;masterBinding=null;closedPreview=null;pendingMix=mixCorrelation(exact);mixUntil=performance.now()+EXPORT_BUDGET;
    waitFor("mix-preparing",EXPORT_BUDGET);send("prepare-mix",pendingMix);
    text("mixStatusText","Mezcla "+r.revision+" guardada y reabierta. Esperando consentimiento y capacidad local.");
}));
function mixFresh(){guard();need(pendingMix&&performance.now()<mixUntil);}
async function mixMutation(path,body){
    await checkSession();mixFresh();const value=await raw(path,body);
    mixFresh();await checkSession();mixFresh();return value;
}
function recordWork(operation,revision,digest,step,value){
    guard();need(!localRecordWait&&uuid(revision)&&hex(digest)&&typeof requestId==="string");
    const body={scope,operation,revision,digest,request_id:requestId,step,...(step==="intent"?{}:{value})};
    return new Promise((resolve,reject)=>{
        const timer=setTimeout(()=>{localRecordWait=null;reject(new Error("LOCAL_RECORD_TIMEOUT"));},10000);
        localRecordWait={body,resolve,reject,timer};
        try{send("work-record",body);}catch(e){clearTimeout(timer);localRecordWait=null;reject(e);}
    });
}
async function mixReady(body){
    need(phase==="mix-preparing"&&sameMix(body,pendingMix));mixFresh();
    const exact=await getMix(mixRevision.id);mixFresh();need(canonical(exact)===canonical(mixRevision)&&exact.binding===null);
    if(!enoughSongTime(mixRevision.plan.sample_count/1600)){keepEditForReadmission();halt(false,"FLOW_WINDOW_CLOSED");return;}
    phase="mix-assigning";render();requestId="h42-"+crypto.randomUUID();
    // Persist the request before the first potentially committed mutation.
    workAuthorized=true;terminalReported=false;
    await recordWork("mix",mixRevision.id,mixRevision.mix_plan_sha256,"intent");
    const job=await mixMutation("/api/companion/create-mix-job",{project_id:project.id,key:requestId,mix_revision_id:mixRevision.id,consent:true});
    need(fields(job,["id","project_id","state","generation","result","attempt_id","task_id"])&&
      uuid(job.id)&&job.project_id===project.id&&job.state==="queued"&&job.generation===0&&job.result===null&&job.attempt_id===null&&uuid(job.task_id));
    jobId=job.id;
    await recordWork("mix",mixRevision.id,mixRevision.mix_plan_sha256,"job",jobId);
    ref=await mixMutation("/api/companion/claim",{job_id:job.id,consent:true});
    need(fields(ref,REF)&&ref.job_id===job.id&&ref.task_id===job.task_id&&uuid(ref.id)&&ref.generation===1);
    await recordWork("mix",mixRevision.id,mixRevision.mix_plan_sha256,"ref",ref);
    const assigned=await mixMutation("/api/companion/assign",{device_id:scope.device,ref,request_id:requestId,consent:true});
    need(fields(assigned,["assigned"])&&assigned.assigned===true);mixFresh();
    const choice=pendingMix;pendingMix=null;mixUntil=0;
    waitFor("mix-running",persistent?Math.min(flowRemaining(),phaseBudget(mixRevision.plan.sample_count/1600)+120000):300000);
    send("mix-assignment",{...choice,ref,request_id:requestId});
    text("mixStatusText","Revisión "+mixRevision.revision+" asignada a Companion. Ejecución aún no confirmada; no repetir si se pierde la respuesta.");
}
async function mixResult(body){
    need(phase==="mix-running"&&fields(body,["scope","ref","status","receipt_sha256","binding"])&&sameScope(body.scope)&&
         same(body.ref,ref,REF)&&body.status==="succeeded"&&hex(body.receipt_sha256)&&validBinding(body.binding,mixRevision));
    // Receipt is reported by Companion; owner independently reopens exact Core binding.
    const exact=await getMix(mixRevision.id);
    need(canonical({...exact,binding:null})===canonical(mixRevision)&&validBinding(exact.binding,exact)&&
         canonical(exact.binding)===canonical(body.binding));
    clearTimer();mixRevision=exact;mixParent=exact;masterBinding=exact.binding;
    media=[...originals.slice(0,2),{kind:"audio",revision:1,representation_id:masterBinding.representation_id,
          sha256:masterBinding.sha256,size_bytes:masterBinding.size_bytes}];
    workAuthorized=false;terminalReported=false;ref=null;requestId=null;jobId=null;closedPreview=null;
    phase="song-choice";text("mixStatusText","Máster real de mezcla "+mixRevision.revision+" autorizado y reabierto desde Core.");
    text("status","El máster derivado exacto se utilizará en la previa y en la exportación.");
}
$("changeMix").addEventListener("click",()=>operation(async()=>{
    need(phase==="editing"&&!previewIdentity&&mixRevision&&!workAuthorized);
    await checkSession();closedPreview=null;phase="mix-choice";drawMix();
    text("mixStatusText","Cambia los controles y crea una nueva revisión explícita. Se conserva la receta anterior.");
}));
$("continueCameras").addEventListener("click",()=>operation(async()=>{
    need(phase==="song-choice"&&media);phase="editing";
    const latest=await latestFrame();
    need(canonical(latest)===canonical(frameParent));
    await refreshCurrentMaster();
    if(latest!==null&&validRecipe(latest)){
        useRecipe(latest);editNotice("Revisión recuperada de Core.");
    }else if(latest!==null&&saved&&canonical(latest)===canonical(saved)&&saved.master_representation_id!==masterBinding.representation_id){
        need(validShots(draft));dirty=true;loaded=false;draw();
        editNotice("Conserva los cortes. Guarda una nueva revisión vinculada al nuevo máster.");
    }else{
        // Never reinterpret old representation IDs as newly registered sources.
        // The user explicitly starts a new draft; the CAS parent is preserved.
        saved=null;
        if(persistent){
            const f=songFrames(),a=media[0].representation_id,b=media[1].representation_id;
            const n=Math.min(sourceUnits[a],f===1?1:Math.max(1,Math.floor(f/3))),remaining=f-n;
            if(remaining>sourceUnits[b]){
                if(sourceUnits[a]>=f)draft=[{representation_id:a,song_start_frame:0,source_start_frame:0,frame_count:f}];
                else{
                    const first=Math.min(sourceUnits[a],f);
                    need(first>0&&f-first<=sourceUnits[b]);
                    draft=[{representation_id:a,song_start_frame:0,source_start_frame:0,frame_count:first}];
                    if(f>first)draft.push({representation_id:b,song_start_frame:first,source_start_frame:0,frame_count:f-first});
                }
            }else{
                draft=[{representation_id:a,song_start_frame:0,source_start_frame:0,frame_count:n}];
                if(remaining)draft.push({representation_id:b,song_start_frame:n,source_start_frame:sourceUnits[b]>=f?n:0,frame_count:remaining});
            }
            need(validShots(draft));
        }else draft=[{representation_id:media[0].representation_id,song_start_frame:0,source_start_frame:0,frame_count:60},
               {representation_id:media[1].representation_id,song_start_frame:60,source_start_frame:60,frame_count:120}];
        dirty=true;loaded=false;draw();
        editNotice(latest?"Histórico conservado. Nuevo borrador con las fuentes consentidas de este vínculo.":persistent?"Canción propia: revisa los orígenes y cortes antes de guardar.":"Canción sintética completa. Edita el corte por fotograma y guarda.");
    }
    text("rangeEndOut",songFrames()+" f");
    text("status",saved&&loaded&&!dirty?"Revisión guardada recuperada. Solicita la previa local.":persistent?"Editor de canción listo. Guarda antes de solicitar previa/export.":"Editor de ensayo físico listo. Guarda y reabre antes de solicitar previa/export.");
}));
$("save").addEventListener("click",()=>{
    if(busy||fault||phase!=="editing"||!dirty||!masterIsCurrent())return;
    if(!validShots(draft)){editNotice("Intervalos incompatibles: no se ha guardado ni redondeado nada.");return;}
    const shots=draft.map(s=>({...s}));
    void operation(async()=>{
        const parent=frameParent;
        need(canonical(await latestFrame())===canonical(parent));
        if(!await refreshCurrentMaster())return;
        const r=await api("/api/companion/save-frame-recipe",{project_id:project.id,expected_revision:parent?parent.id:null,
            master:media[2].representation_id,shots,consent:true});
        need(validRecipe(r)&&r.parent_id===(parent?parent.id:null)&&r.revision===(parent?parent.revision+1:1)&&
            (!parent||r.id!==parent.id)&&canonical(r.shots)===canonical(shots));
        const reloaded=await api("/api/recipes/"+r.id);
        need(validRecipe(reloaded)&&canonical(reloaded)===canonical(r));
        frameParent=reloaded;useRecipe(reloaded);editNotice("Revisión "+saved.revision+" guardada y reabierta desde Core.");
    });
});
$("reopen").addEventListener("click",()=>operation(async()=>{
    need(phase==="editing"&&saved);
    const exact=await api("/api/recipes/"+saved.id);need(validRecipe(exact)&&canonical(exact)===canonical(saved));
    useRecipe(exact);editNotice("Revisión "+saved.revision+" reabierta desde Core.");
}));
async function snapshotFor(recipe){
    need(validRecipe(recipe));
    const ids=new Set([recipe.master_representation_id,...recipe.shots.map(s=>s.representation_id)]);
    const inputs=media.filter(m=>ids.has(m.representation_id)).map(m=>({representation_id:m.representation_id,sha256:m.sha256,size_bytes:m.size_bytes}))
        .sort((a,b)=>a.representation_id<b.representation_id?-1:a.representation_id>b.representation_id?1:0);
    need(inputs.length===ids.size);
    const snapshot={schema:2,recipe_revision_id:recipe.id,master_representation_id:recipe.master_representation_id,
        shots:recipe.shots,profile:recipe.profile,inputs,stage_semantics:STAGE};
    const hash=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(canonical(snapshot)));
    return {snapshot,snapshot_sha256:Array.from(new Uint8Array(hash),x=>x.toString(16).padStart(2,"0")).join("")};
}
async function exactSaved(){
    need(saved&&loaded&&!dirty&&validRecipe(saved)&&canonical(draft)===canonical(saved.shots));
    const reopenedMix=await getMix(mixRevision.id);
    need(canonical(reopenedMix)===canonical(mixRevision)&&canonical(reopenedMix.binding)===canonical(masterBinding));
    const latest=await api("/api/projects/"+project.id+"/recipe");need(validRecipe(latest)&&canonical(latest)===canonical(saved));
    const recipe=await api("/api/recipes/"+saved.id);need(validRecipe(recipe)&&canonical(recipe)===canonical(saved));
    return {recipe,...await snapshotFor(recipe)};
}
function correlation(r){return {scope,recipe_revision_id:r.recipe.id,snapshot_sha256:r.snapshot_sha256};}
function sameCorrelation(b,c){return c&&fields(b,["scope","recipe_revision_id","snapshot_sha256"])&&sameScope(b.scope)&&
    b.recipe_revision_id===c.recipe_revision_id&&b.snapshot_sha256===c.snapshot_sha256;}
$("preview").addEventListener("click",()=>operation(async()=>{
    need(phase==="editing");
    const r=await exactSaved();
    if(!enoughSongTime(songFrames(),songFrames()/30*1000)){keepEditForReadmission();return;}
    closedPreview=null;previewIdentity=correlation(r);
    if(flowV2){
        const q=newFlow("preview",previewIdentity);waitHuman("preview-consent");
        send("preview-request-v2",{...q,snapshot:r.snapshot});
    }else{
        waitFor("preview-requested",20000,"PREVIEW_OPEN_TIMEOUT");
        send("preview-request",{...previewIdentity,snapshot:r.snapshot});
    }
    text("preview-status","Previa local solicitada. Autorízala en Companion.");
},"PREVIEW_REQUEST"));
async function previewReady(body){
    need(phase==="preview-requested"&&sameCorrelation(body,previewIdentity));
    clearTimer();
    try{await checkSession();}catch{halt(true,"PREVIEW_READY_SESSION");return;}
    phase="preview-active";
    text("preview-status","Companion confirma preparación de previa local exacta. Reproduce y cierra desde su ventana.");
}
$("preview-stop").addEventListener("click",()=>operation(async()=>{
    need(phase==="preview-active"&&previewIdentity);
    if(flowV2){
        need(flowRequest?.kind==="preview");
        // Local cleanup must not depend on an Owner HTTP request.
        waitFor("preview-stopping",20000,"PREVIEW_CLOSE_TIMEOUT");send("preview-stop-v2",flowRequest.choice);
    }else{
        try{await checkSession();}catch{halt(true,"PREVIEW_STOP_SESSION_PRE");return;}
        waitFor("preview-stopping",20000,"PREVIEW_CLOSE_TIMEOUT");send("preview-stop",previewIdentity);
    }
},"PREVIEW_STOP_SEND"));
async function previewStopped(body){
    need(phase==="preview-stopping"&&sameCorrelation(body,previewIdentity));
    clearTimer();
    try{await checkSession();}catch{halt(true,"PREVIEW_STOP_SESSION_POST");return;}
    closedPreview=previewIdentity;previewIdentity=null;phase="editing";
    text("preview-status","Previa detenida; puedes editar.");
}
async function flowDecision(kind,b){
    need(flowRequest?.kind===kind&&sameFlow(b,["decision"])&&
        ["approved","declined","cancelled","expired"].includes(b.decision));
    if(flowRequest.decision!==undefined){need(flowRequest.decision===b.decision);return;}
    need(phase===(kind==="preview"?"preview-consent":"export-consent")&&flowRemaining()>0);
    flowRequest.decision=b.decision;
    if(b.decision!=="approved"){
        clearTimer();flowRequest=null;phase="editing";
        if(kind==="preview"){previewIdentity=null;closedPreview=null;}
        else{pendingExport=null;exportUntil=0;}
        text("status","Edición conservada. No se ha iniciado trabajo.");
        text("preview-status",kind==="preview"?"Previa cancelada. Puedes editar o solicitar otra.":"Exportación cancelada; no se ha creado trabajo.");
        return;
    }
    if(kind==="preview")waitTechnical("preview-requested",persistent?phaseBudget(songFrames()):20000,"PREVIEW_OPEN_TIMEOUT");
    else{
        const budget=persistent?phaseBudget(songFrames()):EXPORT_BUDGET;
        exportUntil=performance.now()+Math.min(budget,flowRemaining());
        waitTechnical("export-preparing",budget,"EXPORT_PREPARE_TIMEOUT");
    }
}
async function previewReadyV2(b){
    need(flowRequest?.kind==="preview"&&sameFlow(b)&&flowRemaining()>0);
    if(phase==="preview-active"||phase==="preview-stopping")return;
    need(phase==="preview-requested");
    await previewReady(flowBase(b));
}
async function previewStoppedV2(b){
    need(flowRequest?.kind==="preview"&&sameFlow(b,["outcome"])&&
        ["preview-active","preview-stopping"].includes(phase)&&["qualified","unqualified","uncertain"].includes(b.outcome));
    flowRequest.receivedClose=canonical(b);
    clearTimer();closedPreview=null;
    if(b.outcome==="uncertain"){halt(true,"PREVIEW_CLOSE_UNCERTAIN");return;}
    try{await checkSession();}catch{halt(true,"PREVIEW_STOP_SESSION_POST");return;}
    if(b.outcome==="qualified"){
        try{
            const r=await exactSaved();
            need(sameCorrelation(correlation(r),previewIdentity));
            if(await refreshCurrentMaster())closedPreview=previewIdentity;
        }catch{halt(true,"PREVIEW_AUTHORITY_CHANGED");return;}
    }
    if(flowRemaining()<=0){halt(true,"FLOW_WINDOW_CLOSED");return;}
    flowRequest=null;previewIdentity=null;phase="editing";
    text("status","Edición conservada. "+(closedPreview?"Exportación disponible.":"Puedes solicitar otra previa."));
    text("preview-status",closedPreview?"Previa cerrada y autorizada para exportar.":b.outcome==="qualified"?
      "Previa cerrada; el máster no está vigente.":"Previa cerrada sin autorización de exportación. Puedes solicitar otra.");
}
async function exportReadyV2(b){
    need(flowRequest?.kind==="export"&&sameFlow(b)&&phase==="export-preparing");
    await exportReady(flowBase(b));
}

function exportFresh(){guard();need(pendingExport&&performance.now()<exportUntil&&(!flowV2||flowRemaining()>0));}
$("renderFrames").addEventListener("click",()=>operation(async()=>{
    need(phase==="editing"&&!previewIdentity);
    if(!masterIsCurrent())return;
    const r=await exactSaved();
    if(!await refreshCurrentMaster())return;
    if(!enoughSongTime(songFrames(),persistent?phaseBudget(songFrames()):60000)){keepEditForReadmission();return;}
    pendingExport=correlation(r);
    need(sameCorrelation(closedPreview,pendingExport));
    if(flowV2){
        const q=newFlow("export",pendingExport);waitHuman("export-consent");
        send("prepare-export-v2",q);
    }else{
        exportUntil=performance.now()+EXPORT_BUDGET;waitFor("export-preparing",EXPORT_BUDGET,"EXPORT_PREPARE_TIMEOUT");
        send("prepare-export",pendingExport);
    }
    text("status","Autoriza la exportación en Companion. Todavía no hay trabajo.");
},"EXPORT_REQUEST"));
async function exportMutation(path,body){
    await checkSession();exportFresh();
    // An uncertain ACK is never permission to repeat or fall back.
    const value=await raw(path,body);
    exportFresh();await checkSession();exportFresh();return value;
}
async function exportReady(body){
    need(phase==="export-preparing"&&sameCorrelation(body,pendingExport));exportFresh();
    const r=await exactSaved();exportFresh();need(sameCorrelation(correlation(r),pendingExport));
    const recipe=r.recipe,digest=r.snapshot_sha256;
    // The local bridge is already prepared. A newly historical master here
    // must STOP before intent/create; no reset, replay or new wire operation.
    const current=await refreshCurrentMaster();exportFresh();
    if(!current){halt(true,"MASTER_NOT_CURRENT");
        text("status","STOP MASTER_NOT_CURRENT. El máster ha dejado de estar vigente. No se ha registrado ni creado un trabajo de exportación. La receta guardada y los cortes se conservan.");return;}
    if(!enoughSongTime(songFrames())){halt(false,"FLOW_WINDOW_CLOSED");keepEditForReadmission();return;}
    phase="assigning";render();requestId="h42-"+crypto.randomUUID();
    await checkSession();exportFresh();workAuthorized=true;outputDuration=shotDuration(recipe.shots);
    await recordWork("export",recipe.id,digest,"intent");
    const job=await exportMutation("/api/companion/create-job",{project_id:project.id,key:requestId,recipe_id:recipe.id,consent:true});
    need(fields(job,["id","project_id","state","generation","result","attempt_id","task_id"])&&
        uuid(job.id)&&job.project_id===project.id&&job.state==="queued"&&job.generation===0&&job.result===null&&
        job.attempt_id===null&&uuid(job.task_id));
    jobId=job.id;
    await recordWork("export",recipe.id,digest,"job",jobId);
    const candidate=await exportMutation("/api/companion/claim",{job_id:job.id,consent:true});
    need(fields(candidate,REF)&&candidate.job_id===job.id&&candidate.task_id===job.task_id&&uuid(candidate.id)&&candidate.generation===1);
    ref=candidate;
    await recordWork("export",recipe.id,digest,"ref",ref);
    const assigned=await exportMutation("/api/companion/assign",{device_id:scope.device,ref,request_id:requestId,consent:true});
    need(fields(assigned,["assigned"])&&assigned.assigned===true);exportFresh();
    pendingExport=null;exportUntil=0;flowRequest=null;
    waitFor("running",persistent?Math.min(flowRemaining(),phaseBudget(songFrames())+120000):300000);
    send("assignment",{scope,ref,request_id:requestId,recipe_revision_id:recipe.id,snapshot_sha256:digest});
    text("status","Revisión "+recipe.revision+" asignada. Companion verificará el snapshot y el intento exactos.");
}
async function finished(body){
    need(phase==="running"&&fields(body,["scope","ref","receipt_sha256","output_sha256","output_bytes","status"])&&
        sameScope(body.scope)&&same(body.ref,ref,REF)&&hex(body.receipt_sha256)&&hex(body.output_sha256)&&
        positive(body.output_bytes)&&body.status==="succeeded");
    clearTimer();await checkSession();terminalReported=true;phase="complete";
    text("status","Companion comunica publicación local con recibo. Comprueba el vídeo en tu equipo.");
    text("result","Montaje de "+outputDuration+" fotogramas · MP4 local · "+body.output_bytes+" bytes. Pendiente de reproducción y aceptación humana.");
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
        if(fault||phase!=="waiting"||m.type!=="init")return;
        const b=m.body;
        if(!b||!LABELS.has(b.device_label)||!["initial","existing"].includes(b.mode))return;
        const legacy=fields(b,["device_label","mode"]);
        const flowShape=fields(b,["device_label","mode","capabilities","cutoff"])&&
          Array.isArray(b.capabilities)&&b.capabilities[0]===FLOW&&
          Number.isSafeInteger(b.cutoff)&&b.cutoff>unix()&&b.cutoff<=unix()+3600;
        const extended=flowShape&&b.capabilities.length===1;
        const song=flowShape&&b.capabilities.length===2&&b.capabilities[1]===PERSISTENT&&b.mode==="existing"&&b.device_label!=="Companion laboratorio Linux";
        const beta=flowShape&&b.capabilities.length===2&&b.capabilities[1]===ADMISSION;
        if((admissionProfile!==undefined&&!admissionEnabled)||(!legacy&&!extended&&!beta&&!song)||
           (beta&&(!admissionEnabled||b.device_label!=="Companion Mac"))||
           (song&&!admissionEnabled)||(admissionEnabled&&!beta&&!song&&(b.device_label!=="Companion Windows"||b.mode!=="existing"))){
            halt(false,"ADMISSION_CONTEXT");return;
        }
        peer=event.source;peerOrigin=event.origin;channel=m.channel;deviceLabel=b.device_label;linkMode=b.mode;
        persistent=song;admissionNegotiated=beta||song;flowV2=extended||beta||song;
        if(flowV2){handshakeCutoff=flowCutoff=b.cutoff;flowMono=performance.now()+flowCutoff*1000-Date.now();}
        if(persistent){text("stage-title","Stage · Montara V2");text("stage-hint","Canción propia, dos cámaras y dos pistas PCM. Originales y resultado locales. Sesión privada; vínculo conservado.");text("choose-project","Elegir proyecto");text("renderFrames","Exportar MP4");text("song-range-hint","Duración exacta del máster; cortes y orígenes por fotograma.");}
        phase="linked";text("device","Dispositivo: "+deviceLabel+" · sesión "+channel.slice(0,8));
        try{send("ready",admissionNegotiated?{capability:FLOW,admission:persistent?PERSISTENT:ADMISSION}:flowV2?{capability:FLOW}:{});}catch{halt(false);return;}
        void operation(preflight);return;
    }
    if(m.channel!==channel||fault||revoking||phase==="revoked")return;
    if(m.type==="init"){
        // A delayed duplicate of the non-mutating handshake cannot create
        // a second invitation or reset the state. ACK only before mutation.
        const legacy=same(m.body,{device_label:deviceLabel,mode:linkMode},["device_label","mode"]);
        const extended=flowV2&&fields(m.body,["device_label","mode","capabilities","cutoff"])&&
          m.body.device_label===deviceLabel&&m.body.mode===linkMode&&m.body.cutoff===handshakeCutoff&&
          Array.isArray(m.body.capabilities)&&m.body.capabilities[0]===FLOW&&
          (admissionNegotiated?m.body.capabilities.length===2&&m.body.capabilities[1]===(persistent?PERSISTENT:ADMISSION):m.body.capabilities.length===1);
        if((admissionNegotiated&&!extended)||(!admissionNegotiated&&!legacy&&!extended)){halt(true,"FLOW_PROTOCOL");return;}
        if(["linked","choose","ready"].includes(phase))
          try{send("ready",admissionNegotiated?{capability:FLOW,admission:persistent?PERSISTENT:ADMISSION}:flowV2?{capability:FLOW}:{});}catch{halt(false);}
        return;
    }
    if(m.type==="session-closed"){
        if(!persistent||workAuthorized&&!terminalReported||!fields(m.body,[])){halt(false,"FLOW_PROTOCOL");return;}
        clearTimer();fault=true;phase="session-closed";closedPreview=null;flowRequest=null;
        text("status","Sesión local cerrada. El vínculo sigue conservado; vuelve a abrir Companion para admitir otra sesión.");render();return;
    }
    if(m.type==="stop"){const code=localStop(m.body);if(!revoking&&phase!=="revoked")halt(false,code||"LOCAL_STOP_UNKNOWN");return;}
    if(m.type==="admission-context"){
        const p=admissionWait;
        if(!admissionNegotiated||!p){halt(true,"ADMISSION_CONTEXT");return;}
        admissionWait=null;clearTimeout(p.timer);p.resolve(m.body);return;
    }
    if(m.type==="preview-state"){
        // Metadata only; a delayed or unrelated state never changes the
        // saved revision, unlocks editing, creates a job or authorizes bytes.
        const b=m.body;
        if(phase==="preview-active"&&previewIdentity&&fields(b,["scope","recipe_revision_id","snapshot_sha256","frame","state"])&&
            sameCorrelation({scope:b.scope,recipe_revision_id:b.recipe_revision_id,snapshot_sha256:b.snapshot_sha256},previewIdentity)&&
            Number.isSafeInteger(b.frame)&&b.frame>=0&&b.frame<=songFrames()&&["paused","playing","ended","stopped"].includes(b.state)){
            const at=FrameEditor.sourceAt(draft,b.frame);
            text("preview-status","Previa local: "+b.state+" · canción f"+b.frame+(at?" · plano "+(at.index+1):"")+". Estado comunicado, no oráculo audiovisual.");
        }
        return;
    }
    if(m.type==="work-recorded"){
        const p=localRecordWait;
        if(!p||canonical(m.body)!==canonical(p.body)){halt();return;}
        clearTimeout(p.timer);localRecordWait=null;p.resolve();return;
    }
    const flowHandlers={"preview-decision-v2":b=>flowDecision("preview",b),"export-decision-v2":b=>flowDecision("export",b),
      "preview-ready-v2":previewReadyV2,"preview-stopped-v2":previewStoppedV2,"export-ready-v2":exportReadyV2};
    if(Object.prototype.hasOwnProperty.call(flowHandlers,m.type)){
        if(!flowV2){halt(true,"FLOW_PROTOCOL");return;}
        const b=m.body;
        // A terminal/stale serial cannot unlock a later request. Only exact
        // live serials can change the machine; malformed live packets STOP.
        if(b&&Number.isSafeInteger(b.serial)&&b.serial>0&&b.serial<=flowSerial&&
           (!flowRequest||b.serial<flowRequest.choice.serial))return;
        if(m.type==="preview-stopped-v2"&&busy&&sameFlow(b,["outcome"])){
            if(flowRequest.receivedClose!==undefined){
                if(flowRequest.receivedClose!==canonical(b))halt(true,"PREVIEW_CLOSE_ACK");
                return;
            }
            if(queuedClose&&canonical(queuedClose)!==canonical(b)){halt(true,"PREVIEW_CLOSE_ACK");return;}
            queuedClose=b;return;
        }
        if(busy){halt(true,"FLOW_PROTOCOL");return;}
        void operation(()=>flowHandlers[m.type](b),m.type==="preview-stopped-v2"?"PREVIEW_CLOSE_ACK":"FLOW_PROTOCOL");return;
    }
    if(flowV2&&["preview-ready","preview-stopped","export-ready"].includes(m.type)){halt(true,"FLOW_PROTOCOL");return;}
    if(busy){halt();return;}
    const handlers={"probe-ok":inviteAfterProbe,csr:approve,active:activated,"active-persistent":activatedPersistent,media:receiveMedia,"mix-ready":mixReady,"mix-restored":mixRestored,"mix-result":mixResult,"preview-ready":previewReady,"preview-stopped":previewStopped,"export-ready":exportReady,result:finished};
    if(!Object.prototype.hasOwnProperty.call(handlers,m.type)){halt();return;}
    void operation(()=>handlers[m.type](m.body),m.type==="preview-stopped"?"PREVIEW_CLOSE_ACK":null);
});
setInterval(()=>{
    if(peer&&!fault&&!revoking&&!["complete","revoked"].includes(phase)&&!live())halt(false,"PEER_CLOSED");
},1000);
render();
// The listener is ready before CSS is applied; a slow stylesheet cannot block INIT.
const stageStyle=document.getElementById("stage-style");
if(stageStyle&&stageStyle.rel==="preload")stageStyle.rel="stylesheet";
