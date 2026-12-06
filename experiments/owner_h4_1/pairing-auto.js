"use strict";
// H3.12 owner donor. No local HTTP fetch, credentials, cookies, URLs with secrets,
// media transfer or new Core endpoints. Integrate ONLY under the existing H3 Access.
const $=id=>document.getElementById(id);
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const HEX=/^[0-9a-f]{64}$/;
const CODE=/^[A-Za-z0-9_-]{43}$/;
const ENV="montara-wan-h310b";
const PROJECT="H4.1 Receta editable";
const LABEL="Companion Windows";
const SCOPE=["owner","project","device","origin","environment"];
const REF=["job_id","id","generation","task_id"];
let peer=null, peerOrigin=null, channel=null;
let session=null, project=null, invitation=null, scope=null, ref=null, requestId=null, jobId=null;
let projectCandidate=null, media=null, saved=null, draft=[], dirty=false, loaded=false, outputDuration=0;
const PROFILE={width:1920,height:1080,fps:30,video_codec:"h264",audio_codec:"aac",container:"mp4"};
// Exact schema1 attestation of the existing pinned Core; this is a
// correlation digest, NOT browser authority. Change only with contract.
const STAGE={id:"stage-engineering-v0",renderer_revision:"1fb15f87eb8df9e1ac08123fb7a8e79ffad1c24d",
    engine_revision:"9af275b18535005e36bd289a68ceb4a1d2f6c506",engine_version:"2.6.20",
    platform:"youtube",branding:"none",presentation:"in-content-stage-defaults",
    video_color:"stage-default-matching",video_light:"disabled",edge_fades:"stage-default-audio-video",
    extra_bookends:false,manual_effects:false,neutral:false,master:"continuous-from-zero-full-content-coverage",
    padding:"preserve-mux-policy-no-missing-content"};
const PROFILE_KEYS=Object.keys(PROFILE), RECIPE_KEYS=["id","project_id","revision","parent_id","master_representation_id","shots","profile"];
const FIXTURE_MS=6000;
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
    ((!workAuthorized&&(["active","editing"].includes(phase)||fault))||terminalReported));}
function validScope(s){return fields(s,SCOPE)&&session&&project&&s.owner===session.account_id&&s.project===project.id&&
    uuid(s.device)&&s.origin===location.origin&&s.environment===ENV;}
function sameScope(s){return validScope(s)&&same(s,scope,SCOPE);}
function text(id,value){$(id).textContent=value;}
function render(){
    $("session").disabled=busy||fault||phase!=="linked";
    $("choose-project").disabled=busy||fault||phase!=="choose";
    $("link").disabled=busy||fault||phase!=="ready";
    $("mount").disabled=busy||fault||phase!=="active";
    const editing=!busy&&!fault&&phase==="editing";
    $("add-shot").disabled=!editing||draft.length>=30;
    $("remove-shot").disabled=!editing||draft.length<=1;
    $("save").disabled=!editing||!dirty;
    $("reopen").disabled=!editing||!saved;
    $("export").disabled=!editing||!saved||dirty||!loaded;
    for(const element of $("shots").querySelectorAll("input,select"))element.disabled=!editing;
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
    need(Array.isArray(projects)&&projects.every(p=>fields(p,["id","owner_id","name"])&&uuid(p.id)&&
        p.owner_id===session.account_id&&typeof p.name==="string"));
    const candidates=projects.filter(p=>p.name===PROJECT);
    need(candidates.length<=1);
    projectCandidate=candidates[0]||null;phase="choose";
    text("owner","Cuenta autenticada: "+session.account_id);
    text("project","Proyecto de prueba: "+PROJECT);
    text("choose-project",projectCandidate?"Elegir proyecto de prueba existente":"Crear proyecto de prueba H4.1");
    text("status","Comprueba la cuenta y elige expresamente el proyecto de prueba. No se toca el histórico.");

}
$("session").addEventListener("click",()=>operation(preflight));
$("choose-project").addEventListener("click",()=>operation(async()=>{
    need(phase==="choose"&&session);
    // Recheck the catalog before an explicit creation, never auto-create
    // on load/reopen. This narrow slice uses a separately named project.
    const all=await api("/api/projects");
    need(Array.isArray(all)&&all.every(p=>fields(p,["id","owner_id","name"])&&uuid(p.id)&&p.owner_id===session.account_id));
    const matches=all.filter(p=>p.name===PROJECT);
    need(matches.length<2);
    if(projectCandidate){need(matches.length===1&&matches[0].id===projectCandidate.id);project=matches[0];}
    else{
        need(matches.length===0);
        const p=await api("/api/projects",{name:PROJECT});
        need(fields(p,["id","owner_id","name"])&&uuid(p.id)&&p.owner_id===session.account_id&&p.name===PROJECT);
        project=p;
    }
    const latest=await api("/api/projects/"+project.id+"/recipe");
    // A prior recipe can be read but a new device must not silently adopt
    // old source IDs. This slice deliberately stops before new pairing.
    if(latest!==null){
        need(fields(latest,RECIPE_KEYS)&&latest.project_id===project.id&&uuid(latest.id));
        text("revision","Revisión existente "+latest.revision+" (conservada).");
        halt(false);return;
    }
    phase="ready";
    text("status","Proyecto elegido. Autoriza vincular el Companion de esta sesión.");
}));
$("link").addEventListener("click",()=>operation(async()=>{
    need(phase==="ready"&&session&&project);
    inviteStep="SESSION_PRE_PROBE";
    await checkSession();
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
    await checkSession();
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
function canonical(v){
    if(Array.isArray(v))return "["+v.map(canonical).join(",")+"]";
    if(v!==null&&typeof v==="object")return "{"+Object.keys(v).sort().map(k=>JSON.stringify(k)+":"+canonical(v[k])).join(",")+"}";
    return JSON.stringify(v);
}
function shotDuration(shots){return shots.reduce((n,s)=>n+s.end_ms-s.start_ms,0);}
function validShots(shots){
    return Array.isArray(shots)&&shots.length>=1&&shots.length<=30&&media&&shots.every(s=>
        fields(s,["representation_id","start_ms","end_ms"])&&media.slice(0,2).some(m=>m.representation_id===s.representation_id)&&
        Number.isSafeInteger(s.start_ms)&&Number.isSafeInteger(s.end_ms)&&s.start_ms>=0&&s.end_ms>s.start_ms&&
        s.start_ms%100===0&&s.end_ms%100===0&&s.end_ms<=FIXTURE_MS)&&shotDuration(shots)<=FIXTURE_MS;
}
function validRecipe(r){
    return fields(r,RECIPE_KEYS)&&uuid(r.id)&&r.project_id===project.id&&positive(r.revision)&&
        (r.revision===1?r.parent_id===null:uuid(r.parent_id))&&r.master_representation_id===media[2].representation_id&&
        validShots(r.shots)&&same(r.profile,PROFILE,PROFILE_KEYS);
}
function editNotice(s){text("edit-status",s);}
function edited(){dirty=!saved||canonical(draft)!==canonical(saved.shots);loaded=!!saved;render();}
function draw(){
    const root=$("shots");root.replaceChildren();
    draft.forEach((s,i)=>{
        const row=document.createElement("p");
        const label=document.createElement("span");label.textContent="Plano "+(i+1)+" ";
        const cam=document.createElement("select");cam.setAttribute("aria-label","Cámara plano "+(i+1));
        media.slice(0,2).forEach((m,k)=>{const o=document.createElement("option");o.value=m.representation_id;o.textContent="Cámara "+(k===0?"A":"B");cam.append(o);});
        cam.value=s.representation_id;
        const endpoint=(key,name)=>{const v=document.createElement("input");v.type="number";v.min="0";v.max=String(FIXTURE_MS);v.step="100";
            v.setAttribute("aria-label",name+" plano "+(i+1));v.value=String(s[key]);v.addEventListener("input",()=>{s[key]=v.value===""?NaN:v.valueAsNumber;edited();});return v;};
        cam.addEventListener("change",()=>{s.representation_id=cam.value;edited();});
        row.append(label,cam,endpoint("start_ms","Inicio ms"),endpoint("end_ms","Fin ms"));root.append(row);
    });
    text("revision",saved?"Revisión guardada "+saved.revision:"Sin revisión guardada");render();
}
function useRecipe(r){need(validRecipe(r));saved=r;draft=r.shots.map(s=>({...s}));dirty=false;loaded=true;draw();}
async function receiveMedia(body){
    need(phase==="media"&&fields(body,["scope","representations"])&&sameScope(body.scope));
    const rows=body.representations;
    need(Array.isArray(rows)&&rows.length===3&&rows.every(validMedia)&&new Set(rows.map(m=>m.representation_id)).size===3);
    clearTimer();media=rows;phase="editing";$("editor").hidden=false;
    const latest=await api("/api/projects/"+project.id+"/recipe");
    if(latest!==null){useRecipe(latest);editNotice("Revisión recuperada de Core.");}
    else{
        draft=[{representation_id:media[0].representation_id,start_ms:0,end_ms:1000}];
        dirty=true;loaded=false;draw();editNotice("Edita planos y guarda. Después podrás volver a editar y guardar otra revisión.");
    }
    text("status","Fuentes consentidas. Edita, guarda y reabre antes de exportar.");
}
$("add-shot").addEventListener("click",()=>{if(busy||fault||phase!=="editing"||draft.length>=30)return;
    draft.push({representation_id:media[0].representation_id,start_ms:0,end_ms:1000});edited();draw();});
$("remove-shot").addEventListener("click",()=>{if(busy||fault||phase!=="editing"||draft.length<=1)return;draft.pop();edited();draw();});
$("save").addEventListener("click",()=>{
    if(busy||fault||phase!=="editing"||!dirty)return;
    if(!validShots(draft)){editNotice("Intervalos incompatibles: no se ha guardado ni redondeado nada.");return;}
    const shots=draft.map(s=>({...s}));
    void operation(async()=>{
        const parent=saved;
        const r=await api("/api/companion/save-recipe",{project_id:project.id,expected_revision:parent?parent.id:null,
            master:media[2].representation_id,shots,consent:true});
        need(validRecipe(r)&&r.parent_id===(parent?parent.id:null)&&r.revision===(parent?parent.revision+1:1)&&
            (!parent||r.id!==parent.id)&&canonical(r.shots)===canonical(shots));
        const reloaded=await api("/api/recipes/"+r.id);
        need(validRecipe(reloaded)&&canonical(reloaded)===canonical(r));
        useRecipe(reloaded);editNotice("Revisión "+saved.revision+" guardada y reabierta desde Core.");
    });
});
$("reopen").addEventListener("click",()=>operation(async()=>{
    need(phase==="editing"&&saved);
    // A user's explicit reopen discards the local draft; no mutation.
    const latest=await api("/api/projects/"+project.id+"/recipe");
    need(validRecipe(latest));
    const exact=await api("/api/recipes/"+latest.id);
    need(canonical(exact)===canonical(latest));
    useRecipe(exact);editNotice("Revisión "+saved.revision+" reabierta desde Core.");
}));
async function snapshotFor(recipe){
    need(validRecipe(recipe));
    const ids=new Set([recipe.master_representation_id,...recipe.shots.map(s=>s.representation_id)]);
    const inputs=media.filter(m=>ids.has(m.representation_id)).map(m=>({representation_id:m.representation_id,sha256:m.sha256,size_bytes:m.size_bytes}))
        .sort((a,b)=>a.representation_id<b.representation_id?-1:a.representation_id>b.representation_id?1:0);
    need(inputs.length===ids.size);
    const document={schema:1,recipe_revision_id:recipe.id,master_representation_id:recipe.master_representation_id,
        shots:recipe.shots,profile:recipe.profile,inputs,stage_semantics:STAGE};
    const hash=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(canonical(document)));
    return Array.from(new Uint8Array(hash),x=>x.toString(16).padStart(2,"0")).join("");
}
$("export").addEventListener("click",()=>operation(async()=>{
    need(phase==="editing"&&saved&&loaded&&!dirty&&validRecipe(saved)&&canonical(draft)===canonical(saved.shots));
    const latest=await api("/api/projects/"+project.id+"/recipe");
    need(validRecipe(latest)&&canonical(latest)===canonical(saved));
    const recipe=await api("/api/recipes/"+saved.id);
    need(validRecipe(recipe)&&canonical(recipe)===canonical(saved));
    const digest=await snapshotFor(recipe);
    guard();workAuthorized=true;outputDuration=shotDuration(recipe.shots);phase="assigning";render();
    requestId="h41-"+crypto.randomUUID();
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
    send("assignment",{scope,ref,request_id:requestId,recipe_revision_id:recipe.id,snapshot_sha256:digest});
    text("status","Revisión "+recipe.revision+" asignada. Companion verificará el snapshot y el intento exactos.");
}));
async function finished(body){
    need(phase==="running"&&fields(body,["scope","ref","receipt_sha256","output_sha256","output_bytes","status"])&&
        sameScope(body.scope)&&same(body.ref,ref,REF)&&hex(body.receipt_sha256)&&hex(body.output_sha256)&&
        positive(body.output_bytes)&&body.status==="succeeded");
    clearTimer();await checkSession();terminalReported=true;phase="complete";
    text("status","Companion comunica publicación local con recibo. Comprueba el vídeo en tu equipo.");
    text("result","Montaje de "+outputDuration+" ms · MP4 local · "+body.output_bytes+" bytes. Pendiente de reproducción y aceptación humana.");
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
            ["linked","choose","ready"].includes(phase))try{send("ready",{});}catch{halt(false);}
        return;
    }
    if(m.type==="stop"){const code=localStop(m.body);if(!revoking&&phase!=="revoked")halt(false,code||"LOCAL_STOP_UNKNOWN");return;}
    if(busy){halt();return;}
    const handlers={"probe-ok":inviteAfterProbe,csr:approve,active:activated,media:receiveMedia,result:finished};
    if(!Object.prototype.hasOwnProperty.call(handlers,m.type)){halt();return;}
    void operation(()=>handlers[m.type](m.body));
});
setInterval(()=>{
    if(peer&&!fault&&!revoking&&!["complete","revoked"].includes(phase)&&!live())halt(false,"PEER_CLOSED");
},1000);
render();
