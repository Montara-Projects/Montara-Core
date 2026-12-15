"use strict";
// Thin adapter for the existing authenticated opener. Call handle(event)
// before the old ceremony's media-phase switch; no second listener/handshake.
// No local RPC media operation is callable directly by the owner window.
class FrameOwnerBridge{
  constructor({origin,popup,channel,scope,rpc,send,player,askPreview,onStop,askMix=null,askExport=null,cancelMixConsent=null,flowV2=false,flowAlive=()=>true,flowRemaining=()=>0,songEnabled=false}){
    Object.assign(this,{origin,popup,channel,scope,rpc,send,player,askPreview,onStop,askMix,askExport,cancelMixConsent});
    this.phase="media";this.serial=0;this.choice=null;
    this.flowV2=flowV2;this.flowAlive=flowAlive;this.flowRemaining=flowRemaining;this.songEnabled=songEnabled;
    this.flowRequest=null;this.lastFlowSerial=0;this.qualifiedChoice=null;this.techTimer=null;
  }
  fields(o,keys){return o&&typeof o==="object"&&!Array.isArray(o)&&Object.keys(o).sort().join(",")===keys.slice().sort().join(",");}
  equalScope(s){return this.fields(s,["owner","project","device","origin","environment"])&&
    Object.keys(this.scope).every(k=>s[k]===this.scope[k]);}
  correlation(b){return this.equalScope(b.scope)&&typeof b.recipe_revision_id==="string"&&
    /^[0-9a-f]{64}$/.test(b.snapshot_sha256);}
  same(b){return this.choice&&this.correlation(b)&&b.recipe_revision_id===this.choice.recipe_revision_id&&
    b.snapshot_sha256===this.choice.snapshot_sha256;}
  async stop(reason=null){
    if(this.phase==="stop")return;
    this.phase="stop";++this.serial;if(this.techTimer!==null)clearTimeout(this.techTimer);this.qualifiedChoice=null;
    if(this.cancelMixConsent)this.cancelMixConsent();
    // A STOP must not wait indefinitely for a lost native ACK. Local
    // media cleanup starts synchronously; do not retry an uncertain RPC.
    try{
      const cleanup=this.player.stop(false);
      if(this.flowV2)Promise.resolve(cleanup).catch(()=>{});
      else await cleanup;
    }catch{}
    const allowed=["MIX_REQUEST","MIX_CONSENT","MIX_PREPARE_RPC","MIX_READY",
      "MIX_ASSIGNMENT","MIX_ASSIGN_RPC","MIX_RESULT"];
    if(this.flowV2)allowed.push("PREVIEW_REQUEST","PREVIEW_CONSENT","PREVIEW_STOP","PREVIEW_CLOSE",
      "PREVIEW_EXPIRED","PREVIEW_MEDIA","PREVIEW_RECHECK","PREVIEW_OPEN_TIMEOUT","EXPORT_PREPARE_TIMEOUT","EXPORT_REQUEST","EXPORT_CONSENT","EXPORT_READY","FLOW_PROTOCOL");
    this.onStop(allowed.includes(reason)?reason:null);
  }
  flowChoice(b,extra=[]){
    if(!this.flowV2||!this.fields(b,["scope","recipe_revision_id","snapshot_sha256","serial",...extra])||
       !this.correlation(b)||!Number.isSafeInteger(b.serial)||b.serial!==this.lastFlowSerial+1)
      throw Error("FLOW_PROTOCOL");
    this.lastFlowSerial=b.serial;
    return {scope:b.scope,recipe_revision_id:b.recipe_revision_id,snapshot_sha256:b.snapshot_sha256,serial:b.serial};
  }
  baseChoice(q){return {scope:q.scope,recipe_revision_id:q.recipe_revision_id,snapshot_sha256:q.snapshot_sha256};}
  sameFlow(b,q=this.flowRequest){
    return q&&this.fields(b,["scope","recipe_revision_id","snapshot_sha256","serial"])&&
      this.correlation(b)&&b.recipe_revision_id===q.recipe_revision_id&&b.snapshot_sha256===q.snapshot_sha256&&b.serial===q.serial;
  }
  async startFlow(kind,b){
    if(this.phase!=="media"||!this.player.closed||!this.flowAlive())throw Error("FLOW_PROTOCOL");
    const isPreview=kind==="preview";
    const q=this.flowChoice(b,isPreview?["snapshot"]:[]);
    this.flowRequest=q;this.choice=this.baseChoice(q);
    if(isPreview)this.qualifiedChoice=null;
    else if(!this.qualifiedChoice||!this.sameFlow({...this.choice,serial:this.qualifiedChoice.serial},this.qualifiedChoice))
      throw Error("EXPORT_REQUEST");
    const serial=++this.serial;
    this.phase=isPreview?"preview-pending":"preparing";
    const decision=await (isPreview?this.askPreview(this.choice):this.askExport(this.choice));
    if(serial!==this.serial)return;
    if(!["approved","declined","cancelled","expired"].includes(decision)||!this.flowAlive())
      throw Error("FLOW_PROTOCOL");
    if(decision!=="approved"){this.phase="media";this.flowRequest=null;this.choice=null;}
    this.send(kind+"-decision-v2",{...q,decision});
    if(decision!=="approved")return;
    // Technical budget begins only after the actual local decision. The
    // authoritative administrative cutoff always wins.
    const frames=isPreview&&this.songEnabled?b.snapshot.shots.reduce((n,s)=>n+s.frame_count,0):0;
    if(this.songEnabled&&isPreview&&(!Number.isSafeInteger(frames)||frames<1||frames>23400||this.flowRemaining()<(Math.ceil(4*frames/30)+300+frames/30+120)*1000))throw Error("FLOW_PROTOCOL");
    const exportFrames=this.player.frames;
    if(this.songEnabled&&!isPreview&&(!Number.isSafeInteger(exportFrames)||exportFrames<1||exportFrames>23400||this.flowRemaining()<(2*(Math.ceil(4*exportFrames/30)+300)+120)*1000))throw Error("FLOW_PROTOCOL");
    const technical=Math.min(isPreview?(this.songEnabled?(Math.ceil(4*frames/30)+300)*1000:20000):(this.songEnabled?(Math.ceil(4*exportFrames/30)+300)*1000:60000),this.flowRemaining());
    if(technical<=0)throw Error("FLOW_PROTOCOL");
    const deadline=performance.now()+technical;
    this.techTimer=setTimeout(()=>{if(serial===this.serial)this.stop(isPreview?"PREVIEW_OPEN_TIMEOUT":"EXPORT_PREPARE_TIMEOUT");},technical);
    try{
      if(isPreview){
        this.phase="preview-opening";
        await this.player.open({...this.baseChoice(q),snapshot:b.snapshot},true);
        if(serial!==this.serial)return;
        if(this.player.closed||!this.flowAlive()||performance.now()>=deadline)throw Error("PREVIEW_CLOSE");
        this.phase="preview-active";
        this.send("preview-ready-v2",q);
      }else{
        const r=await this.rpc("prepare-export",{...this.baseChoice(q),local_consent:true});
        if(serial!==this.serial)return;
        if(!this.flowAlive()||performance.now()>=deadline||r.type!=="export-ready"||!this.fields(r.body,["scope","recipe_revision_id","snapshot_sha256"])||
           !this.same(r.body))throw Error("EXPORT_READY");
        this.phase="ready";this.send("export-ready-v2",q);
      }
    }finally{clearTimeout(this.techTimer);this.techTimer=null;}
  }
  async closeFlow(qualify=true,reason=null){
    if(this.phase==="preview-closing")return;
    if(this.phase!=="preview-active"||!this.flowRequest)return;
    const q=this.flowRequest,serial=++this.serial;
    this.phase="preview-closing";
    const deadline=performance.now()+20000;
    let timer,ok=false;
    try{
      const cleanup=this.player.stop(qualify&&this.flowAlive());
      ok=await Promise.race([cleanup,new Promise(resolve=>{timer=setTimeout(()=>resolve(false),20000);})]);
      ok=ok===true&&performance.now()<deadline;
    }catch{}finally{clearTimeout(timer);}
    if(serial!==this.serial||this.phase!=="preview-closing")return;
    const outcome=ok&&["qualified","unqualified"].includes(this.player.closeOutcome)&&
      (!reason||reason==="PREVIEW_EXPIRED")?this.player.closeOutcome:"uncertain";
    if(outcome==="uncertain"){
      try{this.send("preview-stopped-v2",{...q,outcome});}finally{await this.stop(reason||"PREVIEW_CLOSE");}
      return;
    }
    this.qualifiedChoice=outcome==="qualified"?q:null;
    this.phase="media";this.flowRequest=null;this.choice=null;
    this.send("preview-stopped-v2",{...q,outcome});
  }
  async handle(event){
    const m=event.data;
    if(event.source!==this.popup||event.origin!==this.origin||!this.fields(m,["v","channel","type","body"])||
      m.v!==1||m.channel!==this.channel)return false;
    if(!["preview-request","preview-stop","prepare-export","assignment","prepare-mix","mix-assignment","restore-mix","restore-master","work-record","stop",
      "preview-request-v2","preview-stop-v2","prepare-export-v2"].includes(m.type))return false;
    const b=m.body;
    try{
      if(m.type==="stop"){await this.stop();return true;}
      if(m.type==="preview-request-v2"||m.type==="prepare-export-v2"){
        await this.startFlow(m.type==="preview-request-v2"?"preview":"export",b);return true;
      }
      if(m.type==="preview-stop-v2"){
        if(!this.flowV2)throw Error("FLOW_PROTOCOL");
        if(this.sameFlow(b)&&["preview-active","preview-closing"].includes(this.phase)){
          await this.closeFlow();return true;
        }
        if(this.fields(b,["scope","recipe_revision_id","snapshot_sha256","serial"])&&
           this.correlation(b)&&Number.isSafeInteger(b.serial)&&b.serial<=this.lastFlowSerial&&
           (!this.flowRequest||b.serial!==this.flowRequest.serial))return true;
        throw Error("PREVIEW_STOP");
      }
      if(this.flowV2&&["preview-request","preview-stop","prepare-export"].includes(m.type))throw Error("FLOW_PROTOCOL");
      if(m.type==="work-record"&&["mix-ready","ready"].includes(this.phase)){
        const before=this.phase,serial=this.serial;
        const r=await this.rpc("work-record",b);
        if(this.phase!==before||serial!==this.serial)return true;
        if(r.type!=="work-recorded")throw Error("WORK_RECORD");
        this.send("work-recorded",r.body);return true;
      }
      if(["restore-mix","restore-master"].includes(m.type)&&this.phase==="media"){
        const byMaster=m.type==="restore-master";
        if(!this.fields(b,byMaster?["scope","representation_id"]:["scope","mix_revision_id","mix_plan_sha256","binding"])||
           !this.equalScope(b.scope))throw Error("MIX_REQUEST");
        this.phase="mix-restoring";
        const r=await this.rpc(m.type,b);
        if(this.phase!=="mix-restoring")return true;
        if(r.type!=="mix-restored"||!this.fields(r.body,["scope","mix_revision_id","mix_plan_sha256","binding"])||
           !this.equalScope(r.body.scope)||!r.body.binding||
           (byMaster?r.body.binding.representation_id!==b.representation_id:
            r.body.mix_revision_id!==b.mix_revision_id||r.body.mix_plan_sha256!==b.mix_plan_sha256||
            Object.keys(b.binding).some(k=>r.body.binding[k]!==b.binding[k])))throw Error("MIX_RESULT");
        this.phase="media";this.send("mix-restored",r.body);return true;
      }
      if(m.type==="preview-request"&&this.phase==="media"){
        if(!this.fields(b,["scope","recipe_revision_id","snapshot_sha256","snapshot"])||!this.correlation(b))
          throw Error("PREVIEW_REQUEST");
        this.choice={scope:b.scope,recipe_revision_id:b.recipe_revision_id,snapshot_sha256:b.snapshot_sha256};
        const serial=++this.serial;this.phase="preview-pending";
        // askPreview is the LOCAL explicit approval, never data from owner.
        const consent=await this.askPreview(this.choice);
        if(serial!==this.serial)return true;
        if(consent!==true)throw Error("PREVIEW_CONSENT");
        this.phase="preview-opening";await this.player.open(b,true);
        if(serial!==this.serial)return true;
        this.phase="preview-active";return true;
      }
      if(m.type==="preview-stop"&&["preview-pending","preview-opening","preview-active"].includes(this.phase)){
        if(!this.fields(b,["scope","recipe_revision_id","snapshot_sha256"])||!this.same(b))
          throw Error("PREVIEW_STOP");
        const before=this.phase;++this.serial;this.phase="preview-closing";
        if(before==="preview-pending"&&this.cancelMixConsent)this.cancelMixConsent();
        if(before!=="preview-pending"&&await this.player.stop()!==true)throw Error("PREVIEW_CLOSE");
        this.phase="media";this.send("preview-stopped",this.choice);this.choice=null;return true;
      }
      if(m.type==="prepare-mix"&&this.phase==="media"&&this.player.closed){
        if(!this.fields(b,["scope","mix_revision_id","mix_plan_sha256"])||!this.equalScope(b.scope)||
           !/^[0-9a-f]{64}$/.test(b.mix_plan_sha256)||typeof b.mix_revision_id!=="string")throw Error("MIX_REQUEST");
        this.qualifiedChoice=null;this.mixChoice=b;this.phase="mix-preparing";
        if(typeof this.askMix!=="function"||await this.askMix(b)!==true||this.phase!=="mix-preparing")throw Error("MIX_CONSENT");
        let r;
        try{r=await this.rpc("prepare-mix",{...b,local_consent:true});}
        catch{throw Error("MIX_PREPARE_RPC");}
        if(this.phase!=="mix-preparing")return true;
        if(r.type!=="mix-ready"||!this.fields(r.body,["scope","mix_revision_id","mix_plan_sha256"])||
          !this.equalScope(r.body.scope)||r.body.mix_revision_id!==b.mix_revision_id||
          r.body.mix_plan_sha256!==b.mix_plan_sha256)throw Error("MIX_READY");
        this.phase="mix-ready";this.send("mix-ready",r.body);return true;
      }
      if(m.type==="mix-assignment"&&this.phase==="mix-ready"){
        if(!this.fields(b,["scope","mix_revision_id","mix_plan_sha256","ref","request_id"])||
          !this.equalScope(b.scope)||b.mix_revision_id!==this.mixChoice.mix_revision_id||
          b.mix_plan_sha256!==this.mixChoice.mix_plan_sha256)throw Error("MIX_ASSIGNMENT");
        this.phase="mix-running";let r;
        try{r=await this.rpc("mix-assignment",b);}
        catch{throw Error("MIX_ASSIGN_RPC");}
        if(this.phase!=="mix-running")return true;
        if(r.type!=="mix-result"||!this.fields(r.body,["scope","ref","status","receipt_sha256","binding"])||
           !this.equalScope(r.body.scope)||r.body.status!=="succeeded"||
           !this.fields(r.body.binding,["representation_id","mix_revision_id","mix_plan_sha256","sha256","size_bytes"])||
           r.body.binding.mix_revision_id!==b.mix_revision_id||r.body.binding.mix_plan_sha256!==b.mix_plan_sha256)
           throw Error("MIX_RESULT");
        this.mixChoice=null;this.phase="media";this.send("mix-result",r.body);return true;
      }
      if(m.type==="prepare-export"&&this.phase==="media"&&this.player.closed){
        if(!this.fields(b,["scope","recipe_revision_id","snapshot_sha256"])||!this.correlation(b))
          throw Error("EXPORT_REQUEST");
        this.choice=b;this.phase="preparing";
        let local=b;
        if(this.askExport!==null){
          if(await this.askExport(b)!==true||this.phase!=="preparing")throw Error("EXPORT_CONSENT");
          local={...b,local_consent:true};
        }
        const r=await this.rpc("prepare-export",local);
        if(this.phase!=="preparing")return true;
        if(r.type!=="export-ready"||!this.fields(r.body,["scope","recipe_revision_id","snapshot_sha256"])||
          !this.same(r.body))throw Error("EXPORT_READY");
        this.phase="ready";this.send("export-ready",r.body);return true;
      }
      if(m.type==="assignment"&&this.phase==="ready"){
        if(!this.fields(b,["scope","recipe_revision_id","snapshot_sha256","ref","request_id"])||!this.same(b))
          throw Error("EXPORT_ASSIGNMENT");
        this.phase="running";const r=await this.rpc("assignment",b);
        if(this.phase!=="running")return true;
        if(r.type!=="result")throw Error("EXPORT_RESULT");
        this.phase="result";this.send("result",r.body);return true;
      }
      throw Error("FRAME_PHASE");
    }catch(error){await this.stop(error?.message);return true;}
  }
}

/* Native attended MIX consent. One exact pending choice, no browser modal,
   no owner approval path and no work or RPC inside this component. */
class LocalMixConsent {
  constructor({panel,summary,approve,deny,alive,clock=()=>performance.now(),budget=30000}){
    Object.assign(this,{panel,summary,approve,deny,alive,clock,budget});
    this.pending=null;
    this.approve.addEventListener("click",event=>this.decide(event,true));
    this.deny.addEventListener("click",event=>this.decide(event,false));
    this.hide();
  }
  hide(){this.panel.hidden=true;this.approve.disabled=true;this.deny.disabled=true;this.summary.textContent="";}
  ask(choice,operation="mix",realUntil=null){
    if(this.pending||!this.alive()||!["mix","preview","export"].includes(operation))return Promise.resolve(realUntil===null?false:"cancelled");
    const id=operation==="mix"?choice.mix_revision_id:choice.recipe_revision_id;
    const hash=operation==="mix"?choice.mix_plan_sha256:choice.snapshot_sha256;
    if(typeof id!=="string"||typeof hash!=="string")return Promise.resolve(realUntil===null?false:"cancelled");
    const label={mix:"mezcla",preview:"previa",export:"exportación"}[operation];
    this.summary.textContent="Autoriza "+label+" de la revisión "+id.slice(0,8)+" / "+hash.slice(0,12)+
      ". Sólo originales consentidos. No se subirán archivos."+(realUntil!==null?" Decide cuando estés listo, mientras la sesión siga vigente.":"");
    this.approve.textContent="Autorizar "+label;this.deny.textContent="Cancelar "+label;
    this.panel.hidden=false;this.approve.disabled=false;this.deny.disabled=false;
    const budget=realUntil===null?(operation==="preview"?Math.min(this.budget,15000):this.budget):Math.max(0,realUntil-this.clock());
    const until=this.clock()+budget;
    return new Promise(resolve=>{
      this.pending={resolve,until,typed:realUntil!==null,timer:setTimeout(()=>this.finish(false,"expired"),budget),watch:null};
      if(realUntil!==null)this.pending.watch=setInterval(()=>{if(!this.alive())this.finish(false,"cancelled");},1000);
    });
  }
  decide(event,approved){
    if(!this.pending||!event.isTrusted||document.visibilityState!=="visible"||!document.hasFocus())return;
    const live=this.alive()&&this.clock()<this.pending.until;
    this.finish(approved===true&&live,live?"declined":"expired");
  }
  finish(approved,reason="cancelled"){
    const p=this.pending;if(!p)return;
    this.pending=null;clearTimeout(p.timer);if(p.watch!==null)clearInterval(p.watch);this.hide();p.resolve(p.typed?(approved===true?"approved":reason):approved===true);
  }
  cancel(){this.finish(false);}
}
