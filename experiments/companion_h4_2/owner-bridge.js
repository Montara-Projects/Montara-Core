"use strict";
// Thin adapter for the existing authenticated opener. Call handle(event)
// before the old ceremony's media-phase switch; no second listener/handshake.
// No local RPC media operation is callable directly by the owner window.
class FrameOwnerBridge{
  constructor({origin,popup,channel,scope,rpc,send,player,askPreview,onStop,askMix=null,askExport=null,cancelMixConsent=null}){
    Object.assign(this,{origin,popup,channel,scope,rpc,send,player,askPreview,onStop,askMix,askExport,cancelMixConsent});
    this.phase="media";this.serial=0;this.choice=null;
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
    this.phase="stop";++this.serial;
    if(this.cancelMixConsent)this.cancelMixConsent();
    await this.player.stop();
    // Only local, bounded diagnostic. The wire STOP contract is unchanged.
    this.onStop(["MIX_REQUEST","MIX_CONSENT","MIX_PREPARE_RPC","MIX_READY",
      "MIX_ASSIGNMENT","MIX_ASSIGN_RPC","MIX_RESULT"].includes(reason)?reason:null);
  }
  async handle(event){
    const m=event.data;
    if(event.source!==this.popup||event.origin!==this.origin||!this.fields(m,["v","channel","type","body"])||
      m.v!==1||m.channel!==this.channel)return false;
    if(!["preview-request","preview-stop","prepare-export","assignment","prepare-mix","mix-assignment","restore-mix","restore-master","work-record","stop"].includes(m.type))return false;
    const b=m.body;
    try{
      if(m.type==="stop"){await this.stop();return true;}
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
        this.mixChoice=b;this.phase="mix-preparing";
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
  ask(choice,operation="mix"){
    if(this.pending||!this.alive()||!["mix","preview","export"].includes(operation))return Promise.resolve(false);
    const id=operation==="mix"?choice.mix_revision_id:choice.recipe_revision_id;
    const hash=operation==="mix"?choice.mix_plan_sha256:choice.snapshot_sha256;
    if(typeof id!=="string"||typeof hash!=="string")return Promise.resolve(false);
    const label={mix:"mezcla",preview:"previa",export:"exportación"}[operation];
    this.summary.textContent="Autoriza "+label+" de la revisión "+id.slice(0,8)+" / "+hash.slice(0,12)+
      ". Sólo originales consentidos. No se subirán archivos.";
    this.approve.textContent="Autorizar "+label;this.deny.textContent="Cancelar "+label;
    this.panel.hidden=false;this.approve.disabled=false;this.deny.disabled=false;
    const budget=operation==="preview"?Math.min(this.budget,15000):this.budget;
    const until=this.clock()+budget;
    return new Promise(resolve=>{
      this.pending={resolve,until,timer:setTimeout(()=>this.finish(false),budget)};
    });
  }
  decide(event,approved){
    if(!this.pending||!event.isTrusted||document.visibilityState!=="visible"||!document.hasFocus())return;
    this.finish(approved===true&&this.alive()&&this.clock()<this.pending.until);
  }
  finish(approved){
    const p=this.pending;if(!p)return;
    this.pending=null;clearTimeout(p.timer);this.hide();p.resolve(approved===true);
  }
  cancel(){this.finish(false);}
}
