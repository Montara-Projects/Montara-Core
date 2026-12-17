"use strict";
// Local-only controller. Integrator supplies existing HMAC rpc and local
// media elements; owner receives only ready/state, never blobs or session IDs.
// Exact timeline mapping; browser decode/seek is NOT an HQ frame oracle.
function previewPoint(snapshot,frame){
  if(!Number.isInteger(frame)||frame<0)throw Error("PREVIEW_FRAME");
  const shot=snapshot.shots.find(s=>s.song_start_frame<=frame&&frame<s.song_start_frame+s.frame_count);
  if(!shot)throw Error("PREVIEW_FRAME");
  return {representation_id:shot.representation_id,source_frame:shot.source_start_frame+frame-shot.song_start_frame};
}
class LocalPreview{
  constructor({rpc,audio,video,report,alive,clock=()=>performance.now()}){
    this.rpc=rpc;this.audio=audio;this.video=video;this.report=report;this.alive=alive;this.clock=clock;
    this.urls=new Map();this.epoch=0;this.action=0;this.closed=true;this.video.muted=true;
    this.inFlight=null;this.cleanup=Promise.resolve(true);this.ready=false;
    this.typedClose=false;this.closeOutcome=null;this.onAutoClose=null;
  }
  guard(epoch){
    if(this.closed||epoch!==this.epoch||!this.alive()||this.clock()>=this.deadline)throw Error("PREVIEW_STOP");
  }
  signal(type,body={}){
    // Strict metadata allowlist, no path, URL, session, bytes or snapshot.
    this.report(type,{...this.choice,...body});
  }
  async call(kind,body){
    if(this.inFlight)throw Error("PREVIEW_BUSY");
    const pending=this.rpc(kind,body);this.inFlight=pending;this.inFlightKind=kind;
    try{return await pending;}finally{if(this.inFlight===pending){this.inFlight=null;this.inFlightKind=null;}}
  }
  async open(request,consent){
    if(consent!==true||!this.closed||!this.alive())throw Error("PREVIEW_CONSENT");
    const epoch=++this.epoch;this.closed=false;this.session=null;this.closeOutcome=null;
    this.choice={scope:request.scope,recipe_revision_id:request.recipe_revision_id,snapshot_sha256:request.snapshot_sha256};
    this.snapshot=request.snapshot;
    this.deadline=this.clock()+90000;
    try{
      let answer=await this.call("preview-open",{request,consent:true});
      if(answer.type==="preview-preparing"){
        const p=answer.body;
        if(!p||typeof p.session!=="string"||!Number.isSafeInteger(p.remaining_ms)||p.remaining_ms<=0||p.remaining_ms>3420000)throw Error("PREVIEW_RESPONSE");
        this.session=p.session;this.deadline=this.clock()+p.remaining_ms;
        while(answer.type==="preview-preparing"){
          this.guard(epoch);
          await new Promise(resolve=>setTimeout(resolve,300));
          this.guard(epoch);
          answer=await this.call("preview-check",{session:this.session});
        }
      }
      this.guard(epoch);
      const b=answer.body;
      const range=b.transport==="range-v1";this.range=range;
      if(this.session!==null&&this.session!==b.session)throw Error("PREVIEW_RESPONSE");
      if(answer.type!=="preview-opened"||typeof b.session!=="string"||
         !Number.isInteger(b.remaining_ms)||b.remaining_ms<=0||b.remaining_ms>(range?4500000:90000)||
         !Number.isInteger(b.frames)||b.frames<=0||b.frames!==this.snapshot.shots.reduce((n,s)=>n+s.frame_count,0))throw Error("PREVIEW_RESPONSE");
      this.session=b.session;this.frames=b.frames;this.deadline=range?this.clock()+b.remaining_ms:Math.min(this.deadline,this.clock()+b.remaining_ms);
      this.timer=setTimeout(()=>this.autoStop("PREVIEW_EXPIRED"),Math.max(0,this.deadline-this.clock()));
      for(const src of b.sources){
        this.guard(epoch);
        const wanted=this.snapshot.inputs.find(x=>x.representation_id===src.representation_id);
        if(!wanted||wanted.sha256!==src.sha256||wanted.size_bytes!==src.size_bytes||
           this.urls.has(src.representation_id)||!["audio/wav","video/mp4","video/quicktime"].includes(src.mime)||
           !Number.isSafeInteger(src.size_bytes)||src.size_bytes<=0||(!range&&src.size_bytes>8*1024*1024))throw Error("PREVIEW_SOURCE");
        if(range){
          if(typeof src.url!=="string"||!new RegExp("^/preview-media/[0-9a-f]{64}$").test(src.url))throw Error("PREVIEW_SOURCE");
          this.urls.set(src.representation_id,new URL(src.url,location.origin).href);continue;
        }
        const buffer=new Uint8Array(src.size_bytes);let offset=0;
        while(offset<buffer.length){
          this.guard(epoch);
          const res=await this.call("preview-read",{session:this.session,representation_id:src.representation_id,offset});
          this.guard(epoch);
          const c=res.body;
          if(res.type!=="preview-bytes"||c.session!==this.session||c.representation_id!==src.representation_id||
             c.offset!==offset||typeof c.bytes_b64!=="string")throw Error("PREVIEW_CHUNK");
          const bytes=Uint8Array.from(atob(c.bytes_b64),x=>x.charCodeAt(0));
          if(!bytes.length||bytes.length>32768||offset+bytes.length>buffer.length||
             c.done!==(offset+bytes.length===buffer.length))throw Error("PREVIEW_CHUNK");
          buffer.set(bytes,offset);offset+=bytes.length;
        }
        const digest=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",buffer)),
          x=>x.toString(16).padStart(2,"0")).join("");
        this.guard(epoch);
        if(digest!==src.sha256)throw Error("PREVIEW_HASH");
        this.urls.set(src.representation_id,URL.createObjectURL(new Blob([buffer],{type:src.mime})));
      }
      if(this.urls.size!==this.snapshot.inputs.length||!this.urls.has(this.snapshot.master_representation_id))
        throw Error("PREVIEW_INPUTS");
      if(range)this.liveTimer=setInterval(()=>this.recheck(epoch),5000);
      await this.load(this.audio,this.urls.get(this.snapshot.master_representation_id),epoch);
      if(this.audio.duration<this.frames/30)throw Error("PREVIEW_MASTER_COVERAGE");
      // Decode readiness and coverage of every referenced camera, not only
      // the first shot. The master has not started yet.
      for(const rep of new Set(this.snapshot.shots.map(s=>s.representation_id))){
        await this.load(this.video,this.urls.get(rep),epoch);
        const end=Math.max(...this.snapshot.shots.filter(s=>s.representation_id===rep)
          .map(s=>s.source_start_frame+s.frame_count));
        if(this.video.duration<end/30)throw Error("PREVIEW_COVERAGE");
      }
      await this.seekFrame(0,false);
      this.guard(epoch);
      if(range){
        clearInterval(this.liveTimer);
        if(this.inFlight)await this.inFlight;
        this.guard(epoch);
        const ready=await this.call("preview-check",{session:this.session,ready:true});
        if(ready.type!=="preview-live"||ready.body.session!==this.session)throw Error("PREVIEW_RESPONSE");
      }
      this.ready=true;this.signal("preview-ready");
      this.signal("preview-state",{frame:0,state:"paused"});
      // Recheck only during an explicitly active local view, not idle Companion.
      this.liveTimer=setInterval(()=>this.recheck(epoch),5000);
    }catch(error){await this.stop(false);throw Error("PREVIEW_STOP");}
  }
  async waitMedia(element,event,action,epoch){
    this.guard(epoch);
    await new Promise((resolve,reject)=>{
      let timer;
      const clean=()=>{clearTimeout(timer);element.removeEventListener(event,ok);element.removeEventListener("error",bad);};
      const ok=()=>{clean();resolve();},bad=()=>{clean();reject(Error("PREVIEW_MEDIA"));};
      element.addEventListener(event,ok,{once:true});element.addEventListener("error",bad,{once:true});
      timer=setTimeout(bad,Math.min(this.range?10000:3000,Math.max(1,this.deadline-this.clock())));
      try{action();}catch{bad();}
    });
    this.guard(epoch);
  }
  async load(element,url,epoch){
    if(!url)throw Error("PREVIEW_SOURCE");
    if(element.src===url&&element.readyState>=2)return;
    await this.waitMedia(element,"loadeddata",()=>{element.src=url;element.load();},epoch);
    if(!Number.isFinite(element.duration)||element.duration<=0)throw Error("PREVIEW_MEDIA");
  }
  async align(frame,epoch){
    const p=previewPoint(this.snapshot,frame),url=this.urls.get(p.representation_id);
    if(!url)throw Error("PREVIEW_CAMERA");
    await this.load(this.video,url,epoch);
    const shot=this.snapshot.shots.find(s=>s.song_start_frame<=frame&&frame<s.song_start_frame+s.frame_count);
    if(this.video.duration<(shot.source_start_frame+shot.frame_count)/30)throw Error("PREVIEW_COVERAGE");
    const time=p.source_frame/30;
    if(Math.abs(this.video.currentTime-time)>0.000001)
      await this.waitMedia(this.video,"seeked",()=>{this.video.currentTime=time;},epoch);
    if(this.video.readyState<2)throw Error("PREVIEW_NOT_DECODED");
    this.current=p.representation_id;
  }
  async seekFrame(frame,notify=true){
    const epoch=this.epoch;this.guard(epoch);
    if(this.mediaBusy||this.starting||this.adjusting)throw Error("PREVIEW_BUSY");
    this.mediaBusy=true;
    try{
      this.pause();const action=this.action;
      const target=frame/30;previewPoint(this.snapshot,frame);
      if(Math.abs(this.audio.currentTime-target)>0.000001)
        await this.waitMedia(this.audio,"seeked",()=>{this.audio.currentTime=target;},epoch);
      await this.align(frame,epoch);
      this.guard(epoch);
      if(action!==this.action)return;
      if(notify)this.signal("preview-state",{frame,state:"paused"});
    }finally{this.mediaBusy=false;}
  }
  async play(){
    const epoch=this.epoch;this.guard(epoch);
    if(!this.ready)throw Error("PREVIEW_NOT_READY");
    if(this.playing||this.starting)return;
    if(this.mediaBusy||this.adjusting)throw Error("PREVIEW_BUSY");
    this.starting=true;const action=++this.action;
    try{
      const frame=Math.floor(this.audio.currentTime*30);
      await this.align(frame,epoch);
      if(action!==this.action)return;
      await this.video.play();this.guard(epoch);
      if(action!==this.action){this.video.pause();return;}
      await this.audio.play();this.guard(epoch);
      if(action!==this.action){this.audio.pause();this.video.pause();return;}
      this.playing=true;this.tick(epoch);
    }catch{this.autoStop(this.clock()>=this.deadline?"PREVIEW_EXPIRED":"PREVIEW_MEDIA");}finally{this.starting=false;}
  }
  async tick(epoch){
    try{
      this.guard(epoch);if(!this.playing)return;
      const frame=Math.floor(this.audio.currentTime*30);
      if(frame>=this.frames||this.audio.ended){this.pause();this.signal("preview-state",{frame:this.frames-1,state:"ended"});return;}
      const p=previewPoint(this.snapshot,frame);
      if(this.current!==p.representation_id||Math.abs(this.video.currentTime-p.source_frame/30)>2/30){
        // Audio master is the authority; pause rather than show wrong camera.
        this.audio.pause();this.video.pause();
        this.adjusting=true;const action=this.action;
        try{
          await this.align(frame,epoch);this.guard(epoch);
          if(!this.playing||action!==this.action)return;
          await this.video.play();this.guard(epoch);
          if(!this.playing||action!==this.action){this.video.pause();return;}
          await this.audio.play();this.guard(epoch);
          if(!this.playing||action!==this.action){this.audio.pause();this.video.pause();return;}
        }finally{this.adjusting=false;}
      }
      if(frame!==this.lastFrame&&(!this.lastReport||this.clock()-this.lastReport>=250)){
        this.lastFrame=frame;this.lastReport=this.clock();this.signal("preview-state",{frame,state:"playing"});
      }
      this.animation=requestAnimationFrame(()=>this.tick(epoch));
    }catch{this.autoStop(this.clock()>=this.deadline?"PREVIEW_EXPIRED":"PREVIEW_MEDIA");}
  }
  pause(){++this.action;this.playing=false;cancelAnimationFrame(this.animation);this.audio.pause();this.video.pause();}
  async recheck(epoch){
    if(this.checking||this.closed)return;
    if(this.clock()>=this.deadline){this.autoStop("PREVIEW_EXPIRED");return;}
    this.checking=true;
    try{
      this.guard(epoch);
      const r=await this.call("preview-check",{session:this.session});
      this.guard(epoch);
      if(r.type!=="preview-live"||r.body.session!==this.session||
         !Number.isInteger(r.body.remaining_ms)||r.body.remaining_ms<=0)throw Error("PREVIEW_REVOKED");
      this.deadline=Math.min(this.deadline,this.clock()+r.body.remaining_ms);
      clearTimeout(this.timer);
      this.timer=setTimeout(()=>this.autoStop("PREVIEW_EXPIRED"),Math.max(0,this.deadline-this.clock()));
    }catch{this.autoStop("PREVIEW_RECHECK");}finally{this.checking=false;}
  }
  autoStop(reason){
    if(this.closed)return this.cleanup;
    const cleanup=this.stop(false);
    // Notify the bridge immediately, not after a potentially lost ACK.
    // It owns the bounded close outcome, never a second close request.
    if(this.typedClose&&this.onAutoClose)this.onAutoClose(reason);
    return cleanup;
  }
  stop(qualify=true){
    if(this.closed)return this.cleanup;
    qualify=qualify===true&&this.ready&&this.clock()<this.deadline;
    this.closed=true;this.ready=false;++this.epoch;this.pause();clearTimeout(this.timer);clearInterval(this.liveTimer);
    for(const element of [this.audio,this.video]){element.removeAttribute("src");element.load();}
    for(const url of this.urls.values())if(url.startsWith("blob:"))URL.revokeObjectURL(url);
    this.urls.clear();
    let session=this.session;this.session=null;
    try{this.signal("preview-state",{frame:0,state:"stopped"});}catch{}
    // No export after an uncertain close. Wait for in-flight read/check;
    // a lost OPEN ACK leaves no local session ID and must fail closed.
    const pending=this.inFlight,pendingKind=this.inFlightKind;
    this.cleanup=(async()=>{
      try{
        if(pending){
          const answer=await pending;
          if(!session&&pendingKind==="preview-open"&&["preview-opened","preview-preparing"].includes(answer.type)&&typeof answer.body?.session==="string")session=answer.body.session;
        }
        if(!session)return false;
        const r=await this.call("preview-close",this.typedClose?{session,qualify}:{session});
        if(r.type!=="preview-closed")return false;
        if(this.typedClose){
          if(!r.body||Object.keys(r.body).length!==1||!["qualified","unqualified"].includes(r.body.outcome)||
             (!qualify&&r.body.outcome==="qualified"))return false;
          this.closeOutcome=r.body.outcome;
        }
        return true;
      }catch{return false;}
    })();
    return this.cleanup;
  }
}
