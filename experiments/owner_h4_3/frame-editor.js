"use strict";
// Adaptación focal G14 (19b7c985..., web/cut-editor.js blob e5c22fa5...):
// makeCutTrack, rollPreview/pointer release, arrows y shotAt/nextIndex.
// El editor conserva ticks enteros; los segundos/porcentajes son sólo presentación.
// No dependencias de state, api('/edit/...'), servidor, previews ni ACL V1.
const FrameEditor=(()=>{
    const keys=["representation_id","song_start_frame","source_start_frame","frame_count"];
    const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
    const integer=x=>Number.isSafeInteger(x);
    const exact=(o,k)=>!!o&&typeof o==="object"&&!Array.isArray(o)&&Object.keys(o).sort().join(",")===k.slice().sort().join(",");
    function shotLimit(ctx){return ctx?.profile==="stage-frame-song-v1"?1000:30;}
    function validate(shots,ctx){
        if(!Array.isArray(shots)||!shots.length||shots.length>shotLimit(ctx)||!ctx||!integer(ctx.songFrames)||ctx.songFrames<=0)return false;
        let elapsed=0;
        for(const s of shots){
            if(!exact(s,keys)||!uuid.test(s.representation_id)||!Object.hasOwn(ctx.sourceFrames,s.representation_id)||
                !integer(s.song_start_frame)||s.song_start_frame!==elapsed||!integer(s.source_start_frame)||s.source_start_frame<0||
                !integer(s.frame_count)||s.frame_count<=0||!integer(ctx.sourceFrames[s.representation_id])||
                s.source_start_frame+s.frame_count>ctx.sourceFrames[s.representation_id])return false;
            elapsed+=s.frame_count;
        }
        return elapsed===ctx.songFrames;
    }
    function shotAt(shots,tick){
        if(!integer(tick)||tick<0)return -1;
        return shots.findIndex(s=>tick>=s.song_start_frame&&tick<s.song_start_frame+s.frame_count);
    }
    function sourceAt(shots,tick){
        const i=shotAt(shots,tick);if(i<0)return null;
        const s=shots[i];
        return {index:i,representation_id:s.representation_id,source_frame:s.source_start_frame+tick-s.song_start_frame};
    }
    function bounds(shots,index,ctx){
        if(!validate(shots,ctx)||!integer(index)||index<1||index>=shots.length)throw Error("invalid boundary");
        const l=shots[index-1],r=shots[index];
        return {min:Math.max(l.song_start_frame+1,r.song_start_frame-r.source_start_frame),
            max:Math.min(r.song_start_frame+r.frame_count-1,l.song_start_frame+ctx.sourceFrames[l.representation_id]-l.source_start_frame)};
    }
    function roll(shots,index,tick,ctx){
        const {min,max}=bounds(shots,index,ctx);
        if(!integer(tick)||tick<min||tick>max)throw Error("inexact or uncovered cut");
        const next=shots.map(s=>({...s})),l=next[index-1],r=next[index],delta=tick-r.song_start_frame;
        l.frame_count+=delta;r.song_start_frame=tick;r.source_start_frame+=delta;r.frame_count-=delta;
        if(!validate(next,ctx))throw Error("invalid roll");
        return next;
    }
    function chooseSource(shots,index,representation,sourceStart,ctx){
        if(!validate(shots,ctx)||!integer(index)||index<0||index>=shots.length||!integer(sourceStart))throw Error("invalid choice");
        const next=shots.map(s=>({...s}));next[index].representation_id=representation;next[index].source_start_frame=sourceStart;
        if(!validate(next,ctx))throw Error("uncovered source");
        return next;
    }
    function split(shots,index,tick,ctx){
        if(!validate(shots,ctx)||!integer(index)||index<0||index>=shots.length||!integer(tick)||shots.length>=shotLimit(ctx))throw Error("invalid split");
        const s=shots[index],n=tick-s.song_start_frame;
        if(n<=0||n>=s.frame_count)throw Error("split boundary");
        const next=shots.map(s=>({...s}));
        next.splice(index,1,{...s,frame_count:n},{...s,song_start_frame:tick,source_start_frame:s.source_start_frame+n,frame_count:s.frame_count-n});
        if(!validate(next,ctx))throw Error("invalid split");
        return next;
    }
    function mount(host,grid,shots,ctx,callbacks){
        if(!validate(shots,ctx))throw Error("invalid editor document");
        host.replaceChildren();grid.replaceChildren();
        const make=(tag,cls,label)=>{const el=document.createElement(tag);if(cls)el.className=cls;if(label!==undefined)el.textContent=label;return el;};
        const enabled=()=>!callbacks.disabled();
        const commit=fn=>{if(!enabled())return;try{callbacks.change(fn());}catch{callbacks.status("Corte o fuente incompatible: no se modificó ni redondeó.");}};
        const row=make("div","cut-track"),heading=make("strong",null,"Video cuts"),scroll=make("div","cut-scroll"),bed=make("div","cut-bed");
        row.append(heading,scroll);scroll.append(bed);host.append(row);
        const blocks=[];
        const pct=t=>100*t/ctx.songFrames+"%";
        for(const [i,s] of shots.entries()){
            const block=make("button","cut-shot","Plano "+(i+1));block.type="button";block.dataset.shotIndex=String(i);
            block.style.left=pct(s.song_start_frame);block.style.width=pct(s.frame_count);
            block.title="["+s.song_start_frame+", "+(s.song_start_frame+s.frame_count)+") f";
            block.onclick=()=>{if(enabled())callbacks.seek(s.song_start_frame);};
            bed.append(block);blocks.push(block);
            const card=make("div","box"),title=make("strong",null,"Plano "+(i+1)+" · "+s.frame_count+" f");
            const camera=make("select");camera.setAttribute("aria-label","Cámara plano "+(i+1));
            for(const [j,id] of Object.keys(ctx.sourceFrames).entries()){
                const o=make("option",null,"Cámara "+(j+1));o.value=id;camera.append(o);
            }
            camera.value=s.representation_id;
            const source=make("input");source.type="number";source.step="1";source.min="0";source.max=String(ctx.sourceFrames[s.representation_id]);source.value=String(s.source_start_frame);source.setAttribute("aria-label","Fotograma de origen plano "+(i+1));
            const apply=make("button","btn ghost small","Aplicar cámara/origen");apply.type="button";
            apply.onclick=()=>commit(()=>chooseSource(shots,i,camera.value,source.value===""?NaN:source.valueAsNumber,ctx));
            const cut=make("input");cut.type="number";cut.step="1";cut.value=String(s.song_start_frame+1);cut.min=String(s.song_start_frame+1);cut.max=String(s.song_start_frame+s.frame_count-1);cut.setAttribute("aria-label","Fotograma de división plano "+(i+1));
            const splitBtn=make("button","btn ghost small","Dividir");splitBtn.type="button";splitBtn.onclick=()=>commit(()=>split(shots,i,cut.value===""?NaN:cut.valueAsNumber,ctx));
            card.append(title,camera,source,apply,cut,splitBtn);grid.append(card);
        }
        for(let i=1;i<shots.length;i++){
            const start=shots[i].song_start_frame,{min,max}=bounds(shots,i,ctx),handle=make("button","cut-handle");
            handle.type="button";handle.setAttribute("role","slider");handle.setAttribute("aria-label","Mover corte "+i);
            handle.setAttribute("aria-valuemin",String(min));handle.setAttribute("aria-valuemax",String(max));
            const set=t=>{handle.style.left=pct(t);handle.setAttribute("aria-valuenow",String(t));handle.title="Corte "+i+" · "+t+" f";};
            const show=t=>{set(t);blocks[i-1].style.width=pct(t-shots[i-1].song_start_frame);blocks[i].style.left=pct(t);blocks[i].style.width=pct(shots[i].song_start_frame+shots[i].frame_count-t);callbacks.status("Corte "+i+" · fotograma "+t);};
            const clamp=t=>Math.max(min,Math.min(max,t));
            set(start);let drag=null;
            handle.onpointerdown=e=>{if(!enabled()||e.button!==0)return;e.preventDefault();e.stopPropagation();const width=bed.getBoundingClientRect().width;if(width<=0)return;drag={x:e.clientX,width,tick:start};handle.setPointerCapture(e.pointerId);handle.classList.add("dragging");};
            handle.onpointermove=e=>{if(!drag||!enabled())return;drag.tick=clamp(start+Math.round((e.clientX-drag.x)*ctx.songFrames/drag.width));show(drag.tick);};
            handle.onpointerup=e=>{if(!drag)return;e.stopPropagation();const tick=drag.tick;drag=null;handle.classList.remove("dragging");if(enabled()&&tick!==start)commit(()=>roll(shots,i,tick,ctx));else show(start);};
            handle.onpointercancel=()=>{drag=null;handle.classList.remove("dragging");show(start);};
            handle.onkeydown=e=>{if(!enabled()||!["ArrowLeft","ArrowRight"].includes(e.key))return;e.preventDefault();const tick=clamp(start+(e.key==="ArrowRight"?1:-1)*(e.shiftKey?15:1));if(tick!==start)commit(()=>roll(shots,i,tick,ctx));};
            // G14 exact-time control, adapted to integer frame input. No float seconds.
            handle.ondblclick=e=>{if(!enabled())return;e.preventDefault();const dialog=make("dialog","cut-dialog"),form=make("form"),label=make("label",null,"Fotograma exacto"),input=make("input"),ok=make("button","btn primary","Aplicar"),cancel=make("button","btn ghost","Cancelar");
                input.type="number";input.step="1";input.min=String(min);input.max=String(max);input.value=String(start);input.required=true;
                cancel.type="button";cancel.onclick=()=>dialog.close();form.onsubmit=event=>{event.preventDefault();if(!enabled())return;const tick=input.value===""?NaN:input.valueAsNumber;if(!integer(tick)||tick<min||tick>max){callbacks.status("Fotograma incompatible.");return;}dialog.close();commit(()=>roll(shots,i,tick,ctx));};
                dialog.onclose=()=>dialog.remove();label.append(input);form.append(label,ok,cancel);dialog.append(form);document.body.append(dialog);dialog.showModal();input.focus();};
            bed.append(handle);
        }
    }
    return Object.freeze({validate,shotAt,sourceAt,bounds,roll,chooseSource,split,mount});
})();
if(typeof module!=="undefined")module.exports=FrameEditor;
