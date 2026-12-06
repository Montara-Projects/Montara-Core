// Differential G14 adapter and H4.2 owner. No prior pairing/AV gate replay.
import {readFileSync} from "node:fs";
import {webcrypto} from "node:crypto";
import {spawnSync} from "node:child_process";
import vm from "node:vm";
import assert from "node:assert/strict";
import {test} from "node:test";

const editor=readFileSync(new URL("./frame-editor.js",import.meta.url),"utf8");
const owner=readFileSync(new URL("./owner.js",import.meta.url),"utf8");
const mixer=readFileSync(new URL("./mix-levels.js",import.meta.url),"utf8");
const html=readFileSync(new URL("./index.html",import.meta.url),"utf8");
const U=n=>"00000000-0000-4000-8000-"+String(n).padStart(12,"0");
const CTX="a".repeat(43),CH="b".repeat(64),ORIGIN="https://owner.test",LOOP="http://127.0.0.1:49153";
const P={id:U(2),owner_id:U(1),name:"H4.2 Stage laboratorio"};
const S={owner:U(1),project:P.id,device:U(3),origin:ORIGIN,environment:"h42-lab"};
const R={job_id:U(8),id:U(10),generation:1,task_id:U(9)};
const MEDIA=[0,1,2].map(n=>({kind:n===2?"audio":"video",representation_id:U(n+4),revision:1,sha256:String(n+1).repeat(64),size_bytes:1234+n}));
const PROFILE={width:1920,height:1080,fps:30,video_codec:"h264",audio_codec:"aac",container:"mp4"};
const clone=x=>JSON.parse(JSON.stringify(x));
class Element{
    constructor(tag="div"){
        this.tag=tag;this.children=[];this.events={};this.textContent="";this.disabled=false;this.hidden=true;this.value="";
        this.dataset={};this.style={};this.attributes={};this.className="";this.classList={add(){},remove(){}};
    }
    addEventListener(type,fn){this.events[type]=fn;}
    setAttribute(k,v){this.attributes[k]=v;}
    append(...children){this.children.push(...children);}
    replaceChildren(...children){this.children=children;}
    querySelectorAll(){return this.children.flatMap(e=>[...(["select","input","button"].includes(e.tag)?[e]:[]),...e.querySelectorAll()]);}
    get valueAsNumber(){return Number(this.value);}
    getBoundingClientRect(){return {width:180};}
    setPointerCapture(){}
}
async function settled(h){
    for(let i=0;i<200;i++){if(!h.get("busy"))return;await new Promise(r=>setTimeout(r,5));}
    assert.fail("owner operation did not settle");
}
function fixture(opts={}){
    const elems=new Map(),listeners={},sent=[],calls=[],revisions=[];
    let clock=0,ctxValue=CTX;
    const peer={closed:false,postMessage(data,target){sent.push({data:clone(data),target});}};
    const window={opener:peer,addEventListener(type,fn){listeners[type]=fn;}};
    const getEl=id=>{
        assert.ok(html.includes('id="'+id+'"'),"missing actual HTML id "+id);
        if(!elems.has(id))elems.set(id,new Element());
        return elems.get(id);
    };
    const response=(data,status=200)=>({ok:status>=200&&status<300,status,headers:{get(k){assert.equal(k,"X-Montara-Session-Context");return ctxValue;}},
        async json(){return clone(data);}});
    async function fetch(path,options){
        assert.equal(options.credentials,"same-origin");
        const b=options.body===undefined?undefined:JSON.parse(options.body);calls.push({path,body:b});
        if(b!==undefined){assert.equal(b.session_context,ctxValue);assert.equal(options.method,"POST");}
        if(path==="/api/me")return response({account_id:U(1),session_context:ctxValue});
        if(path==="/api/projects")return response([P]);
        if(path==="/api/projects/"+P.id+"/recipe"){
            assert.equal(b,undefined);
            if(opts.staleLatest&&revisions.length>=2&&sent.some(x=>x.data.type==="prepare-export"))
                return response({...revisions.at(-1),id:U(80),revision:3,parent_id:revisions.at(-1).id});
            return response(revisions.at(-1)??null);
        }
        if(path.startsWith("/api/recipes/")){
            const r=revisions.find(r=>path.endsWith(r.id));assert.ok(r);assert.equal(b,undefined);
            return response(r);
        }
        const op=path.replace("/api/companion/","");
        if(op==="save-frame-recipe"){
            assert.equal(b.expected_revision,revisions.at(-1)?.id??null);
            assert.equal(b.project_id,P.id);assert.equal(b.master,MEDIA[2].representation_id);assert.equal(b.consent,true);
            const r={schema:2,id:U(30+revisions.length),project_id:P.id,revision:revisions.length+1,parent_id:b.expected_revision,
                master_representation_id:b.master,shots:b.shots,profile:PROFILE};
            revisions.push(r);if(opts.lostSave)throw Error("ACK lost");return response(r);
        }
        if(op==="create-job"){
            assert.equal(b.recipe_id,revisions.at(-1).id);assert.equal(b.project_id,P.id);assert.match(b.key,/^h42-/);
            if(opts.expireAfterJob)clock+=60001;
            return response({id:R.job_id,project_id:P.id,state:"queued",generation:0,result:null,attempt_id:null,task_id:R.task_id});
        }
        if(op==="claim"){assert.equal(b.job_id,R.job_id);return response(R);}
        if(op==="assign"){
            assert.deepEqual(b.ref,R);assert.equal(b.device_id,S.device);
            assert.equal(b.request_id,calls.find(x=>x.path.endsWith("create-job")).body.key);return response({assigned:true});
        }
        assert.fail("unexpected path "+path);
    }
    const ctx=vm.createContext({document:{getElementById:getEl,createElement:tag=>new Element(tag)},window,
        location:{protocol:"https:",origin:ORIGIN},crypto:webcrypto,TextEncoder,AbortSignal,performance:{now:()=>clock},
        fetch,setTimeout:()=>1,clearTimeout(){},setInterval:()=>1});
    vm.runInContext(editor,ctx);vm.runInContext(mixer,ctx);vm.runInContext(owner,ctx);
    return {get:n=>vm.runInContext(n,ctx),run:s=>vm.runInContext(s,ctx),getEl,sent,calls,revisions,peer,advance:n=>{clock+=n;},
        mutations:()=>calls.filter(x=>x.body!==undefined).map(x=>x.path.split("/").at(-1)),
        async message(type,body,{source=peer,origin=LOOP,channel=CH}={}){
            listeners.message({source,origin,data:{v:1,channel,type,body}});await settled(this);
        },
        async click(id){const e=getEl(id);assert.equal(e.disabled,false,"disabled "+id);await e.events.click();await settled(this);},
        handle(index=0){return getEl("musicCuts").querySelectorAll().filter(e=>e.className==="cut-handle")[index];}
    };
}
async function editing(h){
    // Accepted H4.1 pairing is setup only; no old ceremony rerun.
    h.run("peer=window.opener;peerOrigin="+JSON.stringify(LOOP)+";channel="+JSON.stringify(CH)+
        ";session={account_id:"+JSON.stringify(U(1))+",session_context:"+JSON.stringify(CTX)+"};project="+JSON.stringify(P)+
        ";scope="+JSON.stringify(S)+";approved=true;phase='active';render()");
    await h.click("mount");assert.equal(h.get("phase"),"media");
    await h.message("media",{scope:S,representations:MEDIA});
    assert.equal(h.get("phase"),"mix-choice");assert.deepEqual(h.mutations(),[]);
    await h.click("useMix");assert.equal(h.get("phase"),"song-choice");
    await h.click("continueCameras");assert.equal(h.get("phase"),"editing");
    assert.ok(h.getEl("renderFrames").disabled);
}
async function second(h){
    await editing(h);await h.click("save");assert.equal(h.revisions.length,1);
    const first=clone(h.revisions[0]),handle=h.handle();
    assert.ok(handle&&!handle.disabled);assert.equal(handle.attributes["aria-valuenow"],"60");
    handle.onkeydown({key:"ArrowRight",shiftKey:false,preventDefault(){}});
    assert.equal(h.get("draft[1].song_start_frame"),61);
    assert.equal(h.get("draft[1].source_start_frame"),61);
    assert.ok(h.getEl("renderFrames").disabled);
    assert.deepEqual(h.mutations(),["save-frame-recipe"]); // no POST on drag/key
    await h.click("save");await h.click("reopen");
    assert.equal(h.get("saved.revision"),2);
    assert.deepEqual(h.revisions[0],first);
    assert.equal(h.revisions[1].parent_id,first.id);
    return h.revisions[1];
}
function pythonDigest(recipe,media){
    const source="import json,sys; from montara_core.domain.execution import FrameShot,OutputProfile,snapshot_document,snapshot_digest; d=json.load(sys.stdin); r=d['recipe']; ids={r['master_representation_id'],*(s['representation_id'] for s in r['shots'])}; inputs=[{k:m[k] for k in ('representation_id','sha256','size_bytes')} for m in d['media'] if m['representation_id'] in ids]; print(snapshot_digest(snapshot_document(r['id'],r['master_representation_id'],tuple(FrameShot(**s) for s in r['shots']),OutputProfile(**r['profile']),inputs)))";
    const p=spawnSync(process.env.H42_PYTHON||"python3",["-I","-c",source],{input:JSON.stringify({recipe,media}),encoding:"utf8"});
    assert.equal(p.status,0,p.stderr);return p.stdout.trim();
}
test("G14 integer tick/offset/half-open roll and split preserve song/master duration",()=>{
    const ctx=vm.createContext({});vm.runInContext(editor,ctx);vm.runInContext(mixer,ctx);
    const E=vm.runInContext("FrameEditor",ctx),M=vm.runInContext("MixLevels",ctx);
    const a=MEDIA[0].representation_id,b=MEDIA[1].representation_id,c={songFrames:120,sourceFrames:{[a]:180,[b]:180}};
    const first=[{representation_id:a,song_start_frame:0,source_start_frame:5,frame_count:60},
        {representation_id:b,song_start_frame:60,source_start_frame:9,frame_count:60}];
    const second=E.roll(first,1,61,c);
    assert.equal(second[0].frame_count,61);assert.equal(second[1].source_start_frame,10);
    assert.equal(E.shotAt(second,60),0);assert.equal(E.shotAt(second,61),1);assert.equal(E.shotAt(second,120),-1);
    assert.deepEqual(clone(E.sourceAt(second,61)),{index:1,representation_id:b,source_frame:10});
    assert.equal(E.sourceAt(first,80).source_frame,E.sourceAt(second,80).source_frame);
    const split=E.split(second,1,62,c);assert.equal(split[1].frame_count,1);assert.equal(E.shotAt(split,62),2);
    assert.equal(E.sourceAt(split,62).source_frame,11);assert.ok(E.validate(split,c));
    assert.throws(()=>E.roll(first,1,61.1,c));assert.throws(()=>E.chooseSource(first,1,U(99),0,c));
    assert.throws(()=>E.chooseSource(first,1,b,130,c));assert.equal(first[1].song_start_frame,60);
    assert.equal(M.offset(M.prepare({auto_gain_db:-6,fader_db:2})),2);
    console.log("G14_FRAME61_OFFSET_HALFOPEN=PASS MIXLEVELS_OFFSET=PASS");
});
test("isolated Stage entry: frame61 saved/reopened, preview exact, export waits for capability ACK",async()=>{
    const h=fixture(),r=await second(h);
    assert.equal(h.revisions[1].shots[1].song_start_frame,61);
    assert.equal(h.revisions[1].shots[1].source_start_frame,61);
    await h.click("preview");
    const q=h.sent.at(-1).data;assert.equal(q.type,"preview-request");
    const {snapshot,...identity}=q.body;
    assert.equal(identity.snapshot_sha256,pythonDigest(r,MEDIA));
    assert.equal(snapshot.schema,2);assert.equal(snapshot.recipe_revision_id,r.id);
    assert.equal(h.get("phase"),"preview-requested");
    await h.message("preview-ready",identity);
    assert.equal(h.get("phase"),"preview-active");
    assert.ok(h.getEl("save").disabled&&h.getEl("renderFrames").disabled);
    await h.message("preview-state",{...identity,frame:61,state:"playing"});
    assert.match(h.getEl("preview-status").textContent,/plano 2/);
    const status=h.getEl("preview-status").textContent;
    await h.message("preview-state",{...identity,recipe_revision_id:U(99),frame:0,state:"ended"});
    assert.equal(h.getEl("preview-status").textContent,status);
    await h.click("preview-stop");assert.equal(h.sent.at(-1).data.type,"preview-stop");
    await h.message("preview-stopped",identity);assert.equal(h.get("phase"),"editing");
    await h.click("renderFrames");
    assert.equal(h.sent.at(-1).data.type,"prepare-export");assert.deepEqual(h.sent.at(-1).data.body,identity);
    assert.deepEqual(h.mutations(),["save-frame-recipe","save-frame-recipe"]);
    await h.message("export-ready",identity);
    assert.equal(h.get("phase"),"running");assert.equal(h.get("outputDuration"),180);
    const m=h.sent.at(-1).data;assert.equal(m.type,"assignment");
    assert.deepEqual(m.body.scope,S);assert.equal(m.body.recipe_revision_id,r.id);
    assert.equal(m.body.snapshot_sha256,identity.snapshot_sha256);assert.deepEqual(m.body.ref,R);
    assert.deepEqual(h.mutations(),["save-frame-recipe","save-frame-recipe","create-job","claim","assign"]);
    console.log("OWNER_R2_FRAME61=PASS PYTHON_DIGEST=PASS PREVIEW_EXPORT_CORRELATION=PASS");
});
test("wrong, late or stale readiness never creates a job; uncertain job ACK never replays",async()=>{
    for(const mode of ["wrong","late","stale","after-job"]){
        const h=fixture({staleLatest:mode==="stale",expireAfterJob:mode==="after-job"});
        await second(h);await h.click("renderFrames");const b=h.sent.at(-1).data.body;
        if(mode==="late")h.advance(60000);
        await h.message("export-ready",mode==="wrong"?{...b,snapshot_sha256:"0".repeat(64)}:b);
        assert.equal(h.get("phase"),"stop",mode);
        assert.deepEqual(h.mutations(),mode==="after-job"?["save-frame-recipe","save-frame-recipe","create-job"]:["save-frame-recipe","save-frame-recipe"]);
        await h.message("export-ready",b);
        assert.equal(h.mutations().filter(x=>x==="create-job").length,mode==="after-job"?1:0);
        assert.equal(h.sent.filter(x=>x.data.type==="assignment").length,0);
    }
});
test("pointer drag is draft only; invalid source and lost save ACK stop without job",async()=>{
    const h=fixture();await editing(h);
    const handle=h.handle(),e={button:0,clientX:60,pointerId:1,preventDefault(){},stopPropagation(){}};
    handle.onpointerdown(e);handle.onpointermove({...e,clientX:61});
    assert.equal(h.get("draft[1].song_start_frame"),60);assert.deepEqual(h.mutations(),[]);
    handle.onpointerup({...e,clientX:61});
    assert.equal(h.get("draft[1].song_start_frame"),61);assert.deepEqual(h.mutations(),[]);
    const controls=h.getEl("frameGrid").children[0].children;
    controls[1].value=U(99);controls[3].onclick();
    assert.equal(h.get("draft[0].representation_id"),MEDIA[0].representation_id);assert.deepEqual(h.mutations(),[]);
    const lost=fixture({lostSave:true});await editing(lost);await lost.click("save");
    assert.equal(lost.get("phase"),"stop");assert.deepEqual(lost.mutations(),["save-frame-recipe"]);
    assert.ok(lost.getEl("renderFrames").disabled);
});
