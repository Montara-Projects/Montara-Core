// H4.1 owner differential only. Real WebCrypto, actual Core's Python
// canonical snapshot function as independent oracle; DOM/Fetch/window doubles.
import {readFileSync} from "node:fs";
import {webcrypto} from "node:crypto";
import {spawnSync} from "node:child_process";
import vm from "node:vm";
import assert from "node:assert/strict";
import {test} from "node:test";

const code=readFileSync(new URL("./pairing-auto.js",import.meta.url),"utf8");
const U=n=>"00000000-0000-4000-8000-"+String(n).padStart(12,"0");
const CTX="a".repeat(43),CH="b".repeat(64),ORIGIN="https://owner.test",LOOP="http://127.0.0.1:49153";
const P={id:U(2),owner_id:U(1),name:"H4.1 Receta editable"};
const OLD={id:U(20),owner_id:U(1),name:"H3.11 Control WAN"};
const S={owner:U(1),project:P.id,device:U(3),origin:ORIGIN,environment:"montara-wan-h310b"};
const R={job_id:U(8),id:U(10),generation:1,task_id:U(9)};
const MEDIA=[0,1,2].map(n=>({kind:n===2?"audio":"video",representation_id:U(n+4),revision:1,sha256:String(n+1).repeat(64),size_bytes:1234+n}));
const PROFILE={width:1920,height:1080,fps:30,video_codec:"h264",audio_codec:"aac",container:"mp4"};
const clone=x=>JSON.parse(JSON.stringify(x));
class Element{
    constructor(tag="div"){this.tag=tag;this.children=[];this.events={};this.textContent="";this.disabled=false;this.hidden=true;this.value="";}
    addEventListener(type,fn){this.events[type]=fn;}
    setAttribute(){}
    append(...children){this.children.push(...children);}
    replaceChildren(...children){this.children=children;}
    querySelectorAll(){return this.children.flatMap(e=>[...(["select","input"].includes(e.tag)?[e]:[]),...e.querySelectorAll()]);}
    get valueAsNumber(){return Number(this.value);}
}
async function settled(h){
    for(let i=0;i<200;i++){if(!h.get("busy"))return;await new Promise(r=>setTimeout(r,5));}
    assert.fail("owner operation did not settle");
}
function fixture(opts={}){
    const elems=new Map(),listeners={},sent=[],calls=[],revisions=[];
    let projects=opts.existing?[OLD,P]:[OLD],ctxValue=CTX;
    const peer={closed:false,postMessage(data,target){sent.push({data:clone(data),target});}};
    const window={opener:peer,addEventListener(type,fn){listeners[type]=fn;}};
    const getEl=id=>{if(!elems.has(id))elems.set(id,new Element());return elems.get(id);};
    const response=(data,status=200)=>({ok:status>=200&&status<300,status,headers:{get(k){assert.equal(k,"X-Montara-Session-Context");return ctxValue;}},
        async json(){return clone(data);}});
    async function fetch(path,options){
        assert.equal(options.credentials,"same-origin");
        const b=options.body===undefined?undefined:JSON.parse(options.body);calls.push({path,body:b});
        if(b!==undefined){assert.equal(b.session_context,ctxValue);assert.equal(options.method,"POST");}
        if(path==="/api/me")return response({account_id:U(1),session_context:ctxValue});
        if(path==="/api/projects"){
            if(b===undefined)return response(projects);
            assert.deepEqual(b,{name:P.name,session_context:CTX});assert.equal(projects.length,1);projects=[OLD,P];return response(P,201);
        }
        if(path==="/api/projects/"+P.id+"/recipe"){
            assert.equal(b,undefined);
            if(opts.staleLatest&&revisions.length>=2)return response({...revisions.at(-1),id:U(80),revision:3,parent_id:revisions.at(-1).id});
            return response(revisions.at(-1)??null);
        }
        if(path.startsWith("/api/recipes/")){
            const r=revisions.find(r=>path.endsWith(r.id));assert.ok(r);assert.equal(b,undefined);
            return response(opts.tamperRead?{...r,shots:[{...r.shots[0],end_ms:r.shots[0].end_ms+100}]}:r);
        }
        const op=path.replace("/api/companion/","");
        if(op==="invite"){
            assert.deepEqual(b,{project_id:P.id,rotate_device_id:null,consent:true,session_context:CTX});
            return response({invitation:"c".repeat(43),expires_at:Math.floor(Date.now()/1000)+300,scope:S});
        }
        if(op==="save-recipe"){
            assert.equal(b.expected_revision,revisions.at(-1)?.id??null);
            assert.equal(b.project_id,P.id);assert.equal(b.master,MEDIA[2].representation_id);assert.equal(b.consent,true);
            const r={id:U(30+revisions.length),project_id:P.id,revision:revisions.length+1,parent_id:b.expected_revision,
                master_representation_id:b.master,shots:b.shots,profile:PROFILE};
            revisions.push(r);
            if(opts.lostSave)throw Error("ACK lost");
            return response(r);
        }
        if(op==="create-job"){
            assert.equal(b.recipe_id,revisions.at(-1).id);assert.equal(b.project_id,P.id);assert.match(b.key,/^h41-/);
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
        location:{protocol:"https:",origin:ORIGIN},crypto:webcrypto,TextEncoder,AbortSignal,performance:{now:()=>0},
        fetch,setTimeout:()=>1,clearTimeout(){},setInterval:()=>1});
    vm.runInContext(code,ctx);
    return {get:n=>vm.runInContext(n,ctx),run:s=>vm.runInContext(s,ctx),getEl,sent,calls,revisions,peer,
        mutations:()=>calls.filter(x=>x.body!==undefined).map(x=>x.path.split("/").at(-1)),
        async message(type,body,{source=peer,origin=LOOP,channel=CH}={}){
            listeners.message({source,origin,data:{v:1,channel,type,body}});await settled(this);
        },
        async click(id){const e=getEl(id);assert.equal(e.disabled,false,"disabled "+id);await e.events.click();await settled(this);},
        edit(index,camera,start,end){
            const row=getEl("shots").children[index];assert.ok(row);
            for(const [el,value,event] of [[row.children[1],camera,"change"],[row.children[2],String(start),"input"],[row.children[3],String(end),"input"]]){
                assert.equal(el.disabled,false);el.value=value;el.events[event]();
            }
        }
    };
}
async function choose(h){
    await h.message("init",{device_label:"Companion Windows",mode:"initial"});
    assert.equal(h.get("phase"),"choose");assert.deepEqual(h.mutations(),[]);
    await h.click("choose-project");assert.equal(h.get("phase"),"ready");
}
async function editing(h){
    await choose(h);
    // Previous link ceremony is accredited. Inject exact active scope at
    // this boundary rather than repeat CSR/CA/hello gates.
    h.run("scope="+JSON.stringify(S)+";approved=true;phase='active';render()");
    await h.click("mount");assert.equal(h.get("phase"),"media");
    await h.message("media",{scope:S,representations:MEDIA});
    assert.equal(h.get("phase"),"editing");assert.equal(h.getEl("export").disabled,true);
}
async function second(h){
    await editing(h);
    await h.click("save");assert.equal(h.revisions.length,1);
    const first=clone(h.revisions[0]);
    assert.ok(h.calls.some(c=>c.path==="/api/recipes/"+first.id));
    h.edit(0,MEDIA[1].representation_id,1300,2400);
    await h.click("add-shot");h.edit(1,MEDIA[1].representation_id,100,900);
    assert.ok(h.getEl("export").disabled);
    await h.click("save");
    assert.equal(h.revisions.length,2);assert.deepEqual(h.revisions[0],first);
    assert.equal(h.revisions[1].parent_id,first.id);
    assert.equal(h.get("saved.revision"),2);
    return h.revisions[1];
}
function pythonDigest(recipe,media){
    const source="import json,sys; from montara_core.domain.execution import Shot,OutputProfile,snapshot_document,snapshot_digest; d=json.load(sys.stdin); r=d['recipe']; ids={r['master_representation_id'],*(s['representation_id'] for s in r['shots'])}; inputs=[{k:m[k] for k in ('representation_id','sha256','size_bytes')} for m in d['media'] if m['representation_id'] in ids]; print(snapshot_digest(snapshot_document(r['id'],r['master_representation_id'],tuple(Shot(**s) for s in r['shots']),OutputProfile(**r['profile']),inputs)))";
    const p=spawnSync(process.env.H41_PYTHON||"python3",["-I","-c",source],{input:JSON.stringify({recipe,media}),encoding:"utf8"});
    assert.equal(p.status,0,p.stderr);return p.stdout.trim();
}
test("explicit new project and probe bound to owner/project before invite",async()=>{
    const h=fixture();await choose(h);assert.deepEqual(h.mutations(),["projects"]);
    await h.click("link");assert.equal(h.get("phase"),"probing");
    const probe=h.sent.at(-1);assert.equal(probe.data.type,"probe");
    assert.deepEqual(Object.keys(probe.data.body).sort(),["challenge","owner","project"]);
    assert.equal(probe.data.body.project,P.id);assert.equal(probe.data.body.owner,P.owner_id);
    assert.deepEqual(h.mutations(),["projects"]);
    await h.message("probe-ok",probe.data.body);
    assert.equal(h.get("phase"),"csr");assert.deepEqual(h.mutations(),["projects","invite"]);
    const wrong=fixture({existing:true});await choose(wrong);
    await wrong.click("link");const b=wrong.sent.at(-1).data.body;
    await wrong.message("probe-ok",{...b,project:OLD.id});
    assert.equal(wrong.get("phase"),"stop");assert.deepEqual(wrong.mutations(),[]);
});
test("r1 immutable, distinct r2 saved/reopened, subset snapshot and exact export",async()=>{
    const h=fixture({existing:true}),r=await second(h);
    await h.click("reopen");assert.equal(h.get("saved.id"),r.id);
    assert.deepEqual(clone(h.get("draft")),r.shots);
    await h.click("export");
    assert.equal(h.get("phase"),"running");assert.equal(h.get("outputDuration"),1900);
    const m=h.sent.findLast(x=>x.data.type==="assignment").data.body;
    assert.deepEqual(Object.keys(m).sort(),["recipe_revision_id","ref","request_id","scope","snapshot_sha256"]);
    assert.equal(m.recipe_revision_id,r.id);assert.equal(m.snapshot_sha256,pythonDigest(r,MEDIA));
    assert.deepEqual(m.ref,R);
    assert.deepEqual(h.mutations(),["save-recipe","save-recipe","create-job","claim","assign"]);
    assert.ok(h.getEl("export").disabled);
    console.log("OWNER_R2_REOPEN=PASS PYTHON_CANONICAL_DIGEST=PASS");
});
test("non-grid or unconsented source never saved, no silent rounding or stale export",async()=>{
    const h=fixture({existing:true});await editing(h);
    h.edit(0,MEDIA[0].representation_id,0,1033);await h.click("save");
    assert.deepEqual(h.mutations(),[]);assert.match(h.getEl("edit-status").textContent,/no se ha guardado ni redondeado/);
    h.edit(0,U(99),0,1000);await h.click("save");assert.deepEqual(h.mutations(),[]);
    const stale=fixture({existing:true,staleLatest:true});await second(stale);
    await stale.click("export");assert.equal(stale.get("phase"),"stop");
    assert.deepEqual(stale.mutations(),["save-recipe","save-recipe"]);
});
test("lost save ACK and mismatched re-open stop without replay or job",async()=>{
    for(const opts of [{lostSave:true},{tamperRead:true}]){
        const h=fixture({existing:true,...opts});await editing(h);await h.click("save");
        assert.equal(h.get("phase"),"stop");assert.deepEqual(h.mutations(),["save-recipe"]);
        assert.ok(h.getEl("export").disabled&&h.getEl("save").disabled);
    }
});
