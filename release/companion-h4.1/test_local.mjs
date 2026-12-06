import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import {createHash,createHmac,webcrypto} from "node:crypto";
const script=fs.readFileSync(new URL("./local.js",import.meta.url),"utf8");
const ids=[...fs.readFileSync(new URL("./local.html",import.meta.url),"utf8").matchAll(/id="([^"]+)"/g)].map(x=>x[1]);
const origin="https://h3.example.test",channel="a".repeat(64),secret="b".repeat(64);
const choice={challenge:"c".repeat(64),owner:"11111111-1111-4111-8111-111111111111",project:"22222222-2222-4222-8222-222222222222"};
const sign=(direction,n,raw)=>createHmac("sha256",Buffer.from(secret,"hex")).update(direction+"\n"+n+"\n"+createHash("sha256").update(raw).digest("hex")).digest("hex");
async function setup(wrong=false){
 const nodes=Object.fromEntries(ids.map(id=>[id,{textContent:"",disabled:false,hidden:false,events:{},addEventListener(k,f){this.events[k]=f;}}]));
 const events={},outgoing=[],calls=[];
 const popup={closed:false,postMessage(m,target){assert.equal(target,origin);outgoing.push(JSON.parse(JSON.stringify(m)));}};
 const location={hash:"#"+secret+"-"+channel,protocol:"http:",hostname:"127.0.0.1",pathname:"/"};
 const window={open(){return popup;},addEventListener(k,f){events[k]=f;}};
 const fetch=async(path,o)=>{
   const seq=o.headers["X-Montara-Seq"],raw=Buffer.from(o.body);
   assert.equal(o.headers["X-Montara-Mac"],sign("request",seq,raw));assert.ok(!raw.toString().includes(secret));
   const m=JSON.parse(raw);calls.push(m);
   const bodies={info:{origin,destination:"local",link_until:Math.floor(Date.now()/1000)+600},ready:{},
        probe:wrong?{...choice,project:choice.owner}:choice,invite:{csr:"fixture"},certificate:{owner:"fixture"},
        "prepare-av":{representations:[]},assignment:{status:"succeeded"},delivered:{}};
   const out={v:1,channel,type:{probe:"probe-ok",invite:"csr",certificate:"active","prepare-av":"media",assignment:"result"}[m.type]||m.type,body:bodies[m.type]};
   const bytes=Buffer.from(JSON.stringify(out));
   return new Response(bytes,{headers:{"X-Montara-Mac":sign("response",seq,bytes)}});
 };
 await vm.runInContext(script,vm.createContext({document:{getElementById:id=>nodes[id]},window,location,
    history:{replaceState(){location.hash="";}},crypto:webcrypto,TextEncoder,TextDecoder,Uint8Array,URL,
    Date,fetch,setInterval:()=>1,clearInterval:()=>{},setTimeout:()=>1,clearTimeout:()=>{}}));
 await nodes.open.events.click();
 const receive=(type,body,src=popup,o=origin)=>events.message({origin:o,source:src,data:{v:1,channel,type,body}});
 await receive("ready",{});
 return {nodes,outgoing,calls,receive,popup};
}
const good=await setup();
await good.receive("probe",choice);assert.deepEqual(good.outgoing.at(-1).body,choice);
assert.match(good.nodes.project.textContent,new RegExp(choice.project));
await good.receive("invite",{});await good.receive("certificate",{});
await good.receive("prepare-av",{scope:{project:choice.project}});
assert.ok(!good.calls.some(x=>x.type==="prepare-av"));
await good.nodes.consent.events.click();
const assignment={scope:{project:choice.project},ref:{id:"fixture"},request_id:"h41-fixture",recipe_revision_id:"revision",snapshot_sha256:"d".repeat(64)};
await good.receive("assignment",assignment);
assert.deepEqual(good.calls.find(x=>x.type==="assignment").body,assignment);
assert.equal(good.outgoing.at(-1).type,"result");
const bad=await setup(true);await bad.receive("probe",choice);
assert.equal(bad.outgoing.at(-1).body.code,"RPC_RESPONSE");
await bad.receive("invite",{});assert.ok(!bad.calls.some(x=>x.type==="invite"));
console.log("H41_LOCAL_PROJECT_PROBE_ASSIGNMENT_CORRELATION=PASS; RPC_STUB");
