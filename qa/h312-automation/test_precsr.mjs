import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import {createHash,createHmac,webcrypto} from "node:crypto";
const script=fs.readFileSync(new URL("./local.js",import.meta.url),"utf8");
const ids=[...fs.readFileSync(new URL("./local.html",import.meta.url),"utf8").matchAll(/id="([^"]+)"/g)].map(x=>x[1]);
const origin="https://h3.example.test",channel="a".repeat(64),secret="b".repeat(64),challenge="c".repeat(64);
const sign=(direction,n,raw)=>createHmac("sha256",Buffer.from(secret,"hex")).update(direction+"\n"+n+"\n"+createHash("sha256").update(raw).digest("hex")).digest("hex");
async function setup(mode){
 const nodes=Object.fromEntries(ids.map(id=>[id,{textContent:"",disabled:false,hidden:false,events:{},addEventListener(k,f){this.events[k]=f;}}]));
 const events={},outgoing=[],calls=[];
 let unblock=null;
 const popup={closed:false,postMessage(m,target){assert.equal(target,origin);outgoing.push(JSON.parse(JSON.stringify(m)));}};
 const location={hash:"#"+secret+"-"+channel,protocol:"http:",hostname:"127.0.0.1",pathname:"/"};
 const window={open(){return popup;},addEventListener(k,f){events[k]=f;}};
 const fetch=async(path,o)=>{
   const seq=o.headers["X-Montara-Seq"],raw=Buffer.from(o.body);
   assert.equal(o.headers["X-Montara-Mac"],sign("request",seq,raw));assert.ok(!raw.toString().includes(secret));
   const m=JSON.parse(raw);calls.push(m.type);
   if(m.type==="probe"&&mode==="dead")throw new Error("PRIVATE_SECRET_SENTINEL");
   if(m.type==="probe"&&mode==="delay")await new Promise(resolve=>{unblock=resolve;});
   const bodies={info:{origin,destination:"local",link_until:Math.floor(Date.now()/1000)+600},ready:{},probe:{challenge},invite:{csr:"fixture"}};
   let out={v:1,channel,type:{probe:"probe-ok",invite:"csr"}[m.type]||m.type,body:bodies[m.type]};
   if(m.type==="probe"&&mode==="guard")out={v:1,channel,type:"stop",body:{reason:"STOP",phase:"ready",code:"PROBE_LOCK"}};
   if(m.type==="probe"&&mode==="wrong")out.body={challenge:"d".repeat(64)};
   const bytes=Buffer.from(JSON.stringify(out));
   return new Response(bytes,{headers:{"X-Montara-Mac":m.type==="probe"&&mode==="mac"?"0".repeat(64):sign("response",seq,bytes)}});
 };
 await vm.runInContext(script,vm.createContext({document:{getElementById:id=>nodes[id]},window,location,
    history:{replaceState(){location.hash="";}},crypto:webcrypto,TextEncoder,TextDecoder,Uint8Array,URL,
    Date,fetch,setInterval:()=>1,clearInterval:()=>{},setTimeout:()=>1,clearTimeout:()=>{}}));
 await nodes.open.events.click();
 const receive=(type,body,src=popup,o=origin)=>events.message({origin:o,source:src,data:{v:1,channel,type,body}});
 await receive("ready",{});
 return {nodes,outgoing,calls,receive,popup,unblock:()=>unblock?.(),isBlocked:()=>unblock!==null};
}
const good=await setup("ok");
await good.receive("probe",{challenge},{});await good.receive("probe",{challenge},good.popup,"https://wrong.example");
assert.deepEqual(good.calls,["info","ready"]);
await good.receive("probe",{challenge});
assert.equal(good.outgoing.at(-1).type,"probe-ok");
await good.receive("invite",{});
assert.equal(good.outgoing.at(-1).type,"csr");
assert.deepEqual(good.calls,["info","ready","probe","invite"]);
for(const [mode,code] of [["dead","RPC_NETWORK"],["guard","PROBE_LOCK"],["wrong","RPC_RESPONSE"],["mac","RPC_MAC"]]){
 const x=await setup(mode);await x.receive("probe",{challenge});
 assert.equal(x.outgoing.at(-1).type,"stop");assert.equal(x.outgoing.at(-1).body.code,code);
 assert.match(x.nodes.status.textContent,new RegExp(code));assert.ok(!JSON.stringify(x.outgoing).includes("PRIVATE_SECRET_SENTINEL"));
 await x.receive("invite",{});assert.deepEqual(x.calls,["info","ready","probe"]);
}
const late=await setup("delay");
const inFlight=late.receive("probe",{challenge});
while(!late.isBlocked())await new Promise(resolve=>setImmediate(resolve));
await late.receive("stop",{reason:"STOP"});
late.unblock();await inFlight;
assert.ok(!late.outgoing.some(x=>x.type==="probe-ok"));
await late.receive("invite",{});assert.deepEqual(late.calls,["info","ready","probe"]);
console.log("H312_PRECSR_JS_FRESH_PROBE_DIAGNOSTICS=PASS");
