import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import {createHash,createHmac,webcrypto} from "node:crypto";
const script=fs.readFileSync(new URL("./local.js",import.meta.url),"utf8");
const html=fs.readFileSync(new URL("./local.html",import.meta.url),"utf8");
const ids=[...html.matchAll(/id="([^"]+)"/g)].map(x=>x[1]);
const origin="https://h3.example.test", channel="a".repeat(64), secret="b".repeat(64);
const key=Buffer.from(secret,"hex");
const sign=(direction,n,raw)=>createHmac("sha256",key).update(direction+"\n"+n+"\n"+createHash("sha256").update(raw).digest("hex")).digest("hex");
async function make(corrupt=false){
 const nodes=Object.fromEntries(ids.map(id=>[id,{textContent:"",disabled:false,hidden:false,events:{},addEventListener(k,f){this.events[k]=f;}}]));
 const events={},outgoing=[],calls=[];
 const popup={closed:false,postMessage(m,target){assert.equal(target,origin);assert.ok(!JSON.stringify(m).includes(secret));outgoing.push(JSON.parse(JSON.stringify(m)));}};
 const location={hash:"#"+secret+"-"+channel,protocol:"http:",hostname:"127.0.0.1",pathname:"/"};
 const window={open(path,target){assert.equal(path,origin+"/pairing-auto");assert.equal(target,"_blank");return popup;},addEventListener(k,f){events[k]=f;}};
 const fetch=async(path,o)=>{
   assert.equal(path,"/rpc");assert.equal(o.credentials,"omit");assert.equal(o.redirect,"error");
   const seq=o.headers["X-Montara-Seq"],raw=Buffer.from(o.body);
   assert.equal(o.headers["X-Montara-Mac"],sign("request",seq,raw));assert.ok(!JSON.stringify(o.headers).includes(secret));
   assert.ok(!raw.toString().includes(secret));
   const m=JSON.parse(raw);calls.push(m.type);
   const bodies={info:{origin,destination:"local",link_until:Math.floor(Date.now()/1000)+600},ready:{},probe:{challenge:"c".repeat(64)},invite:{csr:"synthetic"},certificate:{owner:"synthetic"},
       "prepare-av":{representations:[]},assignment:{status:"succeeded"},delivered:{},stop:{reason:"STOP"}};
   const types={probe:"probe-ok",invite:"csr",certificate:"active","prepare-av":"media",assignment:"result"};
   const response=Buffer.from(JSON.stringify({v:1,channel,type:types[m.type]||m.type,body:bodies[m.type]}));
   return new Response(response,{headers:{"X-Montara-Mac":corrupt?"0".repeat(64):sign("response",seq,response)}});
 };
 const context=vm.createContext({document:{getElementById:id=>nodes[id]},window,location,
    history:{replaceState(){location.hash="";}},crypto:webcrypto,TextEncoder,TextDecoder,Uint8Array,URL,
    fetch,setInterval:()=>1,clearInterval:()=>{},setTimeout:()=>1,clearTimeout:()=>{},Date});
 await vm.runInContext(script,context);
 const receive=(type,body,src=popup,sourceOrigin=origin)=>events.message({origin:sourceOrigin,source:src,data:{v:1,channel,type,body}});
 return {nodes,outgoing,calls,location,receive,popup};
}
const good=await make();
assert.equal(good.location.hash,"");
assert.equal(good.nodes.open.disabled,false);
await good.nodes.open.events.click();
assert.equal(good.outgoing[0].type,"init");
await good.receive("invite",{},{});await good.receive("invite",{},good.popup,"https://wrong.example");
assert.deepEqual(good.calls,["info","ready"]);
await good.receive("ready",{});
await good.receive("probe",{challenge:"c".repeat(64)});
assert.equal(good.outgoing.at(-1).type,"probe-ok");
await good.receive("invite",{invitation:"synthetic"});assert.equal(good.outgoing.at(-1).type,"csr");
await good.receive("certificate",{certificate:"synthetic"});assert.equal(good.outgoing.at(-1).type,"active");
await good.receive("prepare-av",{scope:{}});assert.equal(good.nodes.consent.disabled,false);
assert.ok(!good.calls.includes("prepare-av"));await good.nodes.consent.events.click();
assert.equal(good.outgoing.at(-1).type,"media");
await good.receive("assignment",{scope:{},ref:{},request_id:"synthetic"});
assert.equal(good.outgoing.at(-1).type,"result");
assert.deepEqual(good.calls.slice(0,7),["info","ready","probe","invite","certificate","prepare-av","assignment"]);
const bad=await make(true);
assert.equal(bad.nodes.open.disabled,true);assert.match(bad.nodes.status.textContent,/STOP/);
assert.deepEqual(bad.calls,["info"]);
console.log("H312_JS_HMAC_ORIGIN_SOURCE_CONSENT_FLOW=PASS; NETWORK_STUB");
