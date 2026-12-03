import assert from "node:assert/strict";
import vm from "node:vm";
import {webcrypto} from "node:crypto";
import edge from "./edge.mjs";
const origin="https://h3.example.test", account="11111111-1111-4111-8111-111111111111",
 project="22222222-2222-4222-8222-222222222222", device="33333333-3333-4333-8333-333333333333";
const scope={owner:account,project,device,origin,environment:"montara-wan-h310b"};
const session="synthetic-context", code="A".repeat(43), now=Math.floor(Date.now()/1000);
const ctx={access:{aud:"synthetic-aud"}}, env={PUBLIC_ORIGIN:origin,ACCESS_AUD:"synthetic-aud",
 CORE:{fetch:async()=>{throw Error("unexpected upstream");}}};
const req=(path,options={})=>new Request(origin+path,options);
assert.equal((await edge.fetch(req("/pairing"),env,{})).status,403);
assert.equal((await edge.fetch(req("/pairing.js?x=1"),env,ctx)).status,400);
assert.equal((await edge.fetch(req("/pairing",{method:"POST"}),env,ctx)).status,405);
assert.equal((await edge.fetch(req("/pairing-x"),env,ctx)).status,404);
const page=await edge.fetch(req("/pairing"),env,ctx);
assert.equal(page.status,200);assert.equal(page.headers.get("Cache-Control"),"private, no-store");
assert.match(page.headers.get("Content-Security-Policy"),/default-src 'none'/);
const html=await page.text(), script=await (await edge.fetch(req("/pairing.js"),env,ctx)).text();
assert.match(html,/src="\/pairing.js"/);assert.ok(!html.includes(session));
const ids=[...html.matchAll(/id="([^"]+)"/g)].map(m=>m[1]);
function scenario(){
const nodes=Object.fromEntries(ids.map(id=>[id,{value:"",textContent:"",disabled:false,events:{},
 addEventListener(name,fn){this.events[name]=fn;},focus(){},select(){}}]));
const operations=[], projects=[];
let changeSession=false, loseInvite=false, loseRevoke=false, clip="";
const fakeFetch=async(path,options)=>{
 assert.equal(options.credentials,"same-origin");assert.equal(options.cache,"no-store");assert.equal(options.redirect,"error");
 let body=options.body?JSON.parse(options.body):null;
 if(body){assert.equal(body.session_context,session);delete body.session_context;operations.push([path,body]);}
 let data;
 if(path==="/api/me") data={account_id:account,session_context:changeSession?"other":session};
 else if(path==="/api/projects"&&!body)data=projects;
 else if(path==="/api/projects"){data={id:project,owner_id:account,name:body.name};projects.push(data);}
 else if(path==="/api/companion/invite"){
   assert.deepEqual(body,{project_id:project,rotate_device_id:null,consent:true});
   if(loseInvite)throw Error("lost");data={invitation:code,expires_at:now+300,scope};
 }else if(path==="/api/companion/invite-approve"){
   assert.equal(body.invitation,code);assert.equal(body.consent,true);
   data={certificate:"-----BEGIN CERTIFICATE-----\nsynthetic\n",certificate_sha256:"b".repeat(64),expires_at:now+86400,scope};
 }else if(path==="/api/companion/revoke"){assert.deepEqual(body,{device_id:device,consent:true});if(loseRevoke)throw Error("lost");data={revoked:true};}
 else throw Error("unexpected request");
 return new Response(JSON.stringify(data),{headers:{"X-Montara-Session-Context":session}});
};
vm.runInNewContext(script,{document:{getElementById:id=>nodes[id]},location:{origin,protocol:"https:"},
 fetch:fakeFetch,crypto:webcrypto,TextEncoder,Uint8Array,navigator:{clipboard:{writeText:async v=>{clip=v;}}},Date});
const click=id=>nodes[id].events.click();
return {nodes,operations,click,getClip:()=>clip,change:()=>{changeSession=true;},loseInvite:()=>{loseInvite=true;},loseRevoke:()=>{loseRevoke=true;},seed:()=>{projects.push({id:project,owner_id:account,name:"H3.11 Control WAN"});}};
}
const s=scenario(),{nodes,operations,click}=s;
assert.equal(operations.length,0);await click("start");assert.equal(operations.length,0);
await click("invite");assert.equal(operations.length,2);
await click("copy-invite");assert.equal(JSON.parse(s.getClip()).invitation,code);
const csr="-----BEGIN CERTIFICATE REQUEST-----\nsynthetic\n";
const digest=Buffer.from(await webcrypto.subtle.digest("SHA-256",new TextEncoder().encode(csr))).toString("hex");
nodes.packet.value=JSON.stringify({invitation:code,csr,csr_sha256:"0".repeat(64),confirmation_sha256:"c".repeat(64)});
await nodes.packet.events.input();assert.equal(nodes.approve.disabled,true);
nodes.packet.value=JSON.stringify({invitation:code,csr,csr_sha256:digest,confirmation_sha256:"c".repeat(64)});
await nodes.packet.events.input();assert.equal(nodes.approve.disabled,false);assert.equal(nodes.fingerprint.textContent,digest);
await click("approve");assert.equal(operations.length,3);await click("copy-cert");assert.equal(JSON.parse(s.getClip()).certificate_sha256,"b".repeat(64));
await click("revoke");assert.equal(operations.length,4);assert.match(nodes.status.textContent,/REVOCACIÓN CONFIRMADA/);
assert.equal(nodes.certificate.value,"");assert.ok(!JSON.stringify(nodes).includes(session));
console.log("H311_EDGE_ACCESS_ASSETS_FLOW=PASS; NO_NETWORK");

const bad=scenario(); await bad.click("start"); bad.change(); await bad.click("invite");
assert.equal(bad.operations.length,0);assert.equal(bad.nodes.invite.disabled,true);
assert.match(bad.nodes.status.textContent,/STOP/);
const lost=scenario();await lost.click("start");lost.loseInvite();await lost.click("invite");
assert.equal(lost.operations.length,2);assert.equal(lost.nodes.invite.disabled,true);
assert.equal(lost.nodes.invitation.value,"");await lost.click("invite");assert.equal(lost.operations.length,2);
const rev=scenario();await rev.click("start");await rev.click("invite");
rev.nodes.packet.value=JSON.stringify({invitation:code,csr,csr_sha256:digest,confirmation_sha256:"c".repeat(64)});
await rev.nodes.packet.events.input();await rev.click("approve");
rev.loseRevoke();await rev.click("revoke");assert.equal(rev.operations.length,4);
assert.equal(rev.nodes.revoke.disabled,true);await rev.click("revoke");assert.equal(rev.operations.length,4);
console.log("H311_UNCERTAIN_ACK_AND_SESSION_FENCES=PASS");

const re=scenario();re.seed();await re.click("start");
assert.equal(re.nodes.invite.disabled,true);assert.equal(re.nodes["revoke-existing"].disabled,false);
re.nodes["recovery-scope"].value=JSON.stringify(scope);await re.click("revoke-existing");
assert.equal(re.operations.length,1);assert.match(re.nodes.status.textContent,/REVOCACIÓN CONFIRMADA/);
const wrong=scenario();wrong.seed();await wrong.click("start");
wrong.nodes["recovery-scope"].value=JSON.stringify({...scope,owner:device});await wrong.click("revoke-existing");
assert.equal(wrong.operations.length,0);assert.equal(wrong.nodes.invite.disabled,true);
console.log("H311_REOPEN_REVOKE_ONLY=PASS");
