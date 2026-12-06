// Focal owner interface only: real WebCrypto, simulated browser windows/fetch.
// No Core, physical Companion, public network, media or prior test replay.
import {readFileSync} from "node:fs";
import {createHash,webcrypto} from "node:crypto";
import vm from "node:vm";
import assert from "node:assert/strict";
import {test} from "node:test";

const code=readFileSync(new URL("./pairing-auto.js",import.meta.url),"utf8");
const U=n=>"00000000-0000-4000-8000-"+String(n).padStart(12,"0");
const CTX="a".repeat(43), CH="b".repeat(64), ORIGIN="https://montara.test",
    LOOP="http://127.0.0.1:49153", NAME="H3.11 Control WAN";
const P={id:U(2),owner_id:U(1),name:NAME};
const S={owner:U(1),project:U(2),device:U(3),origin:ORIGIN,environment:"montara-wan-h310b"};
const R={job_id:U(8),id:U(10),generation:1,task_id:U(9)};
const MEDIA=[0,1,2].map((n)=>({kind:n===2?"audio":"video",representation_id:U(n+4),
    revision:1,sha256:String(n+1).repeat(64),size_bytes:1234}));
const CSR="-----BEGIN CERTIFICATE REQUEST-----\nSYNTHETIC\n-----END CERTIFICATE REQUEST-----\n";
const PACKET={invitation:"c".repeat(43),csr:CSR,
    csr_sha256:createHash("sha256").update(CSR).digest("hex"),confirmation_sha256:"d".repeat(64)};
const PROFILE={width:1920,height:1080,fps:30,video_codec:"h264",audio_codec:"aac",container:"mp4"};
const clone=x=>JSON.parse(JSON.stringify(x));
const sleep=()=>new Promise(r=>setTimeout(r,5));
async function settled(h){
    for(let i=0;i<200;i++){
        if(!h.get("busy"))return;
        await sleep();
    }
    assert.fail("owner operation did not settle");
}
function fixture(opts={}){
    const elems=new Map(), listeners={}, sent=[], calls=[];
    let contextValue=CTX, auth=true, clock=0, timerId=0;
    const timers=new Map();let meCalls=0;
    const peer={closed:false,postMessage(data,target){sent.push({data:clone(data),target});}};
    const window={opener:peer,addEventListener(type,fn){listeners[type]=fn;}};
    const getEl=id=>{
        if(!elems.has(id))elems.set(id,{textContent:"",hidden:true,disabled:false,
            addEventListener(type,fn){this[type]=fn;}});
        return elems.get(id);
    };
    const response=(data,status=200,ctx=contextValue)=>({ok:status>=200&&status<300,status,
        headers:{get(k){assert.equal(k,"X-Montara-Session-Context");return ctx;}},
        async json(){return clone(data);}});
    async function fetch(path,options){
        assert.equal(options.credentials,"same-origin");
        assert.equal(options.cache,"no-store");
        assert.equal(options.redirect,"error");
        const b=options.body===undefined?undefined:JSON.parse(options.body);
        calls.push({path,body:b});
        if(b!==undefined){assert.equal(options.method,"POST");assert.equal(b.session_context,contextValue);
            assert.equal(options.headers["Content-Type"],"application/json");}
        if(path==="/api/me"){
            meCalls++;
            if(opts.delayMe===meCalls)clock+=10001;
            return auth?response({account_id:U(1),session_context:contextValue}):response({},401);
        }
        if(path==="/api/projects"){assert.equal(b,undefined);return response(opts.projects??[P]);}
        assert.equal(b.consent,true);
        const op=path.replace("/api/companion/","");
        if(opts.drop===op)throw new Error("lost ACK");
        const p={...b};delete p.session_context;
        if(op==="invite"){
            assert.deepEqual(p,{project_id:P.id,rotate_device_id:null,consent:true});
            const result=response({invitation:PACKET.invitation,expires_at:Math.floor(Date.now()/1000)+300,scope:S},200,opts.badInviteHeader?"x".repeat(43):contextValue);
            if(opts.delayInvite)clock+=10001;
            if(opts.changeAfterInvite)contextValue="z".repeat(43);
            return result;
        }
        if(op==="invite-approve"){
            assert.deepEqual(p,{...PACKET,consent:true});
            return response({certificate:"-----BEGIN CERTIFICATE-----\nSYNTHETIC\n",
                certificate_sha256:"e".repeat(64),expires_at:Math.floor(Date.now()/1000)+86400,scope:S});
        }
        if(op==="save-recipe"){
            assert.deepEqual(p,{project_id:P.id,expected_revision:null,master:U(6),shots:[
                {representation_id:U(4),start_ms:0,end_ms:2000},
                {representation_id:U(5),start_ms:2000,end_ms:4000},
                {representation_id:U(4),start_ms:4000,end_ms:6000}],consent:true});
            return response({id:U(7),project_id:P.id,revision:1,parent_id:null,
                master_representation_id:p.master,shots:p.shots,profile:PROFILE});
        }
        if(op==="create-job"){
            assert.equal(p.project_id,P.id);assert.equal(p.recipe_id,U(7));assert.match(p.key,/^h312-/);
            return response({id:R.job_id,project_id:P.id,state:"queued",generation:0,result:null,
                attempt_id:null,task_id:R.task_id});
        }
        if(op==="claim"){
            assert.deepEqual(p,{job_id:R.job_id,consent:true});
            const res=response(R);
            if(opts.changeAfterClaim)contextValue="z".repeat(43);
            return res;
        }
        if(op==="assign"){
            assert.deepEqual(p.ref,R);assert.equal(p.device_id,S.device);
            assert.equal(p.request_id,calls.find(x=>x.path.endsWith("create-job")).body.key);
            return response({assigned:true});
        }
        if(op==="revoke"){
            assert.deepEqual(p,{device_id:S.device,consent:true});
            return response({revoked:true});
        }
        assert.fail("unexpected path "+path);
    }
    // Timers are controlled explicitly in this dry gate. No production timer or real socket.
    const ctx=vm.createContext({document:{getElementById:getEl},window,
        location:{protocol:"https:",origin:ORIGIN},crypto:webcrypto,TextEncoder,AbortSignal,
        fetch,performance:{now:()=>clock},setTimeout:fn=>{timers.set(++timerId,fn);return timerId;},
        clearTimeout:id=>timers.delete(id),setInterval:fn=>{listeners.tick=fn;}});
    vm.runInContext(code,ctx);
    return {get:name=>vm.runInContext(name,ctx),sent,calls,peer,window,elems,getEl,
        mutations:()=>calls.filter(x=>x.body!==undefined).map(x=>x.path.split("/").at(-1)),
        changeSession:()=>{contextValue="z".repeat(43);},auth:v=>{auth=v;},
        tick:()=>listeners.tick(),advance:ms=>{clock+=ms;},expire:()=>{for(const fn of [...timers.values()])fn();},
        async message(type,body,{source=peer,origin=LOOP,channel=CH}={}){
            listeners.message({source,origin,data:{v:1,channel,type,body}});
            await settled(this);
        },
        async click(id,autoProbe=true){
            const el=getEl(id);assert.equal(el.disabled,false,"disabled "+id);await el.click();await settled(this);
            if(id==="link"&&autoProbe&&this.get("phase")==="probing")await this.ack();
        },
        async ack(overrides={}){const p=sent.findLast(x=>x.data.type==="probe");assert.ok(p);
            await this.message("probe-ok",p.data.body,overrides);
        }
    };
}
async function ready(h){
    await h.message("init",{device_label:"Companion Windows",mode:"initial"});
    assert.equal(h.get("phase"),"ready");
    assert.deepEqual(h.sent[0],{data:{v:1,channel:CH,type:"ready",body:{}},target:LOOP});
}
async function active(h){
    await ready(h);await h.click("link");
    assert.equal(h.get("phase"),"csr");
    await h.message("csr",PACKET);
    assert.equal(h.get("phase"),"hello");
    await h.message("active",S);
    assert.equal(h.get("phase"),"active");
}
async function assigned(h){
    await active(h);await h.click("mount");
    await h.message("media",{scope:S,representations:MEDIA});
    assert.equal(h.get("phase"),"running");
}
test("owner consent -> automatic certificate exchange -> one AV assignment -> receipt report -> exact revoke",async()=>{
    const h=fixture();await assigned(h);
    assert.deepEqual(h.mutations(),["invite","invite-approve","save-recipe","create-job","claim","assign"]);
    const assignment=h.sent.find(x=>x.data.type==="assignment");
    assert.deepEqual(assignment.data.body.ref,R);
    assert.ok(h.sent.every(x=>x.target===LOOP&&x.data.channel===CH));
    assert.equal(h.getEl("revoke").disabled,true);
    await h.message("result",{scope:S,ref:R,receipt_sha256:"f".repeat(64),output_sha256:"1".repeat(64),output_bytes:123,status:"succeeded"});
    assert.equal(h.get("phase"),"complete");
    h.peer.closed=true;h.tick();
    await h.click("revoke");
    assert.equal(h.get("phase"),"revoked");
    assert.deepEqual(h.mutations(),["invite","invite-approve","save-recipe","create-job","claim","assign","revoke"]);
    assert.ok(h.getEl("revoke").disabled);
});
test("no opener/origin/channel adoption, repeated init is not repeated mutation",async()=>{
    const h=fixture();
    await h.message("init",{device_label:"Companion Windows",mode:"initial"},{origin:"https://evil.test"});
    await h.message("init",{device_label:"Companion Windows",mode:"initial"},{source:{}});
    assert.equal(h.calls.length,0);await ready(h);
    await h.message("init",{device_label:"Companion Windows",mode:"initial"});await h.click("link");
    await h.message("csr",PACKET,{channel:"0".repeat(64)});
    assert.equal(h.get("phase"),"csr");
    await h.message("init",{device_label:"Companion Windows",mode:"initial"});
    assert.deepEqual(h.mutations(),["invite"]);
});
test("no session yet, read-only recheck after login",async()=>{
    const h=fixture();h.auth(false);
    await h.message("init",{device_label:"Companion Windows",mode:"initial"});
    assert.equal(h.get("phase"),"linked");assert.equal(h.mutations().length,0);
    h.auth(true);await h.click("session");
    assert.equal(h.get("phase"),"ready");
});
test("wrong project, wrong CSR digest, and session change all fail closed",async()=>{
    const wrong=fixture({projects:[]});await wrong.message("init",{device_label:"Companion Windows",mode:"initial"});
    assert.equal(wrong.get("phase"),"stop");assert.deepEqual(wrong.mutations(),[]);
    const csr=fixture();await ready(csr);await csr.click("link");
    await csr.message("csr",{...PACKET,csr_sha256:"0".repeat(64)});
    assert.equal(csr.get("phase"),"stop");assert.deepEqual(csr.mutations(),["invite"]);
    const changed=fixture();await ready(changed);changed.changeSession();await changed.click("link");
    assert.equal(changed.get("phase"),"stop");assert.deepEqual(changed.mutations(),[]);
});
test("wrong media, claim ACK session change, assignment ACK loss and wrong result never replay",async()=>{
    const media=fixture();await active(media);await media.click("mount");
    await media.message("media",{scope:S,representations:[MEDIA[1],MEDIA[1],MEDIA[2]]});
    assert.equal(media.get("phase"),"stop");assert.deepEqual(media.mutations(),["invite","invite-approve"]);
    for(const opts of [{changeAfterClaim:true},{drop:"assign"}]){
        const h=fixture(opts);await active(h);await h.click("mount");
        await h.message("media",{scope:S,representations:MEDIA});
        assert.equal(h.get("phase"),"stop");assert.equal(h.sent.some(x=>x.data.type==="assignment"),false);
        assert.equal(h.getEl("revoke").disabled,true);
        assert.equal(h.mutations().filter(x=>x==="claim").length,1);
        assert.equal(h.mutations().filter(x=>x==="assign").length,opts.drop?1:0);
    }
    const result=fixture();await assigned(result);
    await result.message("result",{scope:S,ref:{...R,generation:2},receipt_sha256:"f".repeat(64),output_sha256:"1".repeat(64),output_bytes:123,status:"succeeded"});
    assert.equal(result.get("phase"),"stop");assert.equal(result.getEl("revoke").disabled,true);
});
test("revocation no work after bridge loss; lost revoke ACK never replays",async()=>{
    const h=fixture({drop:"revoke"});await active(h);h.peer.closed=true;h.tick();
    assert.equal(h.get("phase"),"stop");assert.equal(h.getEl("revoke").disabled,false);
    await h.click("revoke");assert.equal(h.get("phase"),"stop");assert.equal(h.getEl("revoke").disabled,true);
    assert.deepEqual(h.mutations(),["invite","invite-approve","revoke"]);
});

/* #81: only these differential cases execute in the focal CI. Existing tests
   above are adapted to the new mandatory handshake for future regression use,
   but the already accredited #78 gate is not repeated in this work. */
test("H312 delta: human wait no mutation, fresh authenticated challenge yields one invite",async()=>{
    const h=fixture();await ready(h);h.advance(181000);
    await h.click("link",false);
    assert.equal(h.get("phase"),"probing");
    assert.deepEqual(h.mutations(),[]);
    const probe=h.sent.findLast(x=>x.data.type==="probe");
    assert.match(probe.data.body.challenge,/^[0-9a-f]{64}$/);
    assert.equal(probe.target,LOOP);
    await h.ack({source:{}});await h.ack({origin:"http://127.0.0.1:49154"});await h.ack({channel:"0".repeat(64)});
    assert.deepEqual(h.mutations(),[]);
    h.advance(1000);await h.ack();
    assert.equal(h.get("phase"),"csr");
    assert.deepEqual(h.mutations(),["invite"]);
    assert.equal(h.sent.filter(x=>x.data.type==="invite").length,1);
    await h.ack();
    assert.deepEqual(h.mutations(),["invite"]);
    assert.equal(h.sent.filter(x=>x.data.type==="invite").length,1);
});
test("H312 delta: dead bridge despite live WindowProxy, timeout and late ACK",async()=>{
    const h=fixture();await ready(h);await h.click("link",false);
    assert.equal(h.peer.closed,false);
    h.advance(10000);h.expire();
    assert.equal(h.get("phase"),"stop");
    assert.match(h.getEl("status").textContent,/PROBE_TIMEOUT/);
    await h.ack();
    assert.deepEqual(h.mutations(),[]);assert.ok(h.getEl("link").disabled);
});
test("H312 delta: wrong challenge and stale ACK with throttled timer cannot mutate",async()=>{
    const wrong=fixture();await ready(wrong);await wrong.click("link",false);
    await wrong.message("probe-ok",{challenge:"0".repeat(64)});
    assert.equal(wrong.get("phase"),"stop");assert.deepEqual(wrong.mutations(),[]);
    const stale=fixture();await ready(stale);await stale.click("link",false);
    stale.advance(10000);await stale.ack();
    assert.equal(stale.get("phase"),"stop");
    assert.match(stale.getEl("status").textContent,/PROBE_EXPIRED/);
    assert.deepEqual(stale.mutations(),[]);
});
test("H312 delta: changed N1 or slow N1 recheck after probe never POSTs invite",async()=>{
    const h=fixture();await ready(h);await h.click("link",false);h.changeSession();await h.ack();
    assert.equal(h.get("phase"),"stop");assert.match(h.getEl("status").textContent,/SESSION_PRE_INVITE/);
    assert.deepEqual(h.mutations(),[]);
    // preflight me calls 1-3; click=4; ACK recheck=5
    const slow=fixture({delayMe:5});await ready(slow);await slow.click("link",false);await slow.ack();
    assert.equal(slow.get("phase"),"stop");assert.match(slow.getEl("status").textContent,/PROBE_EXPIRED/);
    assert.deepEqual(slow.mutations(),[]);
});
test("H312 delta: committed or uncertain invite cannot be delivered on stale session/response",async()=>{
    for(const opts of [{delayInvite:true},{changeAfterInvite:true},{badInviteHeader:true},{drop:"invite"},{delayMe:6}]){
        const h=fixture(opts);await ready(h);await h.click("link",false);await h.ack();
        assert.equal(h.get("phase"),"stop",JSON.stringify(opts));
        assert.deepEqual(h.mutations(),["invite"]);
        assert.equal(h.sent.filter(x=>x.data.type==="invite").length,0);
        await h.ack();assert.deepEqual(h.mutations(),["invite"]);
    }
});
test("H312 delta: sanitized local STOP while awaiting probe, unknown fields never printed",async()=>{
    for(const [body,expected] of [
        [{reason:"STOP",phase:"armed",code:"PROBE_EXPIRED"},"LOCAL_ARMED_PROBE_EXPIRED"],
        [{reason:"STOP",phase:"secret-raw-value",code:"secret-raw-value"},"LOCAL_STOP_UNKNOWN"],
        [{reason:"STOP"},"LOCAL_STOP"]]){
        const h=fixture();await ready(h);await h.click("link",false);
        await h.message("stop",body);assert.equal(h.get("phase"),"stop");
        assert.ok(h.getEl("status").textContent.includes(expected));
        assert.ok(!h.getEl("status").textContent.includes("secret-raw-value"));
        await h.ack();assert.deepEqual(h.mutations(),[]);
    }
});
