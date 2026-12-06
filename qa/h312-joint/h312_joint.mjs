// Actual edge + actual browser if sandboxed preinstalled Chrome is available;
// otherwise one asynchronous VM handoff with real HTTP/crypto, no browser claim.
import fs from 'node:fs/promises';
import {existsSync} from 'node:fs';
import {createHash,createPublicKey,webcrypto} from 'node:crypto';
import {spawn,execFileSync} from 'node:child_process';
import https from 'node:https';
import http from 'node:http';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import {pathToFileURL} from 'node:url';
import path from 'node:path';

let stdin='';for await(const c of process.stdin)stdin+=c;
const cfg=JSON.parse(stdin),root=cfg.root,source=cfg.source;
const origin=cfg.owner_origin,localOrigin=new URL(cfg.local_url).origin;
const edgePath=path.join(source,'qa/h312-combined/edge.mjs');
const edge=(await import(pathToFileURL(edgePath))).default;
const code=await fs.readFile(edgePath,'utf8');
const page=await fs.readFile(path.join(source,'qa/h312-owner/pairing-auto.html'),'utf8');
const ownerJS=await fs.readFile(path.join(source,'qa/h312-owner/pairing-auto.js'),'utf8');
const localJS=await fs.readFile(path.join(source,'qa/h312-automation/local.js'),'utf8');
const extract=name=>JSON.parse(code.match(new RegExp('^const '+name+' = (.*);$','m'))[1]);
assert.equal(extract('PAIRING_AUTO_PAGE'),page);assert.equal(extract('PAIRING_AUTO_JS'),ownerJS);
let stripped=code.slice(0,code.indexOf('// H3.12 attended automatic ceremony.'))+code.slice(code.indexOf('const deny ='));
const a=stripped.indexOf('    if (url.pathname === "/pairing-auto"');
const z=stripped.indexOf('    if (!(["/"',a);
assert.ok(a>=0&&z>a);stripped=stripped.slice(0,a)+stripped.slice(z);
assert.equal(stripped,await fs.readFile(path.join(source,'release/h2.10/edge.mjs'),'utf8'));
// QA transport correction: emulate the VPC binding's fixed dial target and
// independent logical Host. Node 22 fetch rewrites Host to the numeric URL.
const posts=[];
const sendFixed=(u,headers,body,method)=>new Promise((resolve,reject)=>{
  assert.equal(u.host,new URL(origin).host);
  const h=Object.fromEntries(headers);
  if(body!==undefined)h['content-length']=String(body.byteLength);
  const request=http.request({hostname:'127.0.0.1',port:cfg.core_port,
    path:u.pathname+u.search,method,headers:h,agent:false},res=>{
    const chunks=[];let n=0;
    res.on('data',chunk=>{n+=chunk.length;if(n>131072)res.destroy(Error('response bound'));else chunks.push(chunk);});
    res.on('error',reject);
    res.on('end',()=>{
      try{
        const out=new Headers();
        for(let i=0;i<res.rawHeaders.length;i+=2)out.append(res.rawHeaders[i],res.rawHeaders[i+1]);
        resolve(new Response(Buffer.concat(chunks),{status:res.statusCode,headers:out}));
      }catch(e){reject(e);}
    });
  });
  request.on('error',reject);
  request.setTimeout(10000,()=>request.destroy(Error('QA upstream timeout')));
  request.end(body);
});
const env={PUBLIC_ORIGIN:origin,ACCESS_AUD:'synthetic-audience',CORE:{async fetch(req){
 const u=new URL(req.url);const headers=new Headers(req.headers);
 headers.set('Host',u.host);
 const body=req.method==='POST'?new Uint8Array(await req.arrayBuffer()):undefined;
 if(body){const obj=JSON.parse(new TextDecoder().decode(body));assert.ok(obj.session_context);
   assert.ok(!('certificate' in obj)&&!('device_key' in obj)&&!('path' in obj));
   posts.push(u.pathname.split('/').at(-1));}
 const response=await sendFixed(u,headers,body,req.method);
 console.log('OWNER_HTTP='+req.method+' '+u.pathname+' '+response.status+'; context_header='+response.headers.has('X-Montara-Session-Context'));
 return response;
}}};
const access={access:{aud:'synthetic-audience'}};
const edgeCall=req=>edge.fetch(req,env,access);
// Reproduce only the failed read-only preflight, with the exact synthetic
// session and original Node fetch transport, then the corrected binding.
const oldEnv={...env,CORE:{async fetch(req){
 const u=new URL(req.url),headers=new Headers(req.headers);headers.set('Host',u.host);
 return fetch('http://127.0.0.1:'+cfg.core_port+u.pathname,{method:'GET',headers,redirect:'manual'});
}}};
const preflightReq=()=>new Request(origin+'/api/me',{headers:{Cookie:cfg.cookie}});
const prior=await edge.fetch(preflightReq(),oldEnv,access);
const oldStatus=prior.status;await prior.arrayBuffer();
console.log('ORIGINAL_QA_SESSION_HTTP='+oldStatus+'; no_session_context='+!prior.headers.has('X-Montara-Session-Context'));
assert.equal(oldStatus,400);
assert.equal(prior.headers.has('X-Montara-Session-Context'),false);
const repaired=await edgeCall(preflightReq()),me=await repaired.json();
assert.equal(repaired.status,200);
assert.ok(/^[A-Za-z0-9_-]{43}$/.test(me.session_context));
assert.equal(repaired.headers.get('X-Montara-Session-Context'),me.session_context);
console.log('FIXED_QA_SESSION_HTTP=200; SESSION_CONTEXT_MATCH=PASS; NO_MUTATIONS');
assert.equal(posts.length,0);
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
async function wait(fn,label,ms=12000){const end=Date.now()+ms;while(Date.now()<end){const v=await fn();if(v)return v;await sleep(50);}throw Error(label);}
const chrome=null; // previous run: sandboxed browser unavailable; do not retry
let proc=null,httpsServer=null,ws=null,browserMode=false,mutated=false;
try{
 if(chrome){
  const key=path.join(root,'browser-key.pem'),cert=path.join(root,'browser-cert.pem');
  execFileSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,'-out',cert,'-days','1',
   '-subj','/CN=montara.test','-addext','subjectAltName=DNS:montara.test'],{stdio:'ignore'});
  const spki=createHash('sha256').update(createPublicKey(await fs.readFile(cert)).export({type:'spki',format:'der'})).digest('base64');
  httpsServer=https.createServer({key:await fs.readFile(key),cert:await fs.readFile(cert)},async(req,res)=>{
   try{
    const chunks=[];for await(const chunk of req)chunks.push(chunk);
    const body=req.method==='POST'?Buffer.concat(chunks):undefined;
    const headers=new Headers();for(const [k,v] of Object.entries(req.headers))if(v!==undefined)headers.set(k,Array.isArray(v)?v.join('; '):v);
    const out=await edgeCall(new Request(origin+req.url,{method:req.method,headers,body}));
    res.writeHead(out.status,Object.fromEntries(out.headers));res.end(Buffer.from(await out.arrayBuffer()));
   }catch{res.writeHead(502);res.end('Unavailable');}
  });
  await new Promise((ok,fail)=>{httpsServer.once('error',fail);httpsServer.listen(443,'127.0.0.1',ok);});
  const profile=path.join(root,'chrome-profile');
  proc=spawn(chrome,['--headless=new','--remote-debugging-port=0','--user-data-dir='+profile,
    '--no-first-run','--no-default-browser-check','--disable-background-networking','--disable-component-update',
    '--disable-sync','--no-proxy-server','--disable-dev-shm-usage',
    '--host-resolver-rules=MAP montara.test 127.0.0.1','--ignore-certificate-errors-spki-list='+spki,'about:blank'],
    {stdio:['ignore','ignore','pipe']});
  let stderr='';proc.stderr.on('data',d=>{stderr=(stderr+d).slice(-2000);});
  let endpoint;
  try{
   endpoint=await wait(async()=>{if(proc.exitCode!==null)throw Error('sandboxed browser exited');
     try{return (await fs.readFile(path.join(profile,'DevToolsActivePort'),'utf8')).split('\n');}catch{return null;}},'browser startup',8000);
  }catch{console.log('BROWSER_NOT_AVAILABLE_WITH_EXISTING_SANDBOX; VM_FALLBACK');}
  if(endpoint){
   ws=new WebSocket('ws://127.0.0.1:'+endpoint[0]+endpoint[1]);
   await new Promise((ok,fail)=>{ws.addEventListener('open',ok,{once:true});ws.addEventListener('error',fail,{once:true});});
   let serial=0;const waiting=new Map();
   ws.addEventListener('message',e=>{const m=JSON.parse(e.data);if(m.id&&waiting.has(m.id)){const [ok,fail]=waiting.get(m.id);waiting.delete(m.id);m.error?fail(Error(m.error.message)):ok(m.result);}});
   function cmd(method,params={},sessionId){return new Promise((ok,fail)=>{const id=++serial;waiting.set(id,[ok,fail]);ws.send(JSON.stringify({id,method,params,...(sessionId?{sessionId}:{})}));});}
   async function attach(targetId){return (await cmd('Target.attachToTarget',{targetId,flatten:true})).sessionId;}
   async function evalIn(s,expression){const out=await cmd('Runtime.evaluate',{expression,returnByValue:true,userGesture:true,awaitPromise:true},s);if(out.exceptionDetails)throw Error('browser evaluation failed');return out.result.value;}
   const target=(await cmd('Target.getTargets')).targetInfos.find(t=>t.type==='page');
   const local=await attach(target.targetId);
   const i=cfg.cookie.indexOf('=');
   const cookieResult=await cmd('Network.setCookie',{name:cfg.cookie.slice(0,i),value:cfg.cookie.slice(i+1),url:origin+'/',secure:true,httpOnly:true,path:'/',sameSite:'Lax'},local);
   assert.equal(cookieResult.success,true);
   await cmd('Page.navigate',{url:cfg.local_url},local);
   await wait(()=>evalIn(local,"!!document.getElementById('open')&&!document.getElementById('open').disabled"),'local boot');
   assert.equal(await evalIn(local,'location.hash'),'');
   await evalIn(local,"document.getElementById('open').click();true");
   const popup=await wait(async()=> (await cmd('Target.getTargets')).targetInfos.find(t=>t.type==='page'&&t.url===origin+'/pairing-auto'),'owner popup');
   const owner=await attach(popup.targetId);
   await wait(()=>evalIn(owner,"!!document.getElementById('link')&&!document.getElementById('link').disabled"),'owner preauth/opener');
   assert.equal(await evalIn(owner,'window.opener!==null'),true);
   assert.equal(posts.length,0);
   mutated=true;
   await evalIn(owner,"document.getElementById('link').click();true");
   await wait(()=>evalIn(owner,"!document.getElementById('mount').disabled"),'automatic link');
   await evalIn(owner,"document.getElementById('mount').click();true");
   await wait(()=>evalIn(local,"!document.getElementById('av').hidden&&!document.getElementById('consent').disabled"),'local consent');
   assert.deepEqual(posts,['invite','invite-approve']);
   await evalIn(local,"document.getElementById('consent').click();true");
   await wait(()=>evalIn(owner,"!document.getElementById('revoke').disabled&&document.getElementById('result').textContent.includes('MP4 local')"),'result',30000);
   await evalIn(owner,"document.getElementById('revoke').click();true");
   await wait(()=>evalIn(owner,"document.getElementById('status').textContent.includes('Revocación confirmada')"),'revoke');
   browserMode=true;console.log('REAL_HEADLESS_BROWSER_OPENER_WEBCRYPTO=PASS; ACCESS_PROVIDER_SIMULATED; WINDOWS_NOT_RUN');
   await cmd('Browser.close').catch(()=>{});
  }
 }
 if(!browserMode){
  // Fallback only if browser didn't start; no fallback after any mutation.
  assert.equal(mutated,false);
  const el=()=>{const all=new Map();return id=>{if(!all.has(id))all.set(id,{textContent:'',hidden:true,disabled:true,addEventListener(t,fn){this[t]=fn;}});return all.get(id);};};
  const le=el(),oe=el(),ll={},ol={};
  let lctx,octx,ownerLoaded=false;
  const localWindow={closed:false,postMessage(data,target){assert.equal(target,localOrigin);setImmediate(()=>ll.message({data:structuredClone(data),origin,source:ownerWindow}));}};
  const ownerWindow={closed:false,postMessage(data,target){assert.equal(target,origin);setImmediate(()=>ol.message({data:structuredClone(data),origin:localOrigin,source:localWindow}));}};
  const timers=[];
  const base={crypto:webcrypto,TextEncoder,TextDecoder,URL,AbortSignal,Uint8Array,Date,JSON,
     setTimeout:(...a)=>{const t=setTimeout(...a);timers.push(t);return t;},clearTimeout,
     setInterval:(...a)=>{const t=setInterval(...a);timers.push(t);return t;},clearInterval};
  const ownerLoc={protocol:'https:',origin};
  octx=vm.createContext({...base,document:{getElementById:oe},location:ownerLoc,window:{opener:localWindow,addEventListener(t,f){ol[t]=f;}},
    fetch:async(p,opt)=>{const headers=new Headers(opt.headers);headers.set('Cookie',cfg.cookie);
      if(opt.method==='POST'){headers.set('Origin',origin);headers.set('Content-Length',String(Buffer.byteLength(opt.body)));}
      return edgeCall(new Request(origin+p,{method:opt.method||'GET',headers,body:opt.body}));}});
  const loc={protocol:'http:',hostname:'127.0.0.1',hash:new URL(cfg.local_url).hash,pathname:'/'};
  lctx=vm.createContext({...base,document:{getElementById:le},location:loc,history:{replaceState(){loc.hash='';}},
   window:{addEventListener(t,f){ll[t]=f;},open(url){assert.equal(url,origin+'/pairing-auto');if(!ownerLoaded){ownerLoaded=true;vm.runInContext(ownerJS,octx);}return ownerWindow;}},
   fetch:async(p,opt)=>{const headers=new Headers(opt.headers);headers.set('Origin',localOrigin);
     return fetch(localOrigin+p,{...opt,headers});}});
  try{
   vm.runInContext(localJS,lctx);
   await wait(()=>!le('open').disabled,'VM local boot');assert.equal(loc.hash,'');
   await le('open').click();await wait(()=>{if(vm.runInContext('fault',octx))throw Error('owner preflight STOP; phase='+vm.runInContext('phase',octx));return !oe('link').disabled;},'VM owner preflight');
   console.log('OWNER_PREFLIGHT=PASS; NO_MUTATIONS');
   assert.equal(posts.length,0);await oe('link').click();
   await wait(()=>!oe('mount').disabled,'VM active');
   await oe('mount').click();await wait(()=>!le('consent').disabled,'VM local consent');
   assert.deepEqual(posts,['invite','invite-approve']);await le('consent').click();
   await wait(()=>!oe('revoke').disabled&&oe('result').textContent.includes('MP4 local'),'VM result',30000);
   await oe('revoke').click();await wait(()=>oe('status').textContent.includes('Revocación confirmada'),'VM revoke');
   console.log('ASYNC_VM_REAL_HTTP_EDGE_WEBCRYPTO=PASS; WINDOWS_BROWSER_COOP_ACCESS_NOT_RUN');
  }finally{for(const t of timers){clearTimeout(t);clearInterval(t);}}
 }
 assert.deepEqual(posts,['invite','invite-approve','save-recipe','create-job','claim','assign','revoke']);
 console.log('EXACT_OWNER_MUTATIONS=7; NO_REPLAY; RESULT_AND_REVOKE=PASS');
}finally{
 if(ws&&ws.readyState===1)ws.close();
 if(proc&&proc.exitCode===null){proc.kill('SIGTERM');await Promise.race([new Promise(r=>proc.once('exit',r)),sleep(4000)]);if(proc.exitCode===null)proc.kill('SIGKILL');}
 if(httpsServer)await new Promise(r=>{httpsServer.closeAllConnections();httpsServer.close(r);});
}
