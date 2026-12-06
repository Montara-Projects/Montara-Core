import fs from "node:fs";
import vm from "node:vm";
import assert from "node:assert/strict";
const scope={owner:"owner",project:"project",device:"device",origin:"https://owner.example.test",environment:"lab"};
const choice={scope,recipe_revision_id:"r2",snapshot_sha256:"d".repeat(64)};
const snapshot={shots:[{representation_id:"a",song_start_frame:0,source_start_frame:5,frame_count:61},
    {representation_id:"b",song_start_frame:61,source_start_frame:9,frame_count:1},
    {representation_id:"a",song_start_frame:62,source_start_frame:70,frame_count:20}]};
const context=vm.createContext({console,Promise});
vm.runInContext(fs.readFileSync(new URL("./preview-player.js",import.meta.url),"utf8")+
    "\n"+fs.readFileSync(new URL("./owner-bridge.js",import.meta.url),"utf8")+
    "\nglobalThis.exports={previewPoint,FrameOwnerBridge};",context);
const {previewPoint,FrameOwnerBridge}=context.exports;
const clean=o=>JSON.parse(JSON.stringify(o));
assert.deepEqual(clean(previewPoint(snapshot,60)),{representation_id:"a",source_frame:65});
assert.deepEqual(clean(previewPoint(snapshot,61)),{representation_id:"b",source_frame:9});
assert.deepEqual(clean(previewPoint(snapshot,62)),{representation_id:"a",source_frame:70});
assert.throws(()=>previewPoint(snapshot,82));assert.throws(()=>previewPoint(snapshot,61.1));
const popup={},channel="a".repeat(64);
function make(consent=true,close=true){
 const calls=[],messages=[],player={closed:true,async open(body,yes){assert.equal(yes,true);calls.push("open");this.closed=false;},
  async stop(){calls.push("close");this.closed=true;return close;}};
 const bridge=new FrameOwnerBridge({origin:scope.origin,popup,channel,scope,player,
   askPreview:async()=>{calls.push("consent");return consent;},onStop:()=>calls.push("STOP"),
   rpc:async(kind,body)=>{calls.push(kind);return {type:kind==="prepare-export"?"export-ready":"result",body};},
   send:(kind,body)=>messages.push([kind,clean(body)])});
 const send=(kind,body,source=popup,origin=scope.origin)=>bridge.handle({source,origin,data:{v:1,channel,type:kind,body}});
 return {bridge,send,calls,messages,player};
}
const good=make();
assert.equal(await good.send("preview-request",{...choice,snapshot},{}),false);
assert.equal(await good.send("preview-request",{...choice,snapshot},popup,"https://evil.example"),false);
await good.send("preview-request",{...choice,snapshot});
assert.deepEqual(good.calls,["consent","open"]);
await good.send("preview-stop",choice);
assert.deepEqual(good.messages[0],["preview-stopped",choice]);
await good.send("prepare-export",choice);
assert.deepEqual(good.messages[1],["export-ready",choice]);
await good.send("assignment",{...choice,ref:{id:"attempt"},request_id:"h42-id"});
assert.equal(good.messages.at(-1)[0],"result");
const bad=make(false);await bad.send("preview-request",{...choice,snapshot});
assert.ok(!bad.calls.includes("open"));assert.ok(bad.calls.includes("STOP"));
const blocked=make(true,false);await blocked.send("preview-request",{...choice,snapshot});
await blocked.send("preview-stop",choice);await blocked.send("prepare-export",choice);
assert.ok(!blocked.calls.includes("prepare-export"));assert.ok(!blocked.messages.some(m=>m[0]==="preview-stopped"));
const forged=make();await forged.send("preview-read",{session:"bad"});
assert.deepEqual(forged.calls,[]);
console.log("H42_OWNER_PREVIEW_CONSENT_CLOSE_AND_FRAME_MAPPING=PASS; DOM_ADAPTER_STUB");
