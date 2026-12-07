"""Only new native guards, local selection, composition and release plan.
No previous gate, actual DSP, rendering, browser or physical installation.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

import native_fs
import physical
from physical import config_shape,checked_sources
from composition import FrameAdapter,local_assets,accepted_bridge,git_blob
from client import ChannelError,FRAME_CAPABILITY
from lifecycle import private,installation_lock
from mix_session import MixWorker
import prepare

REPO=Path(__file__).resolve().parents[2]
H41=REPO/"release/companion-h4.1"
H42=REPO/"experiments/companion_h4_2"

class NativeDelta(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name).resolve()/"h43-private"
        native_fs.make_private(self.root)
        self.rows=[]
        for i,kind in enumerate(("video","video","audio","audio")):
            p=self.root/(str(i)+(".mp4" if kind=="video" else ".wav"))
            raw=("synthetic-metadata-only-"+str(i)).encode()
            p.write_bytes(raw);native_fs.own_new(p)
            self.rows.append({"path":str(p),"kind":kind,"sha256":hashlib.sha256(raw).hexdigest(),"size_bytes":len(raw)})
        self.now=int(time.time())
        self.config={"schema":1,"platform":"win32","environment":"h43-physical","owner":str(uuid4()),
            "project":str(uuid4()),"origin":"https://owner.physical.test:8443","host":"127.0.0.1","port":28445,
            "service_name":"companion.physical.test","service_port":443,"close_at":self.now+600,
            "anchors":{"server-ca.pem":{"pem_sha256":"a"*64,"der_sha256":"b"*64},
                       "client-ca.pem":{"pem_sha256":"c"*64,"der_sha256":"d"*64}},
            "sources":self.rows}
    def test_exact_profile_and_native_selection(self):
        self.assertIsNone(config_shape(self.config,self.now,target="win32").pilot_endpoint)
        for key,value in (("environment","h42-lab"),("host","8.8.8.8"),("origin","http://owner.physical.test"),
                          ("origin","https://user@owner.physical.test"),("close_at",self.now+30),("schema",True)):
            c=copy.deepcopy(self.config);c[key]=value
            with self.assertRaises((ChannelError,ValueError)):config_shape(c,self.now,target="win32")
        self.assertEqual(len(checked_sources(self.rows)),4)
        bad=copy.deepcopy(self.rows);bad[-1]["path"]=bad[2]["path"];bad[-1]["sha256"]=bad[2]["sha256"];bad[-1]["size_bytes"]=bad[2]["size_bytes"]
        with self.assertRaises(ChannelError):checked_sources(bad)
        bad=copy.deepcopy(self.rows);bad[0]["sha256"]="f"*64
        with self.assertRaises(ChannelError):checked_sources(bad)
        print("H43_NATIVE_SELECTION=PASS; PROFILE_DENIALS=PASS")
    def test_local_asset_and_frame_admission_wiring(self):
        from local_page import build_local_bundle
        folder=self.root/"built-page";native_fs.make_private(folder)
        (folder/"local-bundle.js").write_bytes(build_local_bundle(H42))
        (folder/"local-page.html").write_bytes((H42/"local-page.html").read_bytes())
        assets,hash_value=local_assets(H41,folder,self.config["origin"],native_platform="win32",
                                       source_labels=tuple(Path(r["path"]).name for r in self.rows))
        html=assets["/"][0]
        self.assertIn(b"Companion Windows",html);self.assertIn(b"<li>0.mp4</li>",html)
        self.assertNotIn(str(self.root).encode(),html)
        script=html.split(b"<script>",1)[1].split(b"</script>",1)[0]
        import base64
        self.assertEqual(hash_value,base64.b64encode(hashlib.sha256(script).digest()).decode())
        out=Path(os.environ["RUNNER_TEMP"])/"h43-local-delta.js";out.write_bytes(script)
        with self.assertRaises(ChannelError):local_assets(H41,H42,self.config["origin"])
        with self.assertRaises(ChannelError):local_assets(H41,H42,self.config["origin"],native_platform="darwin")
        # Only native admission wiring; no real media tool execution here.
        ffmpeg=self.root/"ffmpeg.exe";ffprobe=self.root/"ffprobe.exe"
        for p in (ffmpeg,ffprobe):p.write_bytes(b"NOT A MEDIA TOOL")
        hashes={k:physical.file_sha(p) for k,p in (("ffmpeg",ffmpeg),("ffprobe",ffprobe))}
        adapter=FrameAdapter(self.root,self.root,ffmpeg,ffprobe,module_blobs=physical.MODULE_BLOBS,
                             tool_sha256=hashes,native_platform="win32")
        with patch("montara_core.adapters.zucker_engine._checked_checkout"), \
             patch("composition.shutil.which",side_effect=lambda n:str({"ffmpeg":ffmpeg,"ffprobe":ffprobe}[n])), \
             patch.object(adapter.adapter,"preflight_native",side_effect=RuntimeError("focal unavailable")):
            with self.assertRaises(RuntimeError):adapter.admit()
            self.assertFalse(adapter._native_preflight_done)
        with patch("montara_core.adapters.zucker_engine._checked_checkout"), \
             patch("composition.shutil.which",side_effect=lambda n:str({"ffmpeg":ffmpeg,"ffprobe":ffprobe}[n])), \
             patch.object(adapter.adapter,"preflight_native") as pre:
            self.assertEqual(adapter.admit(),FRAME_CAPABILITY)
            self.assertEqual(adapter.admit(),FRAME_CAPABILITY)
            pre.assert_called_once()
        opts=dict(worker=self.root,v1=self.root,mixer=self.root,ffmpeg=ffmpeg,ffprobe=ffprobe,git=self.root,
                  worker_sha256="a"*64,tool_sha256={**hashes,"git":"b"*64})
        with self.assertRaises(ChannelError):MixWorker(**opts)
        self.assertEqual(MixWorker(**opts,native_platform="win32").native_platform,"win32")
        print("H43_LOCAL_ASSETS=PASS; NATIVE_ADMISSION_WIRING=PASS; REAL_TOOL_PREFLIGHT=NOT_RUN")
    def test_probe_and_release_plan(self):
        p=physical.NativePhysical.__new__(physical.NativePhysical)
        p.owner=self.config["owner"];p.project=self.config["project"];p.close_at=self.config["close_at"]
        p.state=self.root/"state";native_fs.make_private(p.state)
        with installation_lock(private(p.state)):pass
        p.folder=self.root/"new-profile";p.export=self.root/"new-export";p.accepted=accepted_bridge(H41);p.choice=None
        body={"owner":p.owner,"project":p.project,"challenge":"a"*64}
        p.probe(body);self.assertEqual(p.choice,body)
        self.assertFalse(p.folder.exists());self.assertFalse(p.export.exists())
        with self.assertRaises(p.accepted.PhaseStop):p.probe({**body,"project":str(uuid4())})
        plan=json.loads((REPO/"release/companion-h4.3/wheel-plan.json").read_bytes())
        self.assertEqual((len(plan["historical"]),len(plan["additional"])),(22,4))
        self.assertEqual(sum(r["bytes"] for r in plan["additional"].values()),1569256)
        self.assertEqual(set(plan["additional"]),{"soundfile","pyloudnorm","future","typing-extensions"})
        files=prepare.payload_paths()
        self.assertTrue(all(x.is_file() for x in files.values()))
        self.assertIn("app/av_h4_2/mix_pcm.py",files);self.assertIn("app/h43/launch.py",files)
        self.assertFalse(any("test_" in x or "credential-profile" in x for x in files))
        # Exercise wheel input selector with tiny non-wheel fixtures; no install.
        wheelhouse=self.root/"wheels";update=self.root/"updates";wheelhouse.mkdir();update.mkdir()
        (wheelhouse/"a.whl").write_bytes(b"a")
        row=lambda n,raw:{"file":n,"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
        tiny={"historical":{"a":row("a.whl",b"a")},"additional":{"b":row("b.whl",b"b")}}
        found,missing=prepare.wheels(self.root,update,tiny);self.assertEqual(missing,["b"])
        with self.assertRaises(RuntimeError):prepare.wheels(self.root,update,tiny,require_extra=True)
        (update/"delta-wheels").mkdir();(update/"delta-wheels/b.whl").write_bytes(b"b")
        self.assertEqual(len(prepare.wheels(self.root,update,tiny,require_extra=True)[0]),2)
        (update/"delta-wheels/b.whl").write_bytes(b"c")
        with self.assertRaises(RuntimeError):prepare.wheels(self.root,update,tiny,require_extra=True)
        print("H43_PROBE_NO_EFFECTS=PASS; WHEEL_PLAN=PASS; WHEEL_GUARDS=PASS; AV=0")

if __name__=="__main__":unittest.main(verbosity=2)
