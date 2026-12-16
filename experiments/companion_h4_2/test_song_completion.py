"""Focal closure of PR82: native-selection model, persistent shape and real
loopback HTTP authority. No AV render, actual GUI, host or legacy suite."""
import hashlib
import http.client
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

from composition import accepted_bridge
from lifecycle import private,binding_id
from physical import config_shape,SONG_MODULE_BLOBS
from preview import SongPreviewSession,preview_handler
from song_range import RangeView,RangeDenied
from song_selection import select_song_sources,selection_budget,phase_margin

ROOT=Path(__file__).resolve().parents[2]

class SongCompletion(unittest.TestCase):
    def test_persistent_configuration_is_distinct(self):
        now=1000000
        value=dict(schema=2,platform="win32",environment="h43-physical",
            owner=str(uuid4()),project=str(uuid4()),association_id=str(uuid4()),device_id=str(uuid4()),
            mode="existing",origin="https://montara.test",host="127.0.0.1",port=28444,
            service_name="montara-wan-pilot.invalid",service_port=28444,close_at=None,sources=[],
            service_mode="persistent-v1",leaf_policy="leaf-7d-v1",original_budget=8*1024**3,
            service_until=now+100000,anchors={"server-ca.pem":{"pem_sha256":"a"*64,"der_sha256":"b"*64},
            "client-ca.pem":{"pem_sha256":"c"*64,"der_sha256":"d"*64}})
        with patch("physical.validate_remote_endpoint"),patch("physical.remote_service_option",return_value="test-service"):
            self.assertEqual(config_shape(value,now,target="win32"),"test-service")
            for change in (dict(mode="initial"),dict(leaf_policy="leaf-24h-v1"),dict(close_at=now+3600),
                           dict(service_until=now+10),dict(original_budget=0),dict(admission={})):
                with self.subTest(change=change),self.assertRaises(Exception):
                    config_shape({**value,**change},now,target="win32")
        self.assertEqual(phase_margin(23400),3540)
        self.assertGreater(selection_budget([100]*4),12*1024**3)

    def test_local_selection_exact_custody_and_reopen(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();state=root/"state";state.mkdir(mode=0o700)
            scope={k:str(uuid4()) for k in ("owner","project","device")}
            scope.update(origin="https://montara.test",environment="h43-physical")
            assoc=state/binding_id(scope);assoc.mkdir(mode=0o700)
            paths=[]
            for i,ext in enumerate((".mp4",".mov",".wav",".wav")):
                p=root/(str(i)+ext);p.write_bytes(bytes([i+1])*19);paths.append(p)
            p=SimpleNamespace(state=state,scope=scope,close_at=time.time()+3600,
                 mono_until=time.monotonic()+3600,stop_event=threading.Event(),original_budget=1000)
            fake_disk=SimpleNamespace(free=100*1024**3)
            with patch("song_selection.shutil.disk_usage",return_value=fake_disk):
                self.assertIsNone(select_song_sources(p,None,picker=lambda:None))
                self.assertFalse((assoc/"song-inputs").exists())
                result,meta=select_song_sources(p,None,picker=lambda:paths,probe=lambda path,kind,adapter:100 if kind=="video" else 160000)
                self.assertEqual([x[0].read_bytes() for x in result],[x.read_bytes() for x in paths])
                self.assertEqual([x["units"] for x in meta],[100,100,160000,160000])
                self.assertEqual(result,select_song_sources(p,None,picker=lambda:self.fail("repick"))[0])
                result[0][0].write_bytes(b"tamper")
                with self.assertRaises(Exception):select_song_sources(p,None,picker=lambda:self.fail("repick"))

    def test_http_range_and_authenticated_stop(self):
        accepted=accepted_bridge(ROOT/"release/companion-h4.1")
        key=b"K"*32;channel="a"*64
        gate=threading.Event()
        with tempfile.TemporaryDirectory() as d:
            view=RangeView(deadline=time.monotonic()+60,still_live=lambda:not gate.is_set())
            handles=[];urls=[]
            try:
                for i,mime in enumerate(("video/mp4","audio/wav")):
                    p=Path(d)/str(i);raw=b"0123456789"*200;p.write_bytes(raw)
                    f=p.open("rb");handles.append(f)
                    urls.append(view.add_verified(str(i),mime,f,size=len(raw),digest=hashlib.sha256(raw).hexdigest(),still_allowed=lambda:True))
                view.authorize_ready()
                def dispatch(packet):
                    self.assertEqual(packet,accepted.message(channel,"stop",{"reason":"STOP"}))
                    gate.set();self.assertTrue(view.close(timeout=2))
                    return accepted.message(channel,"closed",{})
                rpc=accepted.Rpc(key,channel,dispatch)
                server=ThreadingHTTPServer(("127.0.0.1",0),preview_handler(accepted.handler(rpc,{}),view_provider=lambda:view))
                server.control_lock=threading.Lock()
                t=threading.Thread(target=server.serve_forever);t.start()
                try:
                    origin="http://127.0.0.1:"+str(server.server_port)
                    def request(method,path,headers,body=None):
                        c=http.client.HTTPConnection("127.0.0.1",server.server_port,timeout=5)
                        try:
                            c.request(method,path,body=body,headers=headers)
                            a=c.getresponse();return a.status,dict(a.getheaders()),a.read()
                        finally:c.close()
                    h={"Sec-Fetch-Site":"same-origin","Sec-Fetch-Dest":"video","Range":"bytes=2-5"}
                    status,headers,data=request("GET",urls[0],h)
                    self.assertEqual((status,data),(206,b"2345"))
                    self.assertEqual(headers["Content-Range"],"bytes 2-5/2000")
                    self.assertEqual(headers["Cross-Origin-Resource-Policy"],"same-origin")
                    self.assertEqual(request("GET",urls[0],{**h,"Range":"bytes=3000-"})[0],416)
                    self.assertEqual(request("GET",urls[0],{**h,"Origin":"https://other.invalid"})[0],403)
                    raw=json.dumps(accepted.message(channel,"stop",{"reason":"STOP"})).encode()
                    status,headers,data=request("POST","/rpc",{"Origin":origin,"Content-Type":"application/json","X-Montara-Seq":"1",
                        "X-Montara-Mac":accepted.mac(key,"request","1",raw)},raw)
                    self.assertEqual(status,200)
                    self.assertEqual(headers["X-Montara-Mac"],accepted.mac(key,"response","1",data))
                    self.assertEqual(request("GET",urls[0],h)[0],403)
                finally:server.shutdown();t.join();server.server_close()
            finally:
                view.close()
                for f in handles:f.close()

    def test_stop_during_preparation_before_scratch(self):
        scope={}
        state=SimpleNamespace(scope=scope,song_enabled=True)
        peer=SimpleNamespace(expected_scope=scope,frame_enabled=False,mix_enabled=True,song_enabled=True)
        session=SongPreviewSession(state,peer,[],cutoff=lambda:False)
        done=threading.Event();stop=threading.Event()
        from contextlib import ExitStack
        job=dict(id="x",stop=stop,done=done,view=None,scratch=None,status="preparing",handles=ExitStack())
        session.job=job
        def worker():
            stop.wait(2);job["status"]="failed";done.set()
        t=threading.Thread(target=worker);t.start()
        session.close();t.join()
        self.assertTrue(session.closed);self.assertIsNone(session.last_authorized)

if __name__=="__main__":unittest.main()
