"""Only authenticated pre-effect STOP detail and waiting fence reporting.
No live endpoint, browser session, media or credential.
"""
import json
from pathlib import Path
import sys
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from composition import IntegratedCeremony,accepted_bridge,local_assets
from physical import terminal_failure

ROOT=Path(__file__).resolve().parents[2]
H41=ROOT/"release/companion-h4.1";H42=ROOT/"experiments/companion_h4_2"
accepted=accepted_bridge(H41);CHANNEL="a"*64;KEY=b"k"*32

class Diagnostic(unittest.TestCase):
    def make(self):
        p=SimpleNamespace(environment="h43-physical",close_at=int(time.time())+600,
             origin="https://montara.test",export=Path("/fixture"))
        base=accepted.Ceremony(p,CHANNEL)
        with patch("sys.platform","win32"):
            c=IntegratedCeremony(accepted,base,sources=((None,"video",None,0),(None,"video",None,0),
                (None,"audio",None,0),(None,"audio",None,0)),frame_adapter=None,mix_worker=None,
                physical_environment="h43-physical")
        return base,c,accepted.Rpc(KEY,CHANNEL,c.dispatch)
    def exchange(self,rpc,kind,body,n):
        raw=accepted.canonical(accepted.message(CHANNEL,kind,body))
        response,signature=rpc.exchange(str(n),accepted.mac(KEY,"request",str(n),raw),raw)
        self.assertEqual(signature,accepted.mac(KEY,"response",str(n),response))
        return json.loads(response)
    def test_native_stop_and_waiting(self):
        b,c,r=self.make()
        self.exchange(r,"info",{},1);self.exchange(r,"ready",{},2)
        detail=accepted.stop_body("handshake","HANDOFF_TIMEOUT")
        self.assertEqual(self.exchange(r,"stop",detail,3),accepted.message(CHANNEL,"stop",detail))
        self.assertEqual(b.phase,"stop")
        self.assertEqual(terminal_failure(accepted,c,r,None),detail)
        b,c,r=self.make()
        self.assertEqual(terminal_failure(accepted,c,r,"HANDOFF_TIMEOUT"),accepted.stop_body("idle","HANDOFF_TIMEOUT"))
        b,c,r=self.make();self.exchange(r,"info",{},1);self.exchange(r,"ready",{},2)
        denied=self.exchange(r,"stop",{"reason":"STOP","phase":"handshake","code":"injected"},3)
        self.assertTrue(r.failed);self.assertEqual(denied["body"]["code"],"RPC_PROTOCOL")
        self.assertEqual(terminal_failure(accepted,c,r,None)["code"],"RPC_PROTOCOL")
        b,c,r=self.make();b.phase="armed"
        self.assertEqual(self.exchange(r,"stop",detail,1)["body"]["code"],"RPC_PROTOCOL")
        b,c,r=self.make();self.exchange(r,"info",{},1)
        self.assertEqual(self.exchange(r,"stop",{"reason":"STOP"},2)["body"]["code"],"OWNER_STOP")
        with patch("sys.platform","win32"):
            native,_=local_assets(H41,H42,"https://montara.test",native_platform="win32",
                                  source_labels=("a.mp4","b.mp4","a.wav","b.wav"))
        lab,_=local_assets(H41,H42,"https://montara.test")
        self.assertIn(b'rpc("stop",detail)',native["/"][0])
        self.assertIn(b'rpc("stop",{reason:"STOP"})',lab["/"][0])
        print("H43_SAFE_STOP_DETAIL=PASS WAITING_FENCE=PASS UNKNOWN_OR_LATE_DENIED=PASS LEGACY_STOP=PASS LAB_UNCHANGED=PASS NETWORK=0 AV=0")
if __name__=="__main__":unittest.main(verbosity=2)
