"""Only protected release identity and explicit remote profile. No wheel build,
install, TLS connection, browser, MIX or AV. Public literals are test-only."""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

import physical
import prepare
import protected_release as p
import slot_runtime
from client import ChannelError

HERE=Path(__file__).resolve().parent
REPO=HERE.parents[1]
def command(args):
    return subprocess.check_output(list(map(str,args)),cwd=REPO,text=True,encoding="utf-8").strip()

class Delta(unittest.TestCase):
    def test_release_identity(self):
        p.verify_source(command,"git",REPO)
        p.verify_provenance(HERE/"protected-bundle-manifest.json")
        plan=json.loads((HERE/"wheel-plan.json").read_bytes());p.verify_plan(plan)
        self.assertEqual((prepare.CORE,prepare.TREE,slot_runtime.CORE,slot_runtime.TREE),(p.CORE,p.TREE,p.CORE,p.TREE))
        self.assertNotEqual(command(["git","rev-parse","HEAD"]),p.CORE)
        self.assertIn("app/h43/protected_release.py",prepare.payload_paths())
        self.assertIn("app/h43/protected-bundle-manifest.json",prepare.payload_paths())
        with self.assertRaises(RuntimeError):p.verify_plan({**plan,"core_commit":"25c3a0457dee9c0132a019fb272e8953cca53fcd"})
        with self.assertRaises(RuntimeError):p.verify_source(lambda args:"bad","git",REPO)
        m={"core_commit":p.CORE,"core_tree":p.TREE,"core_manifest_sha256":p.MANIFEST_SHA256,
           "wheels":{"montara-core":dict(p.WHEEL_ROW)},"files":{"wheels/"+p.WHEEL:dict(p.FILE_ROW)}}
        p.verify_slot_manifest(m)
        for key,val in (("core_commit","25c3a0457dee9c0132a019fb272e8953cca53fcd"),
                        ("core_tree","0"*40),("core_manifest_sha256","0"*64)):
            with self.assertRaises(RuntimeError):p.verify_slot_manifest({**m,key:val})
        for rowkey in ("wheels","files"):
            bad=copy.deepcopy(m);next(iter(bad[rowkey].values()))["sha256"]="0"*64
            with self.assertRaises(RuntimeError):p.verify_slot_manifest(bad)
        bad=copy.deepcopy(m);bad["wheels"]["montara-core"].update(bytes=129924,
            sha256="371ffdbc2a86046ecdddb15c26df937e1fef8eafe779ca276381069aeb6c026b")
        with self.assertRaises(RuntimeError):p.verify_slot_manifest(bad)
        # Exact byte length is real; no protected wheel bytes are retained.
        # Positive only tests digest-admission wiring; actual artifact not rebuilt.
        with tempfile.TemporaryDirectory() as tmp:
            wheel=Path(tmp)/p.WHEEL
            wheel.write_bytes(b"x"*p.WHEEL_BYTES)
            with self.assertRaises(RuntimeError):p.verify_wheel(wheel)
            with patch.object(p,"sha",return_value=p.WHEEL_SHA256):p.verify_wheel(wheel)
            wheel.write_bytes(b"x"*129924)
            with patch.object(p,"sha",return_value=p.WHEEL_SHA256):
                with self.assertRaises(RuntimeError):p.verify_wheel(wheel)
            manifest=Path(tmp)/"manifest.json";manifest.write_bytes((HERE/"protected-bundle-manifest.json").read_bytes()+b" ")
            with self.assertRaises(RuntimeError):p.verify_provenance(manifest)
        print("H43_PROTECTED_SOURCE=PASS MANIFEST_EXACT=PASS WHEEL_ADMISSION=PASS OLD_ALTERED=DENIED WHEEL_BUILD=0")

    def test_remote_profile(self):
        now=int(time.time())
        config={"schema":1,"platform":"win32","environment":"h43-physical","owner":str(uuid4()),
            "project":str(uuid4()),"origin":"https://owner.physical.test","host":"127.0.0.1","port":28445,
            "service_name":"companion.physical.test","service_port":443,"close_at":now+600,
            "anchors":{"server-ca.pem":{"pem_sha256":"a"*64,"der_sha256":"b"*64},
                       "client-ca.pem":{"pem_sha256":"c"*64,"der_sha256":"d"*64}},
            "sources":[{"path":"fixture-"+str(i),"kind":kind,"sha256":"e"*64,"size_bytes":10}
                       for i,kind in enumerate(("video","video","audio","audio"))]}
        self.assertIsNone(physical.config_shape(config,now,target="win32").pilot_endpoint)
        private={**config,"host":"192.168.10.1"}
        self.assertIsNone(physical.config_shape(private,now,target="win32").pilot_endpoint)
        # Public-unicast validation requires a public address; never connect.
        public={**config,"host":"8.8.8.8","port":28444,"service_name":physical.PILOT_NAME,
                "service_port":28444,"pilot_endpoint":"8.8.8.8:28444"}
        with patch("socket.create_connection",side_effect=AssertionError("network forbidden")) as dial:
            service=physical.config_shape(public,now,target="win32")
            self.assertEqual(service.pilot_endpoint,("8.8.8.8",28444))
            self.assertEqual(service.authority,"montara-wan-pilot.invalid:28444")
            noopt=dict(public);del noopt["pilot_endpoint"]
            for bad in [noopt,*[{**public,k:v} for k,v in (
                ("pilot_endpoint",None),("pilot_endpoint",""),("pilot_endpoint","8.8.4.4:28444"),
                ("pilot_endpoint","8.8.8.8:28443"),("pilot_endpoint","8.8.8.8:028444"),
                ("host","8.8.4.4"),("port",28443),("service_port",443),
                ("service_name","other.example.test"),("pilot_endpoint","example.test:28444"),
                ("pilot_endpoint","192.0.2.1:28444"),("pilot_endpoint","127.0.0.1:28444"),
                ("pilot_endpoint","[::1]:28444"),("close_at",now+30),
                ("close_at",now+3601),("origin","http://owner.physical.test"))],
                {**public,"host":"192.0.2.1","pilot_endpoint":"192.0.2.1:28444"},
                {**public,"host":"192.168.10.1","pilot_endpoint":"192.168.10.1:28444"},
                {**public,"anchors":{"server-ca.pem":config["anchors"]["server-ca.pem"],
                                     "client-ca.pem":config["anchors"]["server-ca.pem"]}}]:
                with self.assertRaises((ChannelError,ValueError)):physical.config_shape(bad,now,target="win32")
            dial.assert_not_called()
        print("H43_PRIVATE_COMPAT=PASS WAN_EXPLICIT=PASS WAN_MISMATCH_NOOPT_INVALID=DENIED NETWORK=0 AV=0 MIX=0")

if __name__=="__main__":unittest.main(verbosity=2)
