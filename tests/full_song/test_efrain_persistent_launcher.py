"""Only new trusted-profile boundaries, no server or storage."""
import copy
from pathlib import Path
import sys
import unittest
from uuid import uuid4
ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"experiments/remote_h39_pilot")]
import core_start_h43 as L
from montara_core.application.ports import StorageError
from montara_core.domain.channel import ChannelDenied
def uid():return str(uuid4())
class Delta(unittest.TestCase):
    def profile(self):
        p={k:None for k in L.KEYS}
        p.update(environment="h43-physical",allowed_subjects=["fixture-a","fixture-b"],db_identity=[1,2],close_at=0,
                 authority_mode=L.BETA_MODE,trust_epoch={"schema":1,"epoch_id":uid(),"policy":L.EPOCH_POLICY,
                 "server_ca":"/fixture/server.pem","server_ca_sha256":"a"*64},
                 service_mode=L.PERSISTENT_MODE,session_seconds=28800,leaf_policy=L.LEAF_BETA_POLICY,song_original_bytes=8*1024**3)
        p["song_scopes"]=[{"owner":uid(),"project":uid(),"device":uid(),"historical_bytes":123}]
        return p
    def test_explicit_closed_and_active(self):
        p=self.profile()
        self.assertEqual(L.authority_subjects(p),(True,("fixture-a","fixture-b")))
        s=p["song_scopes"][0]
        p.update(close_at=None,service_until=200000,admission={"schema":1,"window_id":uid(),"ingress":"exclusive-vpc-v1",
            "plans":[{"owner":s["owner"],"project":s["project"],"device_id":s["device"],"association_id":uid(),"mode":"existing"}]})
        self.assertEqual(L.persistent_options(p)["song_scopes"],((s["owner"],s["project"],s["device"],123),))
        for key,val in (("session_seconds",28801),("leaf_policy",L.LEAF_LAB_POLICY),("service_until",None),("close_at",123)):
            with self.subTest(key=key):
                with self.assertRaises(StorageError):L.authority_subjects({**p,key:val})
        for key,val in (("device_id",uid()),("mode","initial")):
            q=copy.deepcopy(p);q["admission"]["plans"][0][key]=val
            with self.assertRaises((StorageError,ChannelDenied)):L.authority_subjects(q)
    def test_no_inferred_upgrade(self):
        p=self.profile()
        for k in L.PERSISTENT_KEYS:p.pop(k)
        self.assertIsNone(L.persistent_options(p))
        with self.assertRaises(StorageError):L.persistent_options({**p,"service_until":200000})
if __name__=="__main__":unittest.main(verbosity=2)
