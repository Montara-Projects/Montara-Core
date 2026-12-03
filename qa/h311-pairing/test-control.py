import importlib.util
import pathlib
import unittest
from types import SimpleNamespace
import hashlib
spec=importlib.util.spec_from_file_location('control',pathlib.Path(__file__).with_name('control.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Test(unittest.TestCase):
    def test_config(self):
        self.assertEqual(m.binding_configuration({'endpoint':'1.1.1.1:28444','origin':'https://h3.example.test','close_at':1600},1000)[2],1600)
        for cfg in ({'endpoint':'1.1.1.1:443','origin':'https://h3.example.test','close_at':1600},
                    {'endpoint':'1.1.1.1:28444','origin':'https://h3.example.test/x','close_at':1600},
                    {'endpoint':'1.1.1.1:28444','origin':'https://h3.example.test','close_at':1300}):
            with self.assertRaises(ValueError):m.binding_configuration(cfg,1000)
    def test_complete_order_and_negatives(self):
        invite={'invitation':'a'*43,'expires_at':1300,'scope':{'device':'synthetic'}}
        sha=lambda s:hashlib.sha256(s).hexdigest()
        events=[]
        req={'scope':invite['scope'],'invitation_sha256':sha(invite['invitation'].encode()),'invitation_expires_at':1300}
        profile=SimpleNamespace(pending_request=lambda:(None,req),install=lambda b:events.append('install'),
            confirm=lambda *args,**kw:events.append(('confirm',kw['consent'])))
        creds=SimpleNamespace(sha=sha,checked_invitation=lambda inv,now:inv['scope'] if now<inv['expires_at'] else (_ for _ in ()).throw(ValueError()))
        for consent,iv,t in [(False,invite,1000),(True,{**invite,'invitation':'b'*43},1000),(True,invite,1300)]:
            with self.assertRaises(ValueError):m.complete(profile,iv,{},'host',28444,consent,t,creds)
        self.assertEqual(events,[])
        self.assertEqual(m.complete(profile,invite,{},'host',28444,True,1000,creds),invite['scope'])
        self.assertEqual(events,['install',('confirm',True)])

if __name__=='__main__':unittest.main()
