"""Only the incident boundary; no WAN, pairing with Core or AV."""
import ast
import contextlib
import hashlib
import json
import pathlib
import subprocess
import time
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch
import bridge as b

BASE='37a0217a20c3f64ffd141229249e1b6d5a193604'
OLD='qa/h312-automation/bridge.py'
CH='c'*64
SCOPE={'owner':'11111111-1111-4111-8111-111111111111','project':'22222222-2222-4222-8222-222222222222',
       'device':'33333333-3333-4333-8333-333333333333','origin':'https://example.test','environment':b.ENV}
class Clock:
    def __init__(self):self.wall=1000;self.mono=0
    def time(self):return self.wall
    def monotonic(self):return self.mono
    def advance(self,n):self.wall+=n;self.mono+=n

class MockPhysical:
    origin=SCOPE['origin'];export='output'
    def __init__(self):self.close_at=2000;self.events=[];self.probe_error=None
    def probe(self):
        if self.probe_error:raise b.PhaseStop(self.probe_error)
    def begin(self,x):self.events.append('begin');return {'csr':'fixture'}

class Boundary(unittest.TestCase):
    def setUp(self):
        self.clock=Clock();self.p=MockPhysical()
        self.c=b.Ceremony(self.p,'a'*64)
        self.rpc=b.Rpc(b'k'*32,'a'*64,self.c.dispatch)
        self.n=0
        self.patch=patch.object(b,'time',self.clock);self.patch.start();self.addCleanup(self.patch.stop)
    def call(self,kind,body):
        self.n+=1;raw=b.canonical(b.message('a'*64,kind,body))
        data,sig=self.rpc.exchange(str(self.n),b.mac(b'k'*32,'request',self.n,raw),raw)
        self.assertEqual(sig,b.mac(b'k'*32,'response',self.n,data))
        return json.loads(data)
    def ready(self):
        self.assertEqual(self.call('info',{})['body']['link_until'],1670)
        self.assertEqual(self.call('ready',{})['type'],'ready')
    def test_old_180s_reproduced_and_new_human_wait(self):
        source=subprocess.check_output(['git','show',BASE+':'+OLD],text=True)
        old=ast.parse(source)
        tests=[n.test for n in ast.walk(old) if isinstance(n,ast.If) and
               'first_deadline' in ast.unparse(n.test) and 'monotonic' in ast.unparse(n.test)]
        self.assertEqual(len(tests),1)
        self.ready();self.clock.advance(181)
        self.assertTrue(eval(compile(ast.Expression(tests[0]),'<pinned-old>','eval'),
                            {'ceremony':self.c,'time':self.clock,'first_deadline':180}))
        self.assertIsNone(self.c.waiting_stop(180))
        self.assertFalse(self.p.events)
        self.assertEqual(self.call('probe',{'challenge':CH})['body'],{'challenge':CH})
        self.assertFalse(self.p.events)
        self.clock.advance(19)
        self.assertEqual(self.call('invite',{})['type'],'csr')
        self.assertEqual(self.p.events,['begin'])
        print('H312_OLD_READY_181S_EXIT_REPRODUCED_NEW_PROBE_CSR=PASS')
    def test_no_invite_without_probe(self):
        self.ready()
        self.assertEqual(self.call('invite',{})['body']['code'],'PROBE_STATE')
        self.assertFalse(self.p.events)
    def test_expired_probe_no_profile(self):
        self.ready();self.call('probe',{'challenge':CH})
        self.clock.advance(20)
        self.assertEqual(self.c.waiting_stop(180),'PROBE_EXPIRED')
        self.assertEqual(self.call('invite',{})['body']['code'],'PROBE_EXPIRED')
        self.assertFalse(self.p.events)
    def test_absolute_window_and_readiness_negative(self):
        self.ready();self.clock.advance(670)
        self.assertEqual(self.c.waiting_stop(180),'PROBE_WINDOW')
        self.p.probe_error='PROBE_WINDOW'
        self.assertEqual(self.call('probe',{'challenge':CH})['body']['code'],'PROBE_WINDOW')
        self.assertFalse(self.p.events)
    def test_probe_bad_challenge_or_replay(self):
        self.ready();self.assertEqual(self.call('probe',{'challenge':'bad'})['body']['code'],'PROBE_STATE')
        self.assertFalse(self.p.events)
    def test_probe_replay_and_absolute_window(self):
        self.ready()
        self.call('probe',{'challenge':CH})
        self.assertEqual(self.call('probe',{'challenge':CH})['body']['code'],'PROBE_STATE')
        self.assertFalse(self.p.events)
        self.clock.advance(1000)
        self.assertEqual(self.c.waiting_stop(180),'WINDOW_CLOSED')
    def test_real_probe_is_read_only_and_guards_lock_profile(self):
        p=object.__new__(b.Physical)
        p.close_at=2000
        with tempfile.TemporaryDirectory() as td:
            p.state=pathlib.Path(td)
            p.folder=p.state/'new';p.export=p.state/'export'
            p.native=SimpleNamespace(verify_private=lambda _:None)
            p.life=SimpleNamespace(private=lambda x:x,installation_lock=lambda x:contextlib.nullcontext())
            lock=p.state/'companion.lock'
            lock.write_bytes(b'0')
            before=set(p.state.iterdir());p.probe()
            self.assertEqual(before,set(p.state.iterdir()))
            p.folder.mkdir()
            with self.assertRaises(b.PhaseStop) as err:p.probe()
            self.assertEqual(err.exception.code,'PROFILE_EXISTS')
            p.folder.rmdir();lock.write_bytes(b'')
            with self.assertRaises(b.PhaseStop) as err:p.probe()
            self.assertEqual(err.exception.code,'PROBE_LOCK')
            p.close_at=1360
            with self.assertRaises(b.PhaseStop) as err:p.probe()
            self.assertEqual(err.exception.code,'PROBE_WINDOW')
    def test_diagnostics_do_not_serialize_exception(self):
        self.ready();self.call('probe',{'challenge':CH})
        self.p.begin=lambda x:(_ for _ in ()).throw(RuntimeError('PRIVATE_SECRET_SENTINEL'))
        body=self.call('invite',{})['body']
        self.assertEqual(body,{'reason':'STOP','phase':'preparing','code':'UNEXPECTED'})
        self.assertNotIn('PRIVATE_SECRET_SENTINEL',json.dumps(body))
    def test_real_begin_guards_before_mkdir(self):
        p=object.__new__(b.Physical)
        p.close_at=2000;p.old={**SCOPE,'device':'44444444-4444-4444-8444-444444444444'};p.origin=SCOPE['origin']
        p.creds=SimpleNamespace(checked_invitation=lambda inv,now:inv['scope'])
        p.state=pathlib.Path('/synthetic-not-used/state');p.folder=p.state/'new';p.export=p.state/'export'
        writes=[]
        p.native=SimpleNamespace(verify_private=lambda _:None,make_private=lambda x:writes.append(x))
        p.life=SimpleNamespace(private=lambda x:x,installation_lock=lambda x:contextlib.nullcontext())
        for iv,code in (({'scope':p.old,'expires_at':1300},'SCOPE_MISMATCH'),
                        ({'scope':SCOPE,'expires_at':1980},'INVITE_WINDOW')):
            with self.assertRaises(b.PhaseStop) as err:p.begin(iv)
            self.assertEqual(err.exception.code,code)
        p.creds.checked_invitation=lambda *_:(_ for _ in ()).throw(ValueError('PRIVATE_SECRET_SENTINEL'))
        with self.assertRaises(b.PhaseStop) as err:p.begin({})
        self.assertEqual(err.exception.code,'INVITE_INVALID')
        p.close_at=1330
        with self.assertRaises(b.PhaseStop) as err:p.begin({})
        self.assertEqual(err.exception.code,'INVITE_WINDOW')
        self.assertFalse(writes)
if __name__=='__main__':unittest.main()
