import hashlib
import http.client
import json
import threading
import unittest
from types import SimpleNamespace
import bridge as b

class Physical:
    origin='https://h3.example.test'
    export='private output'
    close_at=4102444800
    def probe(self): pass
    scope={'owner':'11111111-1111-4111-8111-111111111111',
           'project':'22222222-2222-4222-8222-222222222222',
           'device':'33333333-3333-4333-8333-333333333333','origin':origin,'environment':b.ENV}
    def __init__(self): self.events=[]
    def begin(self,x): self.events.append('begin');return {'csr':'synthetic'}
    def activate(self,x): self.events.append('activate');return self.scope
    def prepare_av(self): self.events.append('media');return {'scope':self.scope,'representations':[]}
    def run_av(self,x): self.events.append('run');return {'status':'succeeded'}

class Tests(unittest.TestCase):
    def setUp(self):
        self.p=Physical();self.channel='a'*64;self.key=b'k'*32
        self.c=b.Ceremony(self.p,self.channel)
        self.rpc=b.Rpc(self.key,self.channel,self.c.dispatch)
    def request(self,n,t,body):
        raw=b.canonical(b.message(self.channel,t,body))
        sig=b.mac(self.key,'request',n,raw)
        return raw,sig
    def call(self,n,t,body):
        raw,sig=self.request(n,t,body)
        result,mac=self.rpc.exchange(str(n),sig,raw)
        self.assertEqual(mac,b.mac(self.key,'response',n,result))
        return json.loads(result)
    def test_exact_flow_and_no_replay(self):
        self.assertEqual(self.call(1,'info',{})['type'],'info')
        self.assertEqual(self.call(2,'ready',{})['type'],'ready')
        self.assertEqual(self.call(3,'probe',{'challenge':'c'*64})['type'],'probe-ok')
        self.assertEqual(self.call(4,'invite',{})['type'],'csr')
        raw,sig=self.request(4,'invite',{})
        with self.assertRaises(ValueError):self.rpc.exchange('4',sig,raw)
        self.assertEqual(self.call(5,'certificate',{})['type'],'active')
        self.assertEqual(self.call(6,'prepare-av',{'scope':self.p.scope})['type'],'media')
        self.assertEqual(self.call(7,'assignment',{'scope':self.p.scope,'ref':{},'request_id':'x'})['type'],'result')
        self.assertEqual(self.p.events,['begin','activate','media','run'])
        self.assertEqual(self.call(8,'delivered',{})['type'],'delivered')
        self.assertEqual(self.call(9,'assignment',{})['type'],'stop')
        self.assertEqual(self.p.events,['begin','activate','media','run'])
    def test_complete_rejects_mismatched_invite_before_install(self):
        inv={'invitation':'a'*43,'expires_at':1300,'scope':self.p.scope}
        digest=lambda data:hashlib.sha256(data).hexdigest()
        req={'scope':self.p.scope,'invitation_sha256':digest(inv['invitation'].encode()),'invitation_expires_at':1300}
        events=[]
        profile=SimpleNamespace(pending_request=lambda:(None,req),install=lambda x:events.append('install'),
            confirm=lambda *args,**kw:events.append(('confirm',kw['consent'])))
        creds=SimpleNamespace(sha=digest,checked_invitation=lambda x,t:x['scope'])
        for consent,iv in ((False,inv),(True,{**inv,'invitation':'b'*43})):
            with self.assertRaises(ValueError):b.complete(profile,iv,{},'host',28444,consent,1000,creds)
        self.assertEqual(events,[])
        b.complete(profile,inv,{},'host',28444,True,1000,creds)
        self.assertEqual(events,['install',('confirm',True)])
    def test_bad_mac_and_order(self):
        raw,sig=self.request(1,'invite',{})
        with self.assertRaises(ValueError):self.rpc.exchange('1','0'*64,raw)
        self.assertEqual(self.rpc.seq,0)
        self.assertEqual(self.call(1,'invite',{})['type'],'stop')
        self.assertEqual(self.call(2,'info',{})['type'],'stop')
        self.assertFalse(self.p.events)
    def test_scope_and_assignment(self):
        old={**self.p.scope,'device':'44444444-4444-4444-8444-444444444444'}
        self.assertTrue(b.correlated_scope(self.p.scope,old,self.p.origin))
        self.assertFalse(b.correlated_scope(old,old,self.p.origin))
        self.assertFalse(b.correlated_scope({**self.p.scope,'project':old['device']},old,self.p.origin))
        ref={'job_id':old['device'],'id':self.p.scope['device'],'task_id':self.p.scope['project'],'generation':1}
        media=[{'kind':k,'representation_id':x,'revision':1,'sha256':'a'*64,'size_bytes':1}
               for k,x in zip(('video','video','audio'),('a','b','c'))]
        inputs=[{k:m[k] for k in ('representation_id','sha256','size_bytes')} for m in media]
        snap={'master_representation_id':'c','shots':[{'representation_id':'a','start_ms':0,'end_ms':2000},
               {'representation_id':'b','start_ms':2000,'end_ms':4000},
               {'representation_id':'a','start_ms':4000,'end_ms':6000}],'inputs':inputs}
        key='h312-'+'f'*32
        row={'state':'running','ref':ref,'request_id':key,'envelope':{'snapshot':snap,'sources':media}}
        self.assertEqual(b.exact_assignment(row,ref,key,media),row)
        with self.assertRaises(ValueError):b.exact_assignment(row,ref,'h312-'+'e'*32,media)
        with self.assertRaises(ValueError):b.exact_assignment({**row,'envelope':{'snapshot':{**snap,'shots':[]},'sources':media}},ref,key,media)
        guard=b.ExactClient(SimpleNamespace(discover=lambda:[{**row,'request_id':'different'}]),row)
        with self.assertRaises(ValueError):guard.discover()
    def test_actual_loopback_http_boundary(self):
        with b.ExclusiveHTTP(('127.0.0.1',0),b.handler(self.rpc,{'/':(b'local','text/html')})) as server:
            thread=threading.Thread(target=server.serve_forever);thread.start()
            port=server.server_port
            origin='http://127.0.0.1:'+str(port)
            def request(method,path,raw=None,headers=None):
                c=http.client.HTTPConnection('127.0.0.1',port,timeout=3)
                c.request(method,path,raw,headers or {})
                r=c.getresponse();data=r.read();ret=(r.status,data,r.getheader('X-Montara-Mac'),r.getheader('Access-Control-Allow-Origin'));c.close()
                return ret
            try:
                self.assertEqual(request('GET','/',headers={'Host':'evil.test'})[0],403)
                self.assertEqual(request('OPTIONS','/rpc')[0],403)
                raw,sig=self.request(1,'info',{})
                headers={'Origin':origin,'Content-Type':'application/json','X-Montara-Seq':'1','X-Montara-Mac':sig}
                self.assertEqual(request('POST','/rpc',raw,{**headers,'Origin':'https://evil.test'})[0],403)
                self.assertEqual(request('POST','/rpc',raw,{**headers,'X-Montara-Mac':'0'*64})[0],403)
                self.assertEqual(self.rpc.seq,0)
                status,body,mac,cors=request('POST','/rpc',raw,headers)
                self.assertEqual(status,200);self.assertIsNone(cors)
                self.assertEqual(mac,b.mac(self.key,'response',1,body))
                self.assertEqual(request('POST','/rpc',raw,headers)[0],403)
                self.assertFalse(self.p.events)
            finally: server.shutdown();thread.join()

if __name__=='__main__':unittest.main()
