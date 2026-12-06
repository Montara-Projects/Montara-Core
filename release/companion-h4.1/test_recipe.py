"""H4.1 only: real schema/registry/adapter plan; no encoder, WAN or Core listener."""
import copy
import hashlib
import pathlib
import tempfile
import unittest
from types import SimpleNamespace
from uuid import UUID,uuid4
from unittest.mock import patch

import bridge as b
from montara_core.domain.execution import (Shot,OutputProfile,snapshot_document,snapshot_digest,
    spec_document)
from montara_core.adapters.zucker_engine import _plan
from local import Registry
from lifecycle import State,SHORT_LAYOUT,exact_record

def uid(n):
    return str(UUID(int=n,version=4))

class Recipe(unittest.TestCase):
    def setUp(self):
        self.scope={'owner':uid(1),'project':uid(2),'device':uid(3),
                    'origin':'https://example.test','environment':b.ENV}
        self.media=[]
        self.data={}
        for i,k in ((10,'video'),(11,'video'),(12,'audio')):
            rep=uid(i);raw=('fixture-'+str(i)).encode()
            self.data[rep]=raw
            self.media.append({'representation_id':rep,'kind':k,'revision':1,
                'sha256':hashlib.sha256(raw).hexdigest(),'size_bytes':len(raw)})
        self.a,self.b,self.master=[m['representation_id'] for m in self.media]
        self.ref={'job_id':uid(20),'task_id':uid(21),'id':uid(22),'generation':1}
        self.req='h41-'+uid(23)
        self.r1=self.make_snapshot(uid(31),[Shot(self.a,0,2000),Shot(self.b,2000,4000),Shot(self.a,4000,6000)])
        self.r2=self.make_snapshot(uid(32),[Shot(self.b,100,1300),Shot(self.b,2500,4000)])
        self.body,self.row=self.assignment(self.r2)

    def make_snapshot(self,r,shots):
        used={s.representation_id for s in shots}|{self.master}
        inputs=[{k:m[k] for k in ('representation_id','sha256','size_bytes')} for m in self.media
                if m['representation_id'] in used]
        return snapshot_document(r,self.master,shots,OutputProfile(),inputs)

    def assignment(self,snap):
        digest=snapshot_digest(snap)
        body={'scope':self.scope,'ref':self.ref,'request_id':self.req,
              'recipe_revision_id':snap['recipe_revision_id'],'snapshot_sha256':digest}
        used={m['representation_id'] for m in snap['inputs']}
        scope={**self.scope,'job':self.ref['job_id'],'task':self.ref['task_id'],
               'attempt':self.ref['id'],'generation':self.ref['generation'],'operation':'export'}
        envelope={'schema':1,'protocol':1,'capability':'export.stage-engineering-v0',
                  'profile':'stage-engineering-v0','scope':scope,'request_id':self.req,
                  'snapshot':snap,'snapshot_sha256':digest,
                  'sources':[{**m,'role':'original','location_id':uid(50+i)}
                             for i,m in enumerate(self.media) if m['representation_id'] in used],
                  'max_candidate_bytes':64*1024**2}
        return body,{'state':'running','ref':self.ref,'request_id':self.req,'envelope':envelope}

    def reject(self,body=None,row=None,media=None,scope=None):
        with self.assertRaises((ValueError,RuntimeError,KeyError,TypeError)):
            b.exact_assignment(self.row if row is None else row,self.body if body is None else body,
                               self.media if media is None else media,self.scope if scope is None else scope)

    def test_second_revision_subset_and_exact_staging_adapter_plan(self):
        first_digest=snapshot_digest(self.r1)
        self.assertNotEqual(first_digest,snapshot_digest(self.r2))
        self.assertEqual(b.recipe_duration(self.r1),6000)
        self.assertEqual(b.recipe_duration(self.r2),2700)
        row=b.exact_assignment(self.row,self.body,self.media,self.scope)
        with tempfile.TemporaryDirectory() as td:
            root=pathlib.Path(td)
            state_dir=root/'state';state_dir.mkdir(mode=0o700)
            original=root/'original';original.mkdir(mode=0o700)
            workspace=root/'work';workspace.mkdir(mode=0o700)
            state=State(state_dir,self.scope,workspace_layout=SHORT_LAYOUT)
            state.attempt(row)
            record=exact_record(state,self.ref['id'])
            self.assertEqual(record['envelope']['snapshot'],self.r2)
            env=record['envelope'];context=tuple(self.scope[k] for k in ('environment','owner','project','device'))
            registry=Registry()
            for s in env['sources']:
                rep=s['representation_id'];name=rep+('.wav' if s['kind']=='audio' else '.mp4')
                (original/name).write_bytes(self.data[rep])
                registry.register(context,s,original,name)
            spec,stats=registry.stage(context,env['sources'],env['snapshot'],env['snapshot_sha256'],
                                      env['scope'],workspace)
            self.assertEqual(spec_document(spec),self.r2)
            _,cameras,recipe,elapsed=_plan(spec)
            self.assertEqual(set(cameras),{self.b})
            self.assertEqual(elapsed,2700)
            self.assertEqual(recipe['segments'],[
                {'source':0,'clip_start_sec':.1,'duration_sec':1.2,'master_start_sec':0.,'playback_speed':1},
                {'source':0,'clip_start_sec':2.5,'duration_sec':1.5,'master_start_sec':1.2,'playback_speed':1}])
            self.assertEqual(len(spec.inputs),2)
            self.assertEqual(stats['staged_bytes'],sum(m['size_bytes'] for m in self.media[1:]))
        self.assertEqual(snapshot_digest(self.r1),first_digest)
        print('H41_R2_SUBSET_EXACT_STATE_REGISTRY_ENGINE_PLAN=PASS; DURATION_MS=2700; RENDERS=0')

    def test_browser_revision_mismatch(self):
        self.reject(body={**self.body,'recipe_revision_id':self.r1['recipe_revision_id']})
        self.reject(body={**self.body,'snapshot_sha256':snapshot_digest(self.r1)})
        row=copy.deepcopy(self.row);row['envelope']['snapshot']['shots'][0]['end_ms']=1400
        self.reject(row=row)

    def test_core_digest_changed_with_different_snapshot(self):
        # Even a fully re-digested different snapshot cannot replace the
        # exact saved/reopened revision correlation at the browser.
        alternative=self.make_snapshot(self.r2['recipe_revision_id'],[Shot(self.a,0,1000)])
        _,row=self.assignment(alternative);self.reject(row=row)

    def test_wrong_scope_request_or_attempt(self):
        self.reject(body={**self.body,'scope':{**self.scope,'project':uid(99)}})
        self.reject(body={**self.body,'request_id':'h41-'+uid(88)})
        self.reject(body={**self.body,'ref':{**self.ref,'generation':2}})
        row=copy.deepcopy(self.row);row['envelope']['scope']['device']=uid(99)
        self.reject(row=row)

    def test_unconsented_source_revision_hash_role_and_extra(self):
        for key,value in [('revision',2),('sha256','f'*64),('size_bytes',999),('role','proxy'),('kind','audio')]:
            row=copy.deepcopy(self.row)
            # mutate video binding, not master
            row['envelope']['sources'][0][key]=value
            self.reject(row=row)
        row=copy.deepcopy(self.row);row['envelope']['sources'].append({**self.media[0],'role':'original'})
        self.reject(row=row)
        self.reject(media=self.media[1:2])
        self.reject(media=[*self.media,self.media[1]])

    def test_valid_old_snapshot_correlation_only(self):
        body,row=self.assignment(self.r1)
        self.assertEqual(b.exact_assignment(row,body,self.media,self.scope),row)
        self.reject(body=body) # cannot send historical identity against R2 job
        # Core owns whether a job creation is obsolete; an already legitimate
        # immutable R1 assignment is not made invalid by the existence of R2.

    def test_no_rounding_and_invalid_master(self):
        for shot in [Shot(self.b,33,1300),Shot(self.b,0,0),Shot(self.b,2000,1000),
                     Shot(self.master,0,1000),Shot(uid(77),0,1000)]:
            snap=self.make_snapshot(uid(34),[shot]);body,row=self.assignment(snap)
            self.reject(body=body,row=row)
        snap=copy.deepcopy(self.r2);snap['master_representation_id']=self.a
        body,row=self.assignment(snap);self.reject(body=body,row=row)

    def test_rediscovery_fence(self):
        self.assertEqual(b.ExactClient(SimpleNamespace(discover=lambda:[self.row]),self.row).discover(),[self.row])
        for rows in ([],[{**self.row,'request_id':'h41-'+uid(60)}],[self.row,self.row]):
            with self.assertRaises(ValueError):
                b.ExactClient(SimpleNamespace(discover=lambda:rows),self.row).discover()

    def test_probe_project_choice_and_new_device(self):
        old={**self.scope,'project':uid(5),'device':uid(6)}
        choice={'challenge':'a'*64,'owner':self.scope['owner'],'project':self.scope['project']}
        self.assertTrue(b.correlated_scope(self.scope,old,self.scope['origin'],choice,{old['device'],uid(7)}))
        for scope in ({**self.scope,'device':uid(7)},{**self.scope,'project':old['project']},
                      {**self.scope,'owner':uid(90)}):
            self.assertFalse(b.correlated_scope(scope,old,self.scope['origin'],choice,{old['device'],uid(7)}))
        self.assertFalse(b.project_choice({**choice,'project':old['project']},old,self.scope['origin']))

    def test_one_assignment_per_ceremony(self):
        events=[]
        p=SimpleNamespace(scope=self.scope,run_av=lambda x:events.append(x) or {'status':'succeeded'})
        c=b.Ceremony(p,'a'*64);c.phase='media'
        self.assertEqual(c.dispatch(b.message('a'*64,'assignment',self.body))['type'],'result')
        with self.assertRaises(ValueError):
            c.dispatch(b.message('a'*64,'assignment',self.body))
        self.assertEqual(events,[self.body])

if __name__=='__main__':unittest.main()
