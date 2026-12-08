"""WORK-009 focal workspace: no Mixer/Engine DSP, no WAN or physical install."""
import hashlib
import importlib.util
import os
from pathlib import Path, PureWindowsPath
import sys
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from uuid import uuid4
import wave

REPO=Path(__file__).resolve().parents[2]
for folder in ("companion_h3_2","companion_h3_3","companion_h4_2","av_h4_2"):
    sys.path.insert(0,str(REPO/"experiments"/folder))
from client import ChannelError, ResponseLost
from lifecycle import (SHORT_LAYOUT, LAYOUT_FENCE, installation_lock, private, read, write,
                       admit_short_workspace, FREE_FLOOR)
from integrated_state import IntegratedState
from integrated_client import MIX_CAP,LIMIT
from mix_session import MixSession, record_for, check_mix_paths, resource_guard, _MIX_PATHS
from mix_pcm import MIXER_PIN, WRAPPER_PIN, plan_digest, PROFILE
from montara_core.adapters.zucker_engine import _check_windows_path_budget, EnginePathBudgetError
from montara_core.adapters.native_engine_process import native_env,run_native
from montara_core.adapters.pcm_wav import pcm_master_info

if os.name=="nt":import native_fs
def uid():return str(uuid4())
def mkdir(p):
    if os.name=="nt":native_fs.make_private(p)
    else:p.mkdir(mode=0o700)
    return p
def own(p):
    if os.name=="nt":native_fs.own_new(p)
    else:p.chmod(0o600)
def wav(p,n=48000,width=2,channels=1):
    with wave.open(str(p),"wb") as w:
        w.setparams((channels,width,48000,n,"NONE","not compressed"))
        w.writeframes(bytes(n*width*channels))
    own(p)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()

class Peer:
    """Only transport/authority are modeled; local journal and PCM custody real."""
    mix_enabled=True;frame_enabled=False
    def __init__(self,state,rec):
        self.expected_scope=state.scope;self.rec=rec;self.receipt=None;self.manifest=None
        self.lost=True;self.commits=0;self.discoveries=0
    def hello(self):self.negotiated={MIX_CAP}
    def discover(self):
        self.discoveries+=1
        return [self.status(self.rec["ref"])] if self.receipt is None else []
    def status(self,ref):
        assert ref==self.rec["ref"]
        return {"state":"succeeded" if self.receipt else "running","ref":ref,"request_id":self.rec["request_id"],
                "envelope":None if self.receipt else self.rec["envelope"]}
    def issue_execution(self,ref,request):return "g"*43,self.rec["envelope"]
    def authorize_execution(self,ref,grant,digest):
        assert digest==self.rec["envelope_sha256"];return self.rec["envelope"]
    def commit(self,ref,grant,digest,manifest,location):
        self.commits+=1;self.manifest=manifest;env=self.rec["envelope"]
        self.b={"representation_id":uid(),"mix_revision_id":env["snapshot"]["mix_revision_id"],
                "mix_plan_sha256":env["snapshot_sha256"],"sha256":manifest["master"]["sha256"],
                "size_bytes":manifest["master"]["size_bytes"]}
        self.receipt={"schema":1,"receipt_id":ref["id"],"job_id":ref["job_id"],"task_id":ref["task_id"],
                     "attempt_id":ref["id"],"generation":ref["generation"],"request_id":self.rec["request_id"],
                     "mix_revision_id":self.b["mix_revision_id"],"mix_plan_sha256":self.b["mix_plan_sha256"],
                     "envelope_sha256":digest,"binding":self.b,
                     "location":{"kind":"local","id":location,"device":self.expected_scope["device"]},
                     "availability":"unverified_local"}
        if self.lost:raise ResponseLost("modeled lost receipt")
        return self.receipt
    def issue_receipt(self,ref,request):return "r"*43
    def read_receipt(self,ref,grant):return self.receipt
    def read_mix_binding(self,revision):return {"scope":self.expected_scope,"binding":self.b,"manifest":self.manifest}

class Worker:
    """Innocuous candidate fixture, not a render, no DSP or media tools."""
    def __init__(self):self.calls=0
    def admit(self):return MIX_CAP
    def execute(self,root,worker,paths,record,*,stop_requested):
        assert not stop_requested()
        self.calls+=1
        assert root.path.parent.name=="w" and worker.path==root.path/"worker"
        assert set(paths)=={x["representation_id"] for x in record["envelope"]["sources"]}
        for row in record["envelope"]["sources"]:assert sha(paths[row["representation_id"]])==row["sha256"]
        p=worker.path/"master.wav";wav(p,width=3,channels=2)
        env=record["envelope"]
        return {"schema":1,"profile":PROFILE,"mix_revision_id":env["snapshot"]["mix_revision_id"],
                "mix_plan_sha256":env["snapshot_sha256"],"mixer_revision":MIXER_PIN,"wrapper_revision":WRAPPER_PIN,
                "master":{**pcm_master_info(p),"sha256":sha(p),"size_bytes":p.stat().st_size},
                "meter":{"integrated_lufs":-15.0,"true_peak_dbfs":-1.0,"target_lufs":-15.0,"ceiling_dbfs":-1.0},
                "applied_controls_sha256":"a"*64}

class Test(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="w9-",dir=os.environ.get("RUNNER_TEMP"))
        self.addCleanup(self.tmp.cleanup)
        self.root=mkdir(Path(self.tmp.name).resolve()/"p")
        if os.name=="nt":
            units=len(str(self.root).encode("utf-16-le"))//2
            self.assertLess(units,46,"runner root must allow exact 47-unit state fixture")
            self.install=mkdir(self.root/("s"*(46-units)))
            self.assertEqual(len(str(self.install).encode("utf-16-le"))//2,47)
        else:self.install=mkdir(self.root/"s")
        self.scope={"owner":uid(),"project":uid(),"device":uid(),"origin":"https://montara.test","environment":"h43-physical"}
        self.state=IntegratedState(self.install,self.scope,workspace_layout=SHORT_LAYOUT,frame_enabled=True)
        self.rows=[]
        for i in range(2):
            path=self.root/(str(i)+".wav");wav(path)
            sel=uid();row=self.state.selection(sel,path,"audio",True)
            result={"representation_id":uid(),"revision":1,"kind":"audio","role":"original",
                    "sha256":row["sha256"],"size_bytes":row["size_bytes"],"location_id":uid()}
            self.state.register(SimpleNamespace(register_original=lambda *_:result),sel)
            self.rows.append({**result,"catalog_location_ids":[result["location_id"]]})
        self.ref={"job_id":uid(),"task_id":uid(),"id":uid(),"generation":1}
        self.request="h42-"+uid()
        plan={"schema":1,"profile":PROFILE,"mix_revision_id":uid(),"mixer_revision":MIXER_PIN,
              "wrapper_revision":WRAPPER_PIN,"sample_rate":48000,"song_start_sample":0,"sample_count":48000,
              "master_policy":"v1-automatic-no-reference-target-minus15","tracks":sorted(
                 [{**{k:x[k] for k in ("representation_id","sha256","size_bytes")},"offset_samples":0,
                    "role":"bass" if i==0 else "keys","fader_db":0,"mute":False} for i,x in enumerate(self.rows)],
                 key=lambda x:x["representation_id"])}
        env={"schema":1,"protocol":1,"capability":MIX_CAP,"profile":PROFILE,
             "scope":{**self.scope,"job":self.ref["job_id"],"task":self.ref["task_id"],"attempt":self.ref["id"],
                      "generation":1,"operation":"mix"},"request_id":self.request,
             "snapshot":plan,"snapshot_sha256":plan_digest(plan),"sources":self.rows,"max_candidate_bytes":LIMIT}
        self.record=record_for(self.state,{"state":"running","ref":self.ref,"request_id":self.request,"envelope":env})
        self.choice={"scope":self.scope,"mix_revision_id":plan["mix_revision_id"],"mix_plan_sha256":env["snapshot_sha256"]}
    def session(self):
        peer=Peer(self.state,self.record);worker=Worker()
        return MixSession(self.state,peer,self.rows,worker,preview_closed=lambda:True),peer,worker
    def create(self):
        with installation_lock(self.state.install):
            parent=admit_short_workspace(self.state,self.record)
            root=private(mkdir(self.state.mixes.path/self.ref["id"]))
            write(root,"attempt.json",{**self.record,"layout":SHORT_LAYOUT})
            scratch=self.state.create_mix_workspace(root,parent,self.record)
        return root,scratch
    def test_exact_budget_and_containment(self):
        suffix=max(len(x)+1 for x in _MIX_PATHS)
        self.assertEqual(suffix,154)
        root=PureWindowsPath("C:/"+ "a"*83)
        journal=PureWindowsPath("C:/j")
        check_mix_paths(root,journal,guard=_check_windows_path_budget)
        with self.assertRaises(EnginePathBudgetError):
            check_mix_paths(PureWindowsPath(str(root)+"b"),journal,guard=_check_windows_path_budget)
        # One non-BMP character consumes two UTF-16 units.
        check_mix_paths(PureWindowsPath("C:/"+ "a"*81+"\U0001f600"),journal,guard=_check_windows_path_budget)
        with self.assertRaises(EnginePathBudgetError):
            check_mix_paths(PureWindowsPath("C:/"+ "a"*82+"\U0001f600"),journal,guard=_check_windows_path_budget)
        for ancestor in ("RAW","zzSesions"):
            with self.assertRaises(ChannelError):check_mix_paths(PureWindowsPath("C:/"+ancestor+"/w/id"),journal,guard=_check_windows_path_budget)
        print("WORK009_UTF16=PASS MAX_SUFFIX154 240_241 UNICODE ANCESTOR_DENIAL")
    def test_guard_before_reservation(self):
        s,p,w=self.session();s.prepare(self.choice,consent=True)
        with patch("mix_session.check_mix_admission_paths",side_effect=EnginePathBudgetError("focal")):
            with self.assertRaises(EnginePathBudgetError):s.assign({**self.choice,"ref":self.ref,"request_id":self.request})
        self.assertFalse(list(self.state.reservations.path.iterdir()))
        self.assertFalse(list(self.state.mixes.path.iterdir()))
        self.assertEqual(w.calls,0);self.assertEqual(p.commits,0)
    def test_new_legacy_collision_and_identity(self):
        root,scratch=self.create()
        self.assertEqual(self.state.mix_workspace(root).path,scratch.path)
        self.assertTrue(resource_guard(root,FREE_FLOOR+1024**2,scratch))
        # Same-volume identity replacement and reparse/link must fail closed.
        row=read(root,"workspace.json")
        (root.path/"workspace.json").unlink()
        write(root,"workspace.json",{**row,"identity":[row["identity"][0],row["identity"][1]+1]})
        with self.assertRaises(RuntimeError):self.state.mix_workspace(root)
        (root.path/"workspace.json").unlink();write(root,"workspace.json",row)
        other=mkdir(self.root/"outside")
        link=scratch.path/"foreign"
        if os.name=="nt":
            subprocess.run(["cmd.exe","/c","mklink","/J",str(link),str(other)],check=True,capture_output=True)
        else:link.symlink_to(other,target_is_directory=True)
        self.assertFalse(resource_guard(root,FREE_FLOOR+1024**2,scratch))
        if os.name=="nt":link.rmdir()
        else:link.unlink()
        with installation_lock(self.state.install):
            with self.assertRaises(RuntimeError):admit_short_workspace(self.state,self.record)
        # Synthetic fixture mutation to test missing journal: never select a legacy path.
        (root.path/"workspace.json").unlink()
        with self.assertRaises((OSError,RuntimeError)):self.state.mix_workspace(root)
        # Separate exact legacy journal, no migration.
        other_ref={**self.ref,"id":uid()};env={**self.record["envelope"],
                    "scope":{**self.record["envelope"]["scope"],"attempt":other_ref["id"]}}
        legacy=record_for(self.state,{"state":"running","ref":other_ref,"request_id":self.request,"envelope":env})
        old=private(mkdir(self.state.mixes.path/other_ref["id"]));write(old,"attempt.json",legacy)
        worker=private(mkdir(old.path/"worker"))
        self.assertEqual(self.state.mix_workspace(old).path,old.path)
        with installation_lock(self.state.install):
            with self.assertRaises(RuntimeError):admit_short_workspace(self.state,legacy)
        self.assertTrue(worker.path.is_dir())
    def test_lost_ack_same_attempt(self):
        s,p,w=self.session();s.prepare(self.choice,consent=True)
        with self.assertRaises(ResponseLost):s.assign({**self.choice,"ref":self.ref,"request_id":self.request})
        root=self.state.mix_root(self.ref["id"])
        scratch=self.state.mix_workspace(root)
        self.assertEqual(scratch.path,self.install/"w"/self.ref["id"])
        self.assertFalse((root.path/"worker").exists())
        self.assertTrue((root.path/"verified.json").is_file())
        self.assertEqual(read(root,"failure.json"),{"phase":"RECEIPT","code":"ResponseLost","supervisor_drained":False})
        self.assertFalse((self.state.reservations.path/(self.ref["id"]+".released")).exists())
        with self.assertRaises((RuntimeError,OSError)):s.assign({**self.choice,"ref":self.ref,"request_id":self.request})
        result=s.recover(self.ref["id"],consent=True)
        self.assertEqual(result["status"],"succeeded")
        self.assertEqual((w.calls,p.commits),(1,1))
        self.assertEqual(read(self.state.reservations,self.ref["id"]+".released"),{"reason":"published"})
        b=result["binding"];source={**{k:b[k] for k in ("representation_id","sha256","size_bytes")},
                 "kind":"audio","role":"derived-master","revision":1,"mix_binding":b,
                 "catalog_location_ids":[p.receipt["location"]["id"]]}
        reg=self.state.registry([source]);self.assertEqual(next(iter(reg.bindings.values())).root.path,scratch.path/"worker")
        print("WORK009_LOST_ACK=PASS SAME_ATTEMPT=PASS RETAINED_MASTER=PASS DSP=0")
    @unittest.skipUnless(os.name=="nt","Windows native supervisor only")
    def test_real_native_mkdir_and_npz(self):
        # Actual pinned storage helper and real JobObject; no import of Mixer DSP.
        root,scratch=self.create();worker=mkdir(scratch.path/"worker")
        tracks=mkdir(worker/"tracks");home=mkdir(scratch.path/"home");tmp=mkdir(scratch.path/"tmp")
        # Windows checkout may apply CRLF conversion. Read the actual blob
        # and execute those exact bytes from a private test-only file.
        raw=subprocess.check_output(["git","-C",str(REPO/"qa-donor"),"cat-file","blob",MIXER_PIN+":project_storage.py"])
        donor=scratch.path/"project_storage.py";donor.write_bytes(raw);own(donor)
        self.assertEqual(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),
                         "97022b537b4e72087e0ad84109dfa2258b8b1fb3")
        # Actual mkdir/rename from the donor, plus exact longest known NPZ name.
        code=("import sys,runpy;from pathlib import Path;"
              "m=runpy.run_path(sys.argv[1]);p=m['migrate_source_state'](Path(sys.argv[2]),Path(sys.argv[3]));"
              "assert p.parent.parent==Path(sys.argv[2]).parent/'ZuckerMixer';"
              "f=p/('.song_analysis_1_'+'a'*64+'.npz.tmp.npz');f.write_bytes(b'fixture');"
              "print('WORK009_NATIVE_MKDIR_NPZ=PASS',flush=True)")
        log=scratch.path/"probe.log"
        with log.open("xb") as out:
            rc=run_native([sys.executable,"-I","-B","-c",code,str(donor),str(tracks),str(worker/"absent")],
                       cwd=worker,env=native_env(home,tmp),log=out,timeout=30,stop_requested=lambda:False)
        self.assertEqual(rc,0)
        self.assertIn(b"WORK009_NATIVE_MKDIR_NPZ=PASS",log.read_bytes())
        paths=list(worker.glob("ZuckerMixer/tracks-*/.zuckermixer/.song_analysis_*.npz.tmp.npz"))
        self.assertEqual(len(paths),1)
        self.assertEqual(len(str(paths[0]).encode("utf-16-le"))//2,240)
        print("WORK009_REAL_JOB_OBJECT=PASS DONOR_MKDIR=PASS NPZ=PASS NO_DSP")
if __name__=="__main__":unittest.main(verbosity=2)
