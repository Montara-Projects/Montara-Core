"""Only the new handoff/admission seam; no Core/boot/AV gate repetition."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from uuid import uuid4

import continue_experiment as continuation
from lifecycle import State,private,write,read,installation_lock
from local import mkdir_at,sync_dir


def new_dir(parent,name):
    with private(parent).open() as fd:
        mkdir_at(fd,name)
        sync_dir(fd)
    return private(parent/name).path


def write_json(folder,name,value):
    write(private(folder),name,value)
    return folder/name


class ContinuationTests(unittest.TestCase):
    def test_one_shot_handoff_and_evidence_preservation(self):
        # Synthetic records represent the already verified retirement seam.
        # This test does not claim verification of the historical DB/boot.
        recovery=continuation.recovery_module()
        with tempfile.TemporaryDirectory() as tmp:
            top=Path(tmp).resolve()
            if os.name=="nt":
                from native_fs import own_new
                own_new(top)
            root=new_dir(top,"MontaraV2Lab")
            install=new_dir(root,"state")
            exp=new_dir(root,"experiment")
            old_run=new_dir(exp,uuid4().hex)
            core=new_dir(old_run,"core")
            bank=new_dir(old_run,"originals")
            updates=new_dir(root,"updates")
            recipe="1"*40
            update=new_dir(updates,recipe)
            candidate="2"*64
            scope={"owner":str(uuid4()),"project":str(uuid4()),"device":str(uuid4()),
                   "origin":"https://montara.test","environment":"isolated"}
            a=State(install,scope)
            b=State(install,{**scope,"project":str(uuid4()),"device":str(uuid4())})
            ref={"id":str(uuid4()),"job_id":str(uuid4()),"task_id":str(uuid4()),"generation":1}
            rec={"ref":ref}
            # Opaque fake data for this seam only; verify_complete itself was
            # previously accredited and is not called or substituted here.
            paths=[write_json(root,"candidate.json",{"old":True}),
                   write_json(exp,"first-run.marker",{"first":True}),
                   write_json(core,"core.db",{"terminal":"cancelled"}),
                   write_json(bank,"fixture-manifest.json",{"fixture":True}),
                   write_json(bank,"camera-a.mp4",{"synthetic":True}),
                   write_json(a.root.path,"historical.json",{"evidence":True}),
                   write_json(b.root.path,"historical.json",{"other":True})]
            db=paths[2]
            fence=write_json(install,recovery.FENCE,{"ref":ref})
            plan=write_json(old_run,recovery.PLAN,{"plan":True})
            complete={"ref":ref,"core":"cancelled"}
            complete_path=write_json(old_run,recovery.COMPLETE,complete)
            write_json(a.attempts.path,ref["id"]+".fixture-retirement",{"proof":True})
            write_json(a.attempts.path,ref["id"]+".parked",{"parked":True})
            write_json(a.reservations.path,ref["id"]+".released",{"reason":"parked"})
            evidence={p.relative_to(root).as_posix():recovery.file_info(p) for p in paths if p!=db}
            expected={"fence_sha256":recovery.sha_plain(fence),"plan_sha256":recovery.sha_plain(plan),
                      "complete_sha256":recovery.sha_plain(complete_path)}
            successor={"format":1,"scope":"FER-synthetic-laboratory-incremental",
                "old_candidate_sha256":recovery.CANDIDATE,"archive_sha256":candidate,
                "recipe_commit":recipe,"layout":"short-v1","slot_relative_path":"slots/"+candidate,
                "original_record_sha256":recovery.sha_plain(root/"candidate.json"),"recovery":expected}
            # First supply mismatched record (then correct the newly created test record).
            bad={**successor,"recovery":{**expected,"complete_sha256":"0"*64}}
            target=write_json(update,"candidate.json",bad)
            def handoff(consent=True):
                return recovery.continuation_handoff(root,a,private(old_run),db,rec,evidence,
                                complete,candidate,recipe,consent=consent)
            with installation_lock(a.install):
                with self.assertRaises(RuntimeError):
                    handoff()
                self.assertFalse((install/continuation.MARKER).exists())
                target.write_text(json.dumps(successor,sort_keys=True),encoding="utf-8")
                with self.assertRaises(RuntimeError):
                    handoff(False)
                self.assertFalse((install/continuation.MARKER).exists())
                row=handoff()
                with self.assertRaises(RuntimeError):
                    handoff()
                self.assertEqual(read(a.install,continuation.MARKER),row)
                self.assertEqual({p.name for p in exp.iterdir()},{"first-run.marker",old_run.name})
            accepted,new_run=continuation.begin_continuation(root,successor,recovery.file_info)
            self.assertEqual(accepted,row)
            self.assertEqual(new_run,exp/row["new_run"])
            self.assertEqual(list(new_run.iterdir()),[])
            with self.assertRaises(RuntimeError):
                continuation.begin_continuation(root,successor,recovery.file_info)
            continuation.verify_history_after(root,successor,row,recovery.file_info)
            # Mismatch after admission must not be accepted, even if marker
            # and candidate record still match. No reset of the one-shot marker.
            paths[4].write_bytes(b"modified synthetic fixture")
            with self.assertRaises(RuntimeError):
                continuation.verify_history_after(root,successor,row,recovery.file_info)
            self.assertEqual(read(a.install,continuation.MARKER),row)
            self.assertTrue(new_run.exists())
            self.assertEqual(list(new_run.iterdir()),[])
        print("CONTINUATION_ONE_SHOT=PASS; RETIREMENT_BINDING=PASS; HISTORY_RECHECK=PASS; "
              "DUPLICATE_ADMISSION_BLOCKED=PASS; CORE_STARTS=0; AV_RENDERS=0",flush=True)


if __name__=="__main__":
    unittest.main()
