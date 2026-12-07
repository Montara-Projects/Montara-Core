"""Only the newly observed H4.3 after03 -> 04 CAS case.
Reuse #95 fixtures on the exact protected server wheel; no physical DB,
browser, network, grants, worker or audiovisual processing.
"""
from hashlib import sha256
import sqlite3
import unittest
from contextlib import closing
from uuid import uuid4

import test_h43_protected_mix as fixture
from montara_core.domain.channel import ChannelDenied
from montara_core.domain.jobs import TransitionError


class Continuity(unittest.TestCase):
    setUp=fixture.ProtectedMixTests.setUp
    initialize=fixture.ProtectedMixTests.initialize
    build=fixture.ProtectedMixTests.build
    owner=fixture.ProtectedMixTests.owner
    link=fixture.ProtectedMixTests.link
    post=fixture.ProtectedMixTests.post
    device=fixture.ProtectedMixTests.device

    def originals(self,core,cert):
        # Same bytes across sessions, distinct authorized representations.
        return [self.device(core,cert,"register-original",selection_id=str(uuid4()),kind=k,
            role="original",sha256=sha256(str(i).encode()).hexdigest(),size_bytes=128,consent=True)
            for i,k in enumerate(("video","video","audio","audio"))]

    def test_saved_no_task_revoked_parent_and_new_device_cas(self):
        pin=self.initialize()
        core=self.build(pin=pin)
        session=self.owner(core)
        project=core.projects.create_project(session.account,"synthetic").id
        first_cert,first_scope,_=self.link(core,session,project)
        self.post(core,session,"revoke",{"device_id":first_scope["device"],"consent":True})
        old_cert,old_scope,_=self.link(core,session,project)
        old=self.originals(core,old_cert)
        def body(scope,rows,parent):
            return {"project_id":project,"expected_revision":parent,"device_id":scope["device"],
                "song_start_sample":0,"sample_count":288000,
                "tracks":[{"representation_id":r["representation_id"],"role":role,"offset_samples":0,
                            "fader_db":0,"mute":False} for r,role in zip(rows[2:],("bass","keys"))],"consent":True}
        r1=self.post(core,session,"save-mix-recipe",body(old_scope,old,None))
        self.post(core,session,"revoke",{"device_id":old_scope["device"],"consent":True})
        with closing(sqlite3.connect(self.path)) as db:
            historical=db.execute("SELECT * FROM mix_revisions WHERE id=?",(r1["id"],)).fetchone()
            for table in ("jobs","tasks","attempts","mix_tasks","companion_deliveries","companion_grants","export_snapshots","recipe_revisions"):
                self.assertEqual(db.execute("SELECT count(*) FROM "+table).fetchone(),(0,),table)
        del core
        core=self.build(pin=pin)
        session=self.owner(core)
        post=lambda op,body:self.post(core,session,op,body)
        def get(revision):
            return post("get-mix-recipe",{"project_id":project,"mix_revision_id":revision,"consent":True})
        def create(revision,key):
            return post("create-mix-job",{"project_id":project,"mix_revision_id":revision,"key":key,"consent":True})
        self.assertEqual(get(None),r1)
        self.assertEqual(get(r1["id"]),r1)
        self.assertIsNone(r1["binding"])
        with self.assertRaises(ChannelDenied):
            self.device(core,old_cert,"hello")
        with self.assertRaises(ChannelDenied):
            create(r1["id"],"old-revoked")
        cert,scope,_=self.link(core,session,project)
        self.assertNotEqual(scope["device"],old_scope["device"])
        new=self.originals(core,cert)
        self.assertEqual([x["sha256"] for x in new],[x["sha256"] for x in old])
        self.assertTrue({x["representation_id"] for x in new}.isdisjoint(x["representation_id"] for x in old))
        self.assertTrue({x["location_id"] for x in new}.isdisjoint(x["location_id"] for x in old))
        self.assertEqual(get(None),r1)
        with self.assertRaises(TransitionError):
            post("save-mix-recipe",body(scope,new,None))
        with self.assertRaises(ChannelDenied):
            post("save-mix-recipe",body(scope,old,r1["id"]))
        with self.assertRaises(ChannelDenied):
            post("save-mix-recipe",body(old_scope,old,r1["id"]))
        r2=post("save-mix-recipe",body(scope,new,r1["id"]))
        self.assertEqual((r2["revision"],r2["parent_id"],r2["device_id"],r2["binding"]),
                         (2,r1["id"],scope["device"],None))
        self.assertNotEqual(r2["id"],r1["id"])
        self.assertNotEqual(r2["mix_plan_sha256"],r1["mix_plan_sha256"])
        self.assertEqual(get(None),r2)
        self.assertEqual(get(r2["id"]),r2)
        self.assertEqual(get(r1["id"]),r1)
        with self.assertRaises(TransitionError):
            post("save-mix-recipe",body(scope,new,r1["id"]))
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT * FROM mix_revisions WHERE id=?",(r1["id"],)).fetchone(),historical)
            self.assertEqual(db.execute("SELECT count(*) FROM lifecycle_originals").fetchone(),(8,))
            self.assertEqual(db.execute("SELECT count(*) FROM representations").fetchone(),(8,))
            self.assertEqual(db.execute("SELECT count(*) FROM mix_revisions").fetchone(),(2,))
            self.assertEqual(db.execute("SELECT count(*) FROM channel_devices WHERE revoked=1").fetchone(),(2,))
            self.assertEqual(db.execute("SELECT count(*) FROM jobs").fetchone(),(0,))
        with self.assertRaises(ChannelDenied):
            create(r2["id"],"r2-new")
        self.device(core,cert,"hello")
        with self.assertRaises(TransitionError):
            create(r1["id"],"r1-stale")
        job=create(r2["id"],"r2-new")
        self.assertEqual(job["state"],"queued")
        ref=post("claim",{"job_id":job["id"],"consent":True})
        post("assign",{"device_id":scope["device"],"ref":ref,"request_id":"r2-new","consent":True})
        envelope=self.device(core,cert,"discover")["assignments"][0]["envelope"]
        self.assertEqual(envelope["snapshot"],r2["plan"])
        self.assertEqual(envelope["snapshot_sha256"],r2["mix_plan_sha256"])
        self.assertEqual(envelope["scope"]["device"],scope["device"])
        self.assertEqual({s["representation_id"] for s in envelope["sources"]},{s["representation_id"] for s in new[2:]})
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT mix_revision_id FROM mix_tasks").fetchall(),[(r2["id"],)])
            self.assertEqual(db.execute("SELECT count(*) FROM companion_grants").fetchone(),(0,))
            self.assertEqual(db.execute("SELECT count(*) FROM companion_deliveries WHERE receipt IS NOT NULL").fetchone(),(0,))
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(),[])
        print("H43_AFTER03_HISTORICAL_R1=UNCHANGED REVOKED=DENIED NEW_R2_CAS=PASS ORIGINALS_4_PLUS_4=PASS ASSIGN_R2_ONLY=PASS GRANTS0_RECEIPTS0_AV0",flush=True)


if __name__=="__main__":
    unittest.main(verbosity=2)
