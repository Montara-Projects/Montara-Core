"""New recovery04 transition only, exact protected Core; no worker/AV/network."""
from contextlib import closing
from hashlib import sha256
import sqlite3
import unittest
from uuid import uuid4
import test_h43_protected_mix as fixture
from montara_core.domain.channel import ChannelDenied
from montara_core.domain.jobs import AttemptRef, TransitionError
from montara_core.domain.execution import canonical_json
from montara_core.domain.companion import envelope_digest

class Recovery(unittest.TestCase):
    setUp=fixture.ProtectedMixTests.setUp
    initialize=fixture.ProtectedMixTests.initialize
    build=fixture.ProtectedMixTests.build
    owner=fixture.ProtectedMixTests.owner
    link=fixture.ProtectedMixTests.link
    post=fixture.ProtectedMixTests.post
    device=fixture.ProtectedMixTests.device
    publish=fixture.ProtectedMixTests.publish

    def setup_mix(self,core,session,project,cert,scope):
        rows=[self.device(core,cert,"register-original",selection_id=str(uuid4()),kind="audio",
              role="original",sha256=sha256(str(i).encode()).hexdigest(),size_bytes=128,consent=True) for i in range(2)]
        return self.post(core,session,"save-mix-recipe",{"project_id":project,"expected_revision":None,
            "device_id":scope["device"],"song_start_sample":0,"sample_count":288000,
            "tracks":[{"representation_id":r["representation_id"],"role":role,"offset_samples":0,
            "fader_db":0,"mute":False} for r,role in zip(rows,("bass","keys"))],"consent":True})

    def test_exact_cancel_then_revoke_preserves_authority(self):
        pin=self.initialize()
        core=self.build(pin=pin)
        session=self.owner(core)
        actor=session.account
        project=core.projects.create_project(actor,"synthetic").id
        cert,scope,_=self.link(core,session,project)
        # Separate device and project to verify scoped revocation.
        other_project=core.projects.create_project(actor,"other").id
        other_cert,other_scope,_=self.link(core,session,other_project)
        mix=self.setup_mix(core,session,project,cert,scope)
        self.device(core,cert,"hello")
        job=self.post(core,session,"create-mix-job",{"project_id":project,"key":"recover04","mix_revision_id":mix["id"],"consent":True})
        ref=self.post(core,session,"claim",{"job_id":job["id"],"consent":True})
        self.post(core,session,"assign",{"device_id":scope["device"],"ref":ref,"request_id":"recover04","consent":True})
        # Deliberately test the stronger case where an execution grant exists.
        grant=self.device(core,cert,"issue-execution",ref=ref,request_id="recover04")
        digest=envelope_digest(grant["envelope"])
        def history(db):
            return {t:db.execute("SELECT * FROM "+t+" ORDER BY 1").fetchall() for t in
                    ("mix_revisions","mix_tasks","representations","lifecycle_originals","remote_issued_keys",
                     "remote_invitations","channel_assignments","companion_deliveries")}
        with closing(sqlite3.connect(self.path)) as db:
            prior=history(db)
            self.assertEqual(db.execute("SELECT count(*) FROM companion_grants").fetchone(),(1,))
        del core
        core=self.build(pin=pin)
        with self.assertRaises(TransitionError):
            core.jobs.cancel(actor,ref["job_id"],ref["generation"]+1,ref["id"])
        with self.assertRaises(TransitionError):
            core.jobs.cancel(actor,ref["job_id"],ref["generation"],str(uuid4()))
        with self.assertRaises(Exception) as err:
            core.jobs.cancel(str(uuid4()),ref["job_id"],ref["generation"],ref["id"])
        self.assertIn(type(err.exception).__name__,("JobNotFound","ProjectNotFound"))
        job=core.jobs.cancel(actor,ref["job_id"],ref["generation"],ref["id"])
        self.assertEqual(job.state.value,"cancelled")
        self.assertEqual(core.jobs.cancel(actor,ref["job_id"],ref["generation"],ref["id"]),job)
        with self.assertRaises(TransitionError):
            core.jobs.retry(actor,AttemptRef(**ref))
        with self.assertRaises(TransitionError):
            self.device(core,cert,"authorize-execution",ref=ref,grant=grant["grant"],envelope_sha256=digest)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT state FROM jobs WHERE id=?",(ref["job_id"],)).fetchone(),("cancelled",))
            self.assertEqual(db.execute("SELECT state FROM tasks WHERE id=?",(ref["task_id"],)).fetchone(),("cancelled",))
            self.assertEqual(db.execute("SELECT state FROM attempts WHERE id=?",(ref["id"],)).fetchone(),("cancelled",))
            self.assertEqual(history(db),prior)
            self.assertEqual(db.execute("SELECT count(*) FROM companion_grants").fetchone(),(1,))
        # Existing trusted application service; no fake browser session.
        core.channel.revoke(actor,scope["device"])
        with self.assertRaises(ChannelDenied):
            core.channel.revoke(actor,scope["device"])
        with self.assertRaises(ChannelDenied):
            self.device(core,cert,"hello")
        self.assertEqual(self.device(core,other_cert,"hello")["scope"],other_scope)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(history(db),prior)
            self.assertEqual(db.execute("SELECT count(*) FROM companion_grants").fetchone(),(0,))
            self.assertEqual(db.execute("SELECT revoked FROM channel_devices WHERE id=?",(scope["device"],)).fetchone(),(1,))
            self.assertEqual(db.execute("SELECT revoked FROM channel_credentials WHERE fingerprint=?",(cert,)).fetchone(),(1,))
            self.assertEqual(db.execute("SELECT revoked FROM channel_credentials WHERE fingerprint=?",(other_cert,)).fetchone(),(0,))
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(),[])
        print("H43_OFFLINE_EXACT_CANCEL=PASS STALE_DENIED=PASS GRANT_FENCED=PASS REVOKE_SCOPED=PASS HISTORY_UNCHANGED=PASS AV0",flush=True)

    def test_committed_receipt_is_not_cancelled_and_survives_revocation(self):
        pin=self.initialize()
        core=self.build(pin=pin)
        session=self.owner(core)
        actor=session.account
        project=core.projects.create_project(actor,"synthetic").id
        cert,scope,_=self.link(core,session,project)
        mix=self.setup_mix(core,session,project,cert,scope)
        ref,receipt,_=self.publish(core,session,project,scope,cert,mix,"committed",
            lambda ref,env:fixture.mix_fixture.MixAuthorityTests.manifest(self,mix),mix=True)
        with closing(sqlite3.connect(self.path)) as db:
            prior=db.execute("SELECT * FROM companion_deliveries").fetchall()
            derived=db.execute("SELECT * FROM mix_tasks").fetchall()
        del core
        core=self.build(pin=pin)
        with self.assertRaises(TransitionError):
            core.jobs.cancel(actor,ref["job_id"],ref["generation"],ref["id"])
        core.channel.revoke(actor,scope["device"])
        view=self.post(core,session,"get-mix-recipe",{"project_id":project,"mix_revision_id":mix["id"],"consent":True})
        self.assertEqual(view["binding"],receipt["binding"])
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT * FROM companion_deliveries").fetchall(),prior)
            self.assertEqual(db.execute("SELECT * FROM mix_tasks").fetchall(),derived)
            self.assertEqual(db.execute("SELECT state FROM jobs").fetchone(),("succeeded",))
            self.assertEqual(db.execute("SELECT count(*) FROM companion_grants").fetchone(),(0,))
        print("H43_COMMITTED_CANCEL_DENIED=PASS RECEIPT_AND_BINDING_PRESERVED=PASS AV0",flush=True)

if __name__=="__main__":
    unittest.main(verbosity=2)
