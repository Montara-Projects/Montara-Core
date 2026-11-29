"""Persistent local authority: synthetic metadata, not audiovisual evidence."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from uuid import uuid4

from montara_core.application.ports import StorageError
from montara_core.bootstrap.config import Config
from montara_core.bootstrap.core import build_core
from montara_core.domain.companion import envelope_digest, MAX_CANDIDATE_BYTES
from montara_core.domain.execution import Shot, snapshot_digest, ENGINE_REVISION, ENGINE_VERSION
from montara_core.domain.jobs import JobNotFound, JobState, TransitionError
from montara_core.domain.projects import InvalidValue


class CompanionAuthorityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        media, work, artifacts = [self.root / name for name in ("media","work","artifacts")]
        for path in (media, work, artifacts):
            path.mkdir()
        self.config = Config(sqlite_path=self.root/"core.db", media_root=media,
                             workspace_root=work, artifact_root=artifacts)
        self.core = build_core(self.config, enable_companion=True)
        self.owner = self.core.projects.provision_account().id
        self.other = self.core.projects.provision_account().id
        self.project = self.core.projects.create_project(self.owner, "local").id
        folder = media/self.project
        folder.mkdir()
        (folder/"camera.mp4").write_bytes(b"synthetic camera")
        (folder/"master.wav").write_bytes(b"synthetic audio")
        _, camera, _ = self.core.media.register_original(self.owner,self.project,"video","camera.mp4")
        _, master, _ = self.core.media.register_original(self.owner,self.project,"audio","master.wav")
        self.recipe = self.core.media.save_recipe(self.owner,self.project,None,master.id,(Shot(camera.id,0,1000),))
        self.job = self.core.companion.create_job(self.owner,self.project,"local-job",self.recipe.id)
        self.assertIsNone(self.core.jobs.claim())
        self.ref = self.core.companion.claim(self.owner,self.job.id)
        self.device = str(uuid4())
        self.origin = "https://test.invalid"
        self.env = "isolated"
        self.location = str(uuid4())
        self.req = "delivery-1"
        self.token,self.envelope = self.issue()
        self.manifest = self.make_manifest(self.ref,self.envelope)

    def issue(self, **kwargs):
        opts = dict(now=10,ttl=100)
        opts.update(kwargs)
        return self.core.companion.issue_execution(self.owner,self.ref,self.device,self.origin,self.env,self.req,**opts)

    @staticmethod
    def make_manifest(ref,envelope):
        return {"schema":2,"job_id":ref.job_id,"task_id":ref.task_id,"attempt_id":ref.id,
            "generation":ref.generation,"recipe_revision_id":envelope["snapshot"]["recipe_revision_id"],
            "snapshot_sha256":envelope["snapshot_sha256"],
            "candidate":{"sha256":sha256(b"fake attestation").hexdigest(),"size_bytes":16,
                        "engine_version":ENGINE_VERSION,"engine_revision":ENGINE_REVISION},
            "stage_semantics":envelope["snapshot"]["stage_semantics"]}

    def commit(self, **kw):
        args=dict(actor=self.owner,ref=self.ref,device_id=self.device,origin=self.origin,environment=self.env,
                  grant=self.token,envelope_sha256=envelope_digest(self.envelope),
                  candidate_manifest=self.manifest,location_id=self.location,now=11)
        args.update(kw)
        return self.core.companion.commit(**args)

    def receipt_token(self, now=200):
        return self.core.companion.issue_receipt(self.owner,self.ref,self.device,self.origin,self.env,self.req,now=now)

    def read(self, token, now=201, **kw):
        args=dict(actor=self.owner,ref=self.ref,device_id=self.device,origin=self.origin,environment=self.env,
                  grant=token,now=now)
        args.update(kw)
        return self.core.companion.read_receipt(**args)

    def test_portable_snapshot_and_h2_separation(self):
        self.assertEqual(snapshot_digest(self.envelope["snapshot"]),self.envelope["snapshot_sha256"])
        self.assertEqual(len(self.envelope["sources"]),2)
        self.assertTrue(all(s["role"]=="original" and s["revision"]==1 and s["catalog_location_ids"]
                            for s in self.envelope["sources"]))
        self.assertNotIn(str(self.root),json.dumps(self.envelope))
        self.assertIsNone(self.core.jobs.running_export())
        self.assertIsNone(self.core.jobs.current_export(self.ref.id))
        with self.assertRaises(TransitionError):
            self.core.media.prepare_execution(self.ref)
        with self.assertRaises(TransitionError):
            self.core.publication.recover(self.owner,self.ref)
        with self.assertRaises(TransitionError):
            self.core.jobs.create_job(self.owner,self.project,"local-job",self.recipe.id)
        self.assertEqual(self.core.companion.create_job(self.owner,self.project,"local-job",self.recipe.id).id,self.job.id)

    def test_commit_replay_restart_and_new_read_grant(self):
        receipt=self.commit()
        self.assertEqual(receipt,self.commit())
        self.assertEqual(receipt["availability"],"unverified_local")
        self.assertNotIn(str(self.root),json.dumps(receipt))
        self.assertEqual(self.core.jobs.get_job(self.owner,self.job.id).state,JobState.SUCCEEDED)
        with self.assertRaises(TransitionError):
            self.issue()
        with self.assertRaises(TransitionError):
            self.read(self.token,now=11)
        self.core.companion.revoke(self.owner,self.ref,self.device,self.origin,self.env,self.token)
        self.core=build_core(self.config,enable_companion=True)
        with self.assertRaises(TransitionError):
            self.commit()
        read=self.receipt_token()
        self.assertEqual(self.read(read),receipt)
        with self.assertRaises(TransitionError):
            self.commit(grant=read,now=201)
        with self.assertRaises(TransitionError):
            self.read(read,now=320)
        with self.assertRaises(JobNotFound):
            self.read(read,actor=self.other)
        with self.assertRaises(TransitionError):
            self.read(read,device_id=str(uuid4()))
        with self.assertRaises(StorageError):
            self.core.publication.get_artifact(self.owner,self.job.id)
        with sqlite3.connect(self.config.sqlite_path) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM companion_deliveries WHERE receipt IS NOT NULL").fetchone(),(1,))
            self.assertEqual(db.execute("SELECT count(*) FROM artifact_publications").fetchone(),(0,))
            self.assertNotIn(self.token,str(db.execute("SELECT * FROM companion_grants").fetchall()))

    def test_no_read_before_commit_and_conflict(self):
        with self.assertRaises(TransitionError):
            self.receipt_token()
        self.commit()
        wrong=deepcopy(self.manifest)
        wrong["candidate"]["sha256"]="a"*64
        for kwargs in (dict(candidate_manifest=wrong),dict(location_id=str(uuid4()))):
            with self.assertRaises(TransitionError):
                self.commit(**kwargs)

    def test_scope_expiry_revocation_and_invalid_manifest(self):
        for kwargs in (dict(device_id=str(uuid4())),dict(origin="https://other.invalid"),
                       dict(environment="other"),dict(now=110),dict(envelope_sha256="0"*64)):
            with self.assertRaises(TransitionError):
                self.commit(**kwargs)
        with self.assertRaises(JobNotFound):
            self.commit(actor=self.other)
        wrong=deepcopy(self.manifest)
        wrong["candidate"]["engine_revision"]="a"*40
        with self.assertRaises(StorageError):
            self.commit(candidate_manifest=wrong)
        wrong=deepcopy(self.manifest)
        wrong["candidate"]["size_bytes"]=MAX_CANDIDATE_BYTES+1
        with self.assertRaises(TransitionError):
            self.commit(candidate_manifest=wrong)
        wrong=deepcopy(self.manifest)
        wrong["path"]="/untrusted/path"
        with self.assertRaises(StorageError):
            self.commit(candidate_manifest=wrong)
        self.core.companion.revoke(self.owner,self.ref,self.device,self.origin,self.env,self.token)
        with self.assertRaises(TransitionError):
            self.commit()
        new,envelope=self.issue(now=200)
        self.assertEqual(envelope,self.envelope)
        self.assertEqual(self.commit(grant=new,now=201)["receipt_id"],self.ref.id)

    def test_retry_preserves_content_and_fences_old_attempt(self):
        old=self.ref
        self.core.jobs.fail(old)
        with self.assertRaises(TransitionError):
            self.commit()
        with self.assertRaises(TransitionError):
            self.issue()
        self.core.jobs.retry(self.owner,old)
        self.assertIsNone(self.core.jobs.claim())
        self.ref=self.core.companion.claim(self.owner,self.job.id)
        self.assertEqual(self.ref.generation,old.generation+1)
        self.req="delivery-2"
        self.device=str(uuid4())
        token,envelope=self.issue()
        self.assertEqual(envelope["snapshot"],self.envelope["snapshot"])
        self.assertEqual(envelope["snapshot_sha256"],self.envelope["snapshot_sha256"])
        self.assertNotEqual(envelope_digest(envelope),envelope_digest(self.envelope))
        with self.assertRaises(TransitionError):
            self.commit(ref=old)
        self.token,self.envelope=token,envelope
        self.manifest=self.make_manifest(self.ref,envelope)
        self.assertEqual(self.commit()["generation"],2)

    def test_cancel_fences_all_grants_before_new_generation(self):
        self.core.jobs.cancel(self.owner,self.job.id,self.ref.generation,self.ref.id)
        with self.assertRaises(TransitionError):
            self.commit()
        with self.assertRaises(TransitionError):
            self.issue()
        with self.assertRaises(TransitionError):
            self.core.jobs.retry(self.owner,self.ref)

    def test_concurrent_exact_commit_single_receipt(self):
        with ThreadPoolExecutor(max_workers=2) as pool:
            a,b=pool.map(lambda _: self.commit(),range(2))
        self.assertEqual(a,b)
        with sqlite3.connect(self.config.sqlite_path) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM companion_deliveries WHERE receipt IS NOT NULL").fetchone(),(1,))

    def test_schema_opt_in_and_preserve_existing_account(self):
        config=replace(self.config,sqlite_path=self.root/"legacy.db")
        old=build_core(config)
        owner=old.projects.provision_account().id
        project=old.projects.create_project(owner,"legacy")
        self.assertIsNone(old.companion)
        with sqlite3.connect(config.sqlite_path) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(),(5,))
        new=build_core(config,enable_companion=True)
        self.assertEqual(new.projects.get_project(owner,project.id),project)
        with sqlite3.connect(config.sqlite_path) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(),(6,))
        with self.assertRaises(StorageError):
            build_core(config)

    def test_pre_io_authorization_and_retired_grants(self):
        def check(token, now=11, fingerprint=None):
            return self.core.companion.authorize_execution(self.owner,self.ref,self.device,
                self.origin,self.env,token,fingerprint or envelope_digest(self.envelope),now=now)
        self.assertEqual(check(self.token),self.envelope)
        with self.assertRaises(TransitionError):
            check(self.token,now=110)
        with self.assertRaises(TransitionError):
            check(self.token,fingerprint="a"*64)
        fresh,envelope=self.issue(now=200)
        self.assertEqual(envelope,self.envelope)
        with self.assertRaises(TransitionError):
            check(self.token)
        self.assertEqual(check(fresh,now=201),self.envelope)
        self.commit(grant=fresh,now=201)
        with self.assertRaises(TransitionError):
            check(fresh,now=202)
        self.assertEqual(self.read(self.receipt_token(now=202),now=203)["receipt_id"],self.ref.id)

    def test_interrupt_before_recovery_fences_grant(self):
        self.core.jobs.recover(self.ref)
        with self.assertRaises(TransitionError):
            self.commit()
        with self.assertRaises(TransitionError):
            self.issue()

    def test_delivery_bound_and_no_reissue_terminal(self):
        with self.assertRaises(TransitionError):
            self.core.companion.issue_execution(self.owner,self.ref,self.device,self.origin,self.env,"another",now=10)
        with self.assertRaises(TransitionError):
            self.core.companion.issue_execution(self.owner,self.ref,str(uuid4()),self.origin,self.env,self.req,now=10)
        with self.assertRaises(InvalidValue):
            self.issue(ttl=301)
