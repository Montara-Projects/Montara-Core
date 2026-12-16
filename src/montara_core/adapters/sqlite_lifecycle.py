"""H3.6 extension of the existing Core authority, metadata only."""
from dataclasses import asdict
import time
import json
from uuid import uuid4

from montara_core.adapters.sqlite_db import SQLiteDatabase
from montara_core.domain.channel import ChannelDenied, ChannelReplay, MAX_NONCES, NONCE_WINDOW, fingerprint
from montara_core.domain.jobs import AttemptRef, TransitionError, JobState
from montara_core.adapters.sqlite_jobs import SQLiteJobStore
from montara_core.domain.projects import InvalidValue, validate_id
from montara_core.domain.pilot import MAX_FILE_BYTES, MAX_INPUT_BYTES, validate_pilot_recipe
from montara_core.domain.execution import Shot, FrameShot
from montara_core.domain.mix import MIX_CAPABILITY, is_mix, SONG_MAX_WAV_BYTES
from montara_core.domain.companion import FRAME_CAPABILITY, SONG_CAPABILITY
from montara_core.application.media import MediaService
from montara_core.application.companion import CompanionService

MAX_ORIGINALS = 3


class SQLiteLifecycleStore(SQLiteDatabase):
    @staticmethod
    def _check_lifecycle_clock(db):
        now=int(time.time())
        if now<db.execute("SELECT high_water FROM lifecycle_clock WHERE singleton=1").fetchone()[0]:
            raise ChannelDenied("clock regression")
        return now

    @staticmethod
    def _advance_lifecycle_clock(db):
        now=SQLiteLifecycleStore._check_lifecycle_clock(db)
        db.execute("UPDATE lifecycle_clock SET high_water=? WHERE singleton=1",(now,))
        return now

    def consume_lifecycle_nonce(self,cert,nonce,issued_at):
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            now=self._advance_lifecycle_clock(db)
            peer=self._peer(db,cert)
            if type(issued_at) is not int or not now-NONCE_WINDOW<=issued_at<=now+5:
                raise ChannelReplay("message outside replay window")
            db.execute("DELETE FROM lifecycle_nonces WHERE issued_at<?",(now-NONCE_WINDOW,))
            if (db.execute("SELECT 1 FROM channel_nonces WHERE fingerprint=? AND nonce=?",(cert,nonce)).fetchone()
                or db.execute("SELECT 1 FROM lifecycle_nonces WHERE fingerprint=? AND nonce=?",(cert,nonce)).fetchone()):
                raise ChannelReplay("nonce consumed")
            if db.execute("SELECT count(*) FROM lifecycle_nonces WHERE fingerprint=?",(cert,)).fetchone()[0]>=MAX_NONCES:
                raise ChannelReplay("window capacity")
            db.execute("INSERT INTO lifecycle_nonces VALUES (?,?,?)",(cert,nonce,issued_at))
            return peer

    def _lifecycle_peer(self,db,peer):
        if not self._lifecycle_enabled or self._peer(db,peer.fingerprint)!=peer:
            raise ChannelDenied("peer denied")

    def register_lifecycle_original(self,peer,body):
        validate_id(body["selection_id"])
        digest=fingerprint(body["sha256"])
        size=body["size_bytes"]
        kind=body["kind"]
        budget=self.song_budget(peer.actor,peer.project,peer.device_id) if SONG_CAPABILITY in peer.capabilities else None
        max_file=MAX_FILE_BYTES if budget is None else min(budget,SONG_MAX_WAV_BYTES) if kind=="audio" else budget
        if (kind not in ("video","audio") or body["role"]!="original" or body["consent"] is not True
            or type(size) is not int or not 0<size<=max_file):
            raise InvalidValue("invalid original declaration")
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            self._lifecycle_peer(db,peer)
            row=db.execute("SELECT l.location_id,r.id,r.revision,r.sha256,r.size_bytes,a.kind "
                "FROM lifecycle_originals l JOIN representations r ON r.id=l.representation_id "
                "JOIN assets a ON a.id=r.asset_id WHERE l.device_id=? AND l.selection_id=? AND a.project_id=?",
                (peer.device_id,body["selection_id"],peer.project)).fetchone()
            if row:
                if row[3:]!=(digest,size,kind):
                    raise TransitionError("selection conflict")
            else:
                count,total=db.execute("SELECT count(*),coalesce(sum(r.size_bytes),0) FROM lifecycle_originals l "
                    "JOIN representations r ON r.id=l.representation_id WHERE l.device_id=?",(peer.device_id,)).fetchone()
                maximum=(4 if getattr(self,"_mix_enabled",False) and MIX_CAPABILITY in peer.capabilities else MAX_ORIGINALS)
                quota=MAX_INPUT_BYTES
                if budget is not None:
                    maximum=8
                    quota=self.song_quota(peer.actor,peer.project,peer.device_id)
                if count>=maximum or total+size>quota:
                    raise TransitionError("original declaration capacity")
                asset,rep,loc=(str(uuid4()) for _ in range(3))
                db.execute("INSERT INTO assets VALUES (?,?,?)",(asset,peer.project,kind))
                db.execute("INSERT INTO representations VALUES (?,?,?,?,?)",(rep,asset,1,digest,size))
                db.execute("INSERT INTO lifecycle_originals VALUES (?,?,?,?)",(loc,rep,peer.device_id,body["selection_id"]))
                row=(loc,rep,1,digest,size,kind)
            return dict(zip(("location_id","representation_id","revision","sha256","size_bytes","kind"),row),role="original")

    @staticmethod
    def _validate_local_sources(db,ref,device):
        if db.execute("SELECT 1 FROM tasks t JOIN recipe_inputs i ON i.recipe_id=t.recipe_id "
                      "JOIN lifecycle_originals l ON l.representation_id=i.representation_id "
                      "WHERE t.id=? AND l.device_id<>?",(ref.task_id,device)).fetchone():
            raise ChannelDenied("source device mismatch")

    def _assignment_status(self,db,peer,ref):
        row=db.execute("SELECT x.request_id,a.state,j.generation,j.state FROM channel_assignments x "
            "JOIN attempts a ON a.id=x.attempt_id JOIN jobs j ON j.id=a.job_id "
            "JOIN projects p ON p.id=j.project_id JOIN companion_tasks c ON c.task_id=a.task_id "
            "WHERE x.device_id=? AND a.id=? AND a.job_id=? AND a.task_id=? AND a.generation=? "
            "AND p.owner_id=? AND p.id=?",(peer.device_id,ref.id,ref.job_id,ref.task_id,ref.generation,peer.actor,peer.project)).fetchone()
        if not row:
            raise ChannelDenied("assignment denied")
        request,state,generation,job_state=row
        if getattr(self,"_mix_enabled",False):
            kind=db.execute("SELECT kind FROM tasks WHERE id=?",(ref.task_id,)).fetchone()
            snap=db.execute("SELECT document FROM export_snapshots WHERE task_id=?",(ref.task_id,)).fetchone()
            if (kind==("mix",) or (snap and json.loads(snap[0]).get("schema")==2)) and MIX_CAPABILITY not in peer.capabilities:
                raise ChannelDenied("MIX capability required")
            if snap and json.loads(snap[0]).get("schema")==2 and FRAME_CAPABILITY not in peer.capabilities:
                raise ChannelDenied("frame capability required")
        if generation!=ref.generation:
            state="superseded"
        elif state=="running" and job_state!="running":
            raise TransitionError("inconsistent attempt")
        envelope=None
        if state=="running":
            job,document=self._local_authority(db,peer.actor,ref,peer,(peer.device_id,peer.origin,peer.environment))
            self._validate_local_sources(db,ref,peer.device_id)
            scope=self._scope(peer.actor,ref,peer.device_id,peer.origin,peer.environment,peer.project,operation='mix' if is_mix(document) else 'export')
            envelope=self._seal_delivery(db,job,document,ref,scope,request,self._delivery(db,ref))
        return {"ref":asdict(ref),"request_id":request,"state":state,"envelope":envelope}

    def discover_lifecycle(self,peer):
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            self._lifecycle_peer(db,peer)
            rows=db.execute("SELECT a.job_id,a.id,a.generation,a.task_id FROM channel_assignments x "
                "JOIN attempts a ON a.id=x.attempt_id JOIN jobs j ON j.id=a.job_id "
                "JOIN projects p ON p.id=j.project_id WHERE x.device_id=? AND p.owner_id=? AND p.id=? "
                "AND a.state='running' AND j.state='running' AND j.generation=a.generation LIMIT 2",
                (peer.device_id,peer.actor,peer.project)).fetchall()
            if len(rows)>1:
                raise TransitionError("multiple active assignments")
            return {"assignments":[self._assignment_status(db,peer,AttemptRef(*row)) for row in rows]}

    def status_lifecycle(self,peer,ref):
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            self._lifecycle_peer(db,peer)
            return self._assignment_status(db,peer,ref)

    def lifecycle_owner_request(self,actor,operation,body):
        fields={"save-recipe":{"project_id","expected_revision","master","shots","consent"},
                "save-frame-recipe":{"project_id","expected_revision","master","shots","consent"},
                "create-job":{"project_id","key","recipe_id","consent"},
                "claim":{"job_id","consent"}}
        if set(body)!=fields[operation] or body["consent"] is not True:
            raise InvalidValue("explicit owner action required")
        if operation in ("save-recipe","save-frame-recipe"):
            if not isinstance(body["shots"],list) or not 1<=len(body["shots"])<=(1000 if operation=="save-frame-recipe" else 30):
                raise InvalidValue("invalid shots")
            frame = operation == "save-frame-recipe"
            if frame and not getattr(self, "_frame_enabled", False):
                raise InvalidValue("frame recipes disabled")
            shot_cls = FrameShot if frame else Shot
            shots=tuple(shot_cls(**s) for s in body["shots"])
            if frame:
                # Validate types/continuity before pilot arithmetic.
                from montara_core.domain.media import validate_frame_recipe
                from montara_core.domain.execution import OutputProfile
                validate_frame_recipe(body["master"], shots, OutputProfile())
            if not frame:
                validate_pilot_recipe(shots)
            return asdict(MediaService(self).save_recipe(actor,body["project_id"],body["expected_revision"],body["master"],shots))
        if operation=="create-job":
            return asdict(CompanionService(self).create_job(actor,body["project_id"],body["key"],body["recipe_id"]))
        validate_id(body["job_id"])
        ref=CompanionService(self).claim(actor,body["job_id"])
        if ref is None:
            # An ACK lost after claim is not permission to start a new attempt.
            with self._connection() as db:
                db.execute("BEGIN")
                job=SQLiteJobStore._read(db,body["job_id"],actor)
                if job.state==JobState.RUNNING and db.execute(
                    "SELECT 1 FROM companion_tasks WHERE task_id=?",(job.task_id,)).fetchone():
                    ref=AttemptRef(job.id,job.attempt_id,job.generation,job.task_id)
                    if SQLiteJobStore._exact_attempt(db,job,ref)!="running":
                        raise TransitionError("inconsistent attempt")
        return asdict(ref) if ref is not None else None
