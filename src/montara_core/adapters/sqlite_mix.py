"""MIX revisions and derived local master: same Core Job/Task/Attempt and grant ledger."""
from dataclasses import asdict
import json
from uuid import uuid4

from montara_core.adapters.sqlite_db import SQLiteDatabase
from montara_core.adapters.sqlite_jobs import SQLiteJobStore
from montara_core.adapters.sqlite_media import SQLiteMediaStore
from montara_core.adapters.sqlite_publication import SQLitePublicationStore
from montara_core.domain.mix import (MIX_CAPABILITY, MAX_MIX_REVISIONS, controls, window, make_plan,
    validate_plan, validate_master, fields, need, SONG_PROFILE, MIX_PROFILE, mix_max_bytes, is_mix)
from montara_core.domain.execution import canonical_json, snapshot_digest, shot_schema
from montara_core.domain.channel import ChannelDenied, MAX_BODY
from montara_core.domain.companion import SONG_CAPABILITY, SONG_FRAME_PROFILE, SONG_MAX_CANDIDATE_BYTES, FRAME_CAPABILITY, PROTOCOL
from montara_core.domain.jobs import JobState, TransitionError, validate_key
from montara_core.domain.projects import validate_id, InvalidValue
from montara_core.domain.media import MediaNotFound
from montara_core.domain.pilot import validate_pilot_snapshot
from montara_core.application.ports import StorageError


class SQLiteMixStore(SQLiteDatabase):
    def _mix_gate(self):
        if not getattr(self,"_mix_enabled",False):
            raise ChannelDenied("MIX disabled")

    @staticmethod
    def _mix_row(db, actor, project, revision):
        sql=("SELECT m.id,m.project_id,m.revision,m.parent_id,m.device_id,m.plan,m.plan_sha256 "
             "FROM mix_revisions m JOIN projects p ON p.id=m.project_id "
             "WHERE m.project_id=? AND p.owner_id=?")
        if revision is None:
            return db.execute(sql+" ORDER BY m.revision DESC LIMIT 1",(project,actor)).fetchone()
        row=db.execute(sql+" AND m.id=?",(project,actor,revision)).fetchone()
        if row is None:
            raise MediaNotFound("mix revision not found")
        return row

    @staticmethod
    def _plan(row):
        plan=json.loads(row[5])
        validate_plan(plan,row[6])
        if plan["mix_revision_id"]!=row[0]:
            raise StorageError("MIX plan identity mismatch")
        return plan

    @staticmethod
    def _original_track(db,actor,project,device,rep):
        row=db.execute("SELECT r.sha256,r.size_bytes,r.revision,l.location_id FROM representations r "
            "JOIN assets a ON a.id=r.asset_id JOIN projects p ON p.id=a.project_id "
            "JOIN lifecycle_originals l ON l.representation_id=r.id "
            "WHERE r.id=? AND p.id=? AND p.owner_id=? AND a.kind='audio' AND l.device_id=? "
            "AND NOT EXISTS(SELECT 1 FROM representations newer WHERE newer.asset_id=r.asset_id AND newer.revision>r.revision)",
            (rep,project,actor,device)).fetchone()
        if row is None:
            raise ChannelDenied("MIX source not authorized")
        return row

    def _mix_inputs(self,db,actor,project,device,plan):
        for track in plan["tracks"]:
            row=self._original_track(db,actor,project,device,track["representation_id"])
            if row[:2]!=(track["sha256"],track["size_bytes"]):
                raise StorageError("MIX source changed")

    def _mix_view(self,db,row):
        if row is None:
            return None
        record=self._derived_record(db,revision=row[0])
        return dict(zip(("id","project_id","revision","parent_id","device_id"),row[:5]),
            plan=self._plan(row),mix_plan_sha256=row[6],binding=None if record is None else record["binding"])

    def mix_owner_request(self,actor,operation,body):
        self._mix_gate()
        keys={
            "save-mix-recipe":{"project_id","expected_revision","device_id","song_start_sample","sample_count","tracks","consent"},
            "get-mix-recipe":{"project_id","mix_revision_id","consent"},
            "create-mix-job":{"project_id","key","mix_revision_id","consent"}}
        fields(body,keys[operation])
        need(body["consent"] is True)
        project=body["project_id"]
        validate_id(project)
        if operation=="save-mix-recipe":
            expected=body["expected_revision"]
            if expected is not None:
                validate_id(expected)
            device=body["device_id"]
            validate_id(device)
            budget=self.song_budget(actor,project,device)
            profile=SONG_PROFILE if budget is not None else MIX_PROFILE
            window(body["song_start_sample"],body["sample_count"],profile=profile)
            need(type(body["tracks"]) is list and len(body["tracks"])==2)
            tracks=[controls(t,profile=profile) for t in body["tracks"]]
            with self._connection() as db:
                db.execute("BEGIN IMMEDIATE")
                SQLiteMediaStore._owner(db,actor,project)
                if self._device(db,actor,device)!=project:
                    raise ChannelDenied("MIX device denied")
                latest=self._mix_row(db,actor,project,None)
                if expected!=(latest[0] if latest else None):
                    raise TransitionError("obsolete MIX revision")
                if profile==MIX_PROFILE and latest and latest[2]>=MAX_MIX_REVISIONS:
                    raise TransitionError("MIX revision limit")
                if db.execute("SELECT 1 FROM jobs WHERE project_id=? AND state IN ('queued','running')",(project,)).fetchone():
                    raise TransitionError("project has active work")
                for t in tracks:
                    h,n,_,_=self._original_track(db,actor,project,device,t["representation_id"])
                    t.update(sha256=h,size_bytes=n)
                identity=str(uuid4())
                plan=make_plan(identity,body["song_start_sample"],body["sample_count"],tracks,profile=profile)
                if budget is not None and sum(t["size_bytes"] for t in plan["tracks"])>budget:
                    raise InvalidValue("full-song originals exceed budget")
                row=(identity,project,latest[2]+1 if latest else 1,expected,device,canonical_json(plan),snapshot_digest(plan))
                db.execute("INSERT INTO mix_revisions VALUES (?,?,?,?,?,?,?)",row)
                return self._mix_view(db,row)
        revision=body["mix_revision_id"]
        if revision is not None:
            validate_id(revision)
        if operation=="get-mix-recipe":
            with self._connection() as db:
                db.execute("BEGIN")
                SQLiteMediaStore._owner(db,actor,project)
                return self._mix_view(db,self._mix_row(db,actor,project,revision))
        validate_id(revision)
        key=body["key"]
        validate_key(key)
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            SQLiteMediaStore._owner(db,actor,project)
            prior=db.execute("SELECT j.id,m.mix_revision_id FROM jobs j JOIN tasks t ON t.job_id=j.id "
                "LEFT JOIN mix_tasks m ON m.task_id=t.id WHERE j.project_id=? AND j.request_key=?",(project,key)).fetchone()
            if prior:
                if prior[1]!=revision:
                    raise TransitionError("request key conflict")
                return asdict(SQLiteJobStore._read(db,prior[0],actor))
            row=self._mix_row(db,actor,project,revision)
            if self._mix_row(db,actor,project,None)[0]!=revision:
                raise TransitionError("obsolete MIX revision")
            if self._device(db,actor,row[4])!=project:
                raise ChannelDenied("MIX device denied")
            self._require_mix_ready(db,row[4])
            plan=self._plan(row)
            if plan["profile"]==SONG_PROFILE:
                self._require_song_ready(db,row[4])
                self._song_document_budget(db,actor,project,row[4],plan)
            self._mix_inputs(db,actor,project,row[4],plan)
            if db.execute("SELECT 1 FROM mix_tasks WHERE mix_revision_id=?",(revision,)).fetchone():
                raise TransitionError("MIX revision already assigned to a job")
            if db.execute("SELECT 1 FROM jobs WHERE project_id=? AND state IN ('queued','running')",(project,)).fetchone():
                raise TransitionError("project has active work")
            job,task=str(uuid4()),str(uuid4())
            db.execute("INSERT INTO jobs(id,project_id,request_key,state,generation) VALUES (?,?,?,'queued',0)",(job,project,key))
            db.execute("INSERT INTO tasks(id,job_id,kind,recipe_id,state) VALUES (?,?,'mix',NULL,'queued')",(task,job))
            db.execute("INSERT INTO companion_tasks VALUES (?)",(task,))
            db.execute("INSERT INTO mix_tasks(task_id,mix_revision_id) VALUES (?,?)",(task,revision))
            return asdict(SQLiteJobStore._read(db,job,actor))

    def _task_authority(self,db,actor,ref):
        kind=db.execute("SELECT kind FROM tasks WHERE id=?",(ref.task_id,)).fetchone()
        if kind!=("mix",):
            return SQLitePublicationStore._export_authority(db,actor,ref)
        self._mix_gate()
        job=SQLiteJobStore._read(db,ref.job_id,actor)
        state=SQLiteJobStore._exact_attempt(db,job,ref)
        if (job.state,state) not in ((JobState.RUNNING,"running"),(JobState.SUCCEEDED,"succeeded")):
            raise TransitionError("MIX attempt not authorized")
        match=db.execute("SELECT mix_revision_id FROM mix_tasks WHERE task_id=?",(ref.task_id,)).fetchone()
        if match is None:
            raise StorageError("MIX task missing revision")
        row=self._mix_row(db,actor,job.project_id,match[0])
        plan=self._plan(row)
        self._mix_inputs(db,actor,job.project_id,row[4],plan)
        return job,plan

    @staticmethod
    def _derived_record(db,*,revision=None,representation=None):
        # Independent authoritative binding is reconstructed only from the
        # committed, exact Job/Task/Attempt receipt and immutable plan.
        if (revision is None)==(representation is None):
            raise StorageError("exact MIX identity required")
        sql=("SELECT m.id,m.project_id,m.device_id,m.plan,m.plan_sha256,t.representation_id,t.manifest_json,"
             "r.sha256,r.size_bytes,r.revision,d.receipt,d.location_id,j.id,j.generation,a.id,t.task_id,d.envelope,d.request_id,x.request_id,p.owner_id,dev.origin,dev.environment,j.request_key "
             "FROM mix_revisions m JOIN mix_tasks t ON t.mix_revision_id=m.id "
             "JOIN representations r ON r.id=t.representation_id JOIN assets asset ON asset.id=r.asset_id AND asset.project_id=m.project_id AND asset.kind='audio' "
             "JOIN tasks task ON task.id=t.task_id AND task.kind='mix' AND task.state='succeeded' "
             "JOIN jobs j ON j.id=task.job_id AND j.project_id=m.project_id AND j.state='succeeded' "
             "JOIN attempts a ON a.id=j.result AND a.job_id=j.id AND a.task_id=task.id AND a.generation=j.generation AND a.state='succeeded' "
             "JOIN companion_deliveries d ON d.attempt_id=a.id JOIN channel_assignments x ON x.attempt_id=a.id AND x.device_id=m.device_id "
             "JOIN projects p ON p.id=m.project_id JOIN channel_devices dev ON dev.id=m.device_id AND dev.owner_id=p.owner_id AND dev.project_id=p.id "
             "WHERE d.receipt IS NOT NULL AND ")
        row=db.execute(sql+("m.id=?" if revision is not None else "t.representation_id=?"),
                       (revision if revision is not None else representation,)).fetchone()
        if row is None:
            # Partial rows must not become an alternative original path.
            if representation is not None and db.execute("SELECT 1 FROM mix_tasks WHERE representation_id=?",(representation,)).fetchone():
                raise StorageError("incomplete derived MIX authority")
            if revision is not None and db.execute("SELECT 1 FROM mix_tasks WHERE mix_revision_id=? AND representation_id IS NOT NULL",(revision,)).fetchone():
                raise StorageError("incomplete derived MIX authority")
            return None
        plan,manifest,receipt=json.loads(row[3]),json.loads(row[6]),json.loads(row[10])
        master=validate_master(manifest,plan,row[4])
        binding={"representation_id":row[5],"mix_revision_id":row[0],"mix_plan_sha256":row[4],"sha256":row[7],"size_bytes":row[8]}
        if (plan["mix_revision_id"]!=row[0] or row[9]!=1 or (master["sha256"],master["size_bytes"])!=row[7:9]
            or receipt.get("binding")!=binding or receipt.get("location")!={"kind":"local","id":row[11],"device":row[2]}
            or (receipt.get("job_id"),receipt.get("generation"),receipt.get("attempt_id"),receipt.get("task_id"))!=row[12:16]
            or receipt.get("mix_revision_id")!=row[0] or receipt.get("mix_plan_sha256")!=row[4]):
            raise StorageError("inconsistent derived MIX binding")
        envelope=json.loads(row[16])
        expected_scope={"owner":row[19],"project":row[1],"device":row[2],"origin":row[20],"environment":row[21],
            "job":row[12],"task":row[15],"attempt":row[14],"generation":row[13],"operation":"mix"}
        if (row[17]!=row[18] or row[17]!=row[22] or envelope.get("scope")!=expected_scope
            or envelope.get("snapshot")!=plan or envelope.get("snapshot_sha256")!=row[4]
            or envelope.get("request_id")!=row[17] or envelope.get("capability")!=MIX_CAPABILITY
            or envelope.get("profile")!=plan["profile"] or envelope.get("max_candidate_bytes")!=mix_max_bytes(plan["profile"])):
            raise StorageError("inconsistent MIX delivery")
        expected={"schema":1,"receipt_id":row[14],"job_id":row[12],"task_id":row[15],"attempt_id":row[14],
            "generation":row[13],"request_id":row[17],"mix_revision_id":row[0],"mix_plan_sha256":row[4],
            "envelope_sha256":snapshot_digest(envelope),"binding":binding,"location":{"kind":"local","id":row[11],"device":row[2]},
            "availability":"unverified_local"}
        if canonical_json(expected)!=row[10]:
            raise StorageError("inconsistent MIX receipt")
        return {"project":row[1],"device":row[2],"binding":binding,"manifest":manifest,"location_id":row[11]}

    def _validate_mix_master(self,db,actor,project,master,shots,*,current):
        record=self._derived_record(db,representation=master)
        if record is None or record["project"]!=project:
            raise TransitionError("completed derived MIX master required")
        if self._device(db,actor,record["device"])!=project:
            raise ChannelDenied("derived master device denied")
        if current and self._mix_row(db,actor,project,None)[0]!=record["binding"]["mix_revision_id"]:
            raise TransitionError("MIX revision is not current")
        frames=sum(s.frame_count for s in shots)*1600
        if frames>record["manifest"]["master"]["frames"] or (record["manifest"]["profile"]==SONG_PROFILE and frames!=record["manifest"]["master"]["frames"]):
            raise InvalidValue("derived master coverage missing")
        if current and record["manifest"]["profile"]==SONG_PROFILE and self.song_budget(actor,project,record["device"]) is None:
            raise ChannelDenied("full-song scope denied")
        for camera in {s.representation_id for s in shots}:
            row=db.execute("SELECT l.device_id FROM lifecycle_originals l JOIN representations r ON r.id=l.representation_id "
                           "JOIN assets a ON a.id=r.asset_id WHERE r.id=? AND a.project_id=? AND a.kind='video'",
                           (camera,project)).fetchone()
            if row!=(record["device"],):
                raise ChannelDenied("frame camera device denied")
        return record

    def read_mix_binding(self,peer,revision):
        self._mix_gate()
        validate_id(revision)
        with self._connection() as db:
            db.execute("BEGIN")
            self._lifecycle_peer(db,peer)
            try:
                row=self._mix_row(db,peer.actor,peer.project,revision)
            except MediaNotFound:
                raise ChannelDenied("derived master unavailable") from None
            record=self._derived_record(db,revision=revision)
            if row[4]!=peer.device_id or record is None or record["device"]!=peer.device_id:
                raise ChannelDenied("derived master unavailable")
            if record["manifest"]["profile"]==SONG_PROFILE and (SONG_CAPABILITY not in peer.capabilities or self.song_budget(peer.actor,peer.project,peer.device_id) is None):
                raise ChannelDenied("full-song capability required")
            return {"scope":peer.scope(),"binding":record["binding"],"manifest":record["manifest"]}

    def read_preview(self,peer,revision):
        self._mix_gate()
        validate_id(revision)
        with self._connection() as db:
            db.execute("BEGIN")
            self._lifecycle_peer(db,peer)
            row=db.execute("SELECT * FROM recipe_revisions WHERE id=? AND project_id=?",(revision,peer.project)).fetchone()
            if row is None:
                raise ChannelDenied("preview revision denied")
            recipe=SQLiteMediaStore._recipe(row)
            if shot_schema(recipe.shots)!=2:
                raise ChannelDenied("frame preview required")
            self._validate_mix_master(db,peer.actor,peer.project,recipe.master_representation_id,recipe.shots,current=False)
            doc=SQLiteMediaStore._snapshot_document(db,recipe)
            budget=self._song_document_budget(db,peer.actor,peer.project,peer.device_id,doc)
            if budget is not None and SONG_CAPABILITY not in peer.capabilities:
                raise ChannelDenied("full-song capability required")
            validate_pilot_snapshot(doc,song_budget=budget)
            sources=self._sources(db,recipe,doc,peer.device_id)
            return {"scope":peer.scope(),"snapshot":doc,"snapshot_sha256":snapshot_digest(doc),"sources":sources}

    def _commit_mix(self,db,job,plan,ref,row,envelope,manifest,location_id,device):
        digest=snapshot_digest(plan)
        master=validate_master(manifest,plan,digest)
        match=db.execute("SELECT representation_id,manifest_json FROM mix_tasks WHERE task_id=? AND mix_revision_id=?",
                         (ref.task_id,plan["mix_revision_id"])).fetchone()
        if match is None:
            raise StorageError("MIX task missing")
        if row[2] is not None:
            record=self._derived_record(db,revision=plan["mix_revision_id"])
            receipt=json.loads(row[2])
            if (job.state!=JobState.SUCCEEDED or job.result!=ref.id or record is None or
                match[1]!=canonical_json(manifest) or row[3]!=location_id or record["device"]!=device or
                receipt["envelope_sha256"]!=snapshot_digest(envelope)):
                raise TransitionError("conflicting MIX replay")
            return receipt
        if job.state!=JobState.RUNNING or match!=(None,None):
            raise TransitionError("MIX attempt no longer active")
        if db.execute("SELECT 1 FROM companion_deliveries WHERE location_id=?",(location_id,)).fetchone() or db.execute(
            "SELECT 1 FROM lifecycle_originals WHERE location_id=?",(location_id,)).fetchone() or db.execute(
            "SELECT 1 FROM media_locations WHERE id=?",(location_id,)).fetchone():
            raise TransitionError("location already used")
        asset,rep=str(uuid4()),str(uuid4())
        db.execute("INSERT INTO assets VALUES (?,?,?)",(asset,job.project_id,"audio"))
        db.execute("INSERT INTO representations VALUES (?,?,?,?,?)",(rep,asset,1,master["sha256"],master["size_bytes"]))
        binding={"representation_id":rep,"mix_revision_id":plan["mix_revision_id"],"mix_plan_sha256":digest,
                 "sha256":master["sha256"],"size_bytes":master["size_bytes"]}
        receipt={"schema":1,"receipt_id":ref.id,"job_id":ref.job_id,"task_id":ref.task_id,"attempt_id":ref.id,
                 "generation":ref.generation,"request_id":row[0],"mix_revision_id":plan["mix_revision_id"],
                 "mix_plan_sha256":digest,"envelope_sha256":snapshot_digest(envelope),"binding":binding,
                 "location":{"kind":"local","id":location_id,"device":device},"availability":"unverified_local"}
        db.execute("UPDATE mix_tasks SET representation_id=?,manifest_json=? WHERE task_id=?",(rep,canonical_json(manifest),ref.task_id))
        db.execute("UPDATE companion_deliveries SET receipt=?,location_id=? WHERE attempt_id=?",(canonical_json(receipt),location_id,ref.id))
        SQLitePublicationStore._commit_export(db,ref)
        return receipt

    def _song_document_budget(self, db, actor, project, device, document):
        """Profile from immutable MIX plan or the verified derived master."""
        if is_mix(document):
            plan=document
        elif document.get("schema")==2 and getattr(self,"_mix_enabled",False):
            record=self._derived_record(db,representation=document["master_representation_id"])
            if record is None or record["manifest"]["profile"]!=SONG_PROFILE:
                return None
            if (record["project"],record["device"])!=(project,device):
                raise ChannelDenied("full-song master scope denied")
            plan=self._plan(self._mix_row(db,actor,project,record["binding"]["mix_revision_id"]))
        else:
            return None
        if plan["profile"]!=SONG_PROFILE:
            return None
        budget=self.song_budget(actor,project,device)
        if budget is None:
            raise ChannelDenied("full-song scope denied")
        sizes={t["representation_id"]:t["size_bytes"] for t in plan["tracks"]}
        if not is_mix(document):
            sizes.update({i["representation_id"]:i["size_bytes"] for i in document["inputs"]
                          if i["representation_id"]!=document["master_representation_id"]})
        if sum(sizes.values())>budget:
            raise InvalidValue("full-song originals exceed budget")
        return budget

    def _song_frame_bound(self, db, actor, recipe, document, device):
        """Bound preview/delivery encodings before committing a recipe/job.

        UUID lengths and registry binding are fixed. Use worst-case generation
        and escaped request-key length. Local RPC checks its own encoding.
        """
        budget=self._song_document_budget(db,actor,recipe.project_id,device,document)
        if budget is None:
            return
        validate_pilot_snapshot(document,song_budget=budget)
        origin,environment=db.execute("SELECT origin,environment FROM channel_devices WHERE id=?",(device,)).fetchone()
        sources=self._sources(db,recipe,document,device)
        identity="ffffffff-ffff-4fff-bfff-ffffffffffff"
        ref={"job_id":identity,"task_id":identity,"id":identity,"generation":2**63-1}
        scope={"owner":actor,"project":recipe.project_id,"device":device,"origin":origin,"environment":environment}
        preview={"scope":scope,"snapshot":document,"snapshot_sha256":snapshot_digest(document),"sources":sources}
        request="\U0010ffff"*120
        envelope={"schema":1,"protocol":PROTOCOL,"capability":FRAME_CAPABILITY,"profile":SONG_FRAME_PROFILE,
                  "scope":{**scope,"job":identity,"task":identity,"attempt":identity,"generation":ref["generation"],"operation":"export"},
                  "request_id":request,"snapshot":document,"snapshot_sha256":snapshot_digest(document),
                  "sources":sources,"max_candidate_bytes":SONG_MAX_CANDIDATE_BYTES}
        status={"assignments":[{"ref":ref,"request_id":request,"state":"running","envelope":envelope}]}
        grant={"grant":"a"*43,"envelope":envelope}
        for payload in (preview,status,grant):
            if len(json.dumps(payload,ensure_ascii=True,separators=(",",":"),allow_nan=False).encode("ascii"))>MAX_BODY:
                raise InvalidValue("full-song message exceeds channel budget")
