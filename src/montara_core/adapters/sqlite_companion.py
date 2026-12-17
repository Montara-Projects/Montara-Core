"""Persistent local result authority in the same Core SQLite transaction.

The caller is an explicitly trusted in-process fixture adapter. No remote
manifest is trusted, no paths or media bytes enter this boundary.
"""
import hashlib
import json
import secrets
import time
from montara_core.adapters.sqlite_db import SQLiteDatabase
from montara_core.adapters.sqlite_jobs import SQLiteJobStore
from montara_core.adapters.sqlite_publication import SQLitePublicationStore
from montara_core.application.ports import StorageError
from montara_core.domain.companion import PROTOCOL, CAPABILITY, PROFILE, FRAME_CAPABILITY, FRAME_PROFILE, MAX_CANDIDATE_BYTES, envelope_digest, SONG_CAPABILITY, SONG_FRAME_PROFILE, SONG_MAX_CANDIDATE_BYTES
from montara_core.domain.execution import canonical_json, snapshot_digest, stage_semantics
from montara_core.domain.channel import ChannelDenied
from montara_core.domain.jobs import JobState, TransitionError
from montara_core.domain.pilot import validate_pilot_snapshot
from montara_core.domain.mix import MIX_CAPABILITY, MIX_PROFILE, MAX_MIX_BYTES, is_mix, mix_max_bytes


class SQLiteCompanionStore(SQLiteDatabase):
    def claim_companion(self, actor, job_id):
        with self._connection() as db:
            job = SQLiteJobStore._read(db, job_id, actor)
            if not db.execute("SELECT 1 FROM companion_tasks WHERE task_id=?", (job.task_id,)).fetchone():
                raise TransitionError("not a companion task")
            row = db.execute("SELECT document FROM export_snapshots WHERE task_id=?", (job.task_id,)).fetchone()
            if row is not None and json.loads(row[0]).get("schema") == 2 and not getattr(self, "_frame_enabled", False):
                raise TransitionError("frame execution disabled")
        return self._claim(companion_job=(actor, job_id))

    @staticmethod
    def _scope(actor, ref, device_id, origin, environment, project, operation="export"):
        return {"owner": actor, "device": device_id, "origin": origin, "environment": environment,
                "project": project, "job": ref.job_id, "task": ref.task_id,
                "attempt": ref.id, "generation": ref.generation, "operation": operation}

    def _local_authority(self, db, actor, ref, peer=None, binding=None):
        if not self._companion_enabled:
            raise TransitionError("companion disabled")
        job, document = self._task_authority(db,actor,ref) if getattr(self,"_mix_enabled",False) else SQLitePublicationStore._export_authority(db, actor, ref)
        if not db.execute("SELECT 1 FROM companion_tasks WHERE task_id=?", (ref.task_id,)).fetchone():
            raise TransitionError("not a companion task")
        if self._channel_enabled:
            self.check_channel_peer(db, peer, actor, ref, job.project_id, binding)
        if is_mix(document) or (getattr(self,"_mix_enabled",False) and document.get("schema")==2):
            if not (peer is not None and MIX_CAPABILITY in peer.capabilities):
                raise ChannelDenied("MIX capability required")
            if is_mix(document) and db.execute("SELECT device_id FROM mix_revisions WHERE id=?",(document["mix_revision_id"],)).fetchone()!=(peer.device_id,):
                raise ChannelDenied("MIX peer denied")
        if document.get("schema") == 2:
            if not (getattr(self, "_frame_enabled", False) and self._channel_enabled
                    and peer is not None and FRAME_CAPABILITY in peer.capabilities):
                raise ChannelDenied("frame capability required for this request")
        if getattr(self,"_mix_enabled",False) and self._song_document_budget(db,actor,job.project_id,peer.device_id if peer else None,document) is not None:
            if peer is None or SONG_CAPABILITY not in peer.capabilities:
                raise ChannelDenied("full-song capability required")
        return job, document

    @staticmethod
    def _delivery(db, ref):
        return db.execute("SELECT request_id,envelope,receipt,location_id FROM companion_deliveries "
                          "WHERE attempt_id=?", (ref.id,)).fetchone()

    @staticmethod
    def _token_hash(token):
        if not isinstance(token, str) or len(token) != 43 or not token.isascii():
            raise TransitionError("grant denied")
        return hashlib.sha256(token.encode("ascii")).hexdigest()

    def _sources(self, db, job, document, device_id):
        result = []
        items=([{k:t[k] for k in ("representation_id","sha256","size_bytes")} for t in document["tracks"]]
               if is_mix(document) else document["inputs"])
        for item in items:
            row = db.execute("SELECT r.revision,r.sha256,r.size_bytes,a.kind FROM representations r "
                "JOIN assets a ON a.id=r.asset_id WHERE r.id=? AND a.project_id=?",
                (item["representation_id"],job.project_id)).fetchone()
            if row is None or row[1:3] != (item["sha256"],item["size_bytes"]):
                raise StorageError("snapshot source mismatch")
            locations = [r[0] for r in db.execute("SELECT id FROM media_locations WHERE representation_id=? "
                         "ORDER BY id",(item["representation_id"],))]
            if self._lifecycle_enabled:
                declared=db.execute("SELECT location_id,device_id FROM lifecycle_originals WHERE representation_id=?",(item["representation_id"],)).fetchone()
                if declared is not None:
                    if declared[1]!=device_id:
                        raise TransitionError("original declared by another device")
                    locations=[declared[0]]
            derived=self._derived_record(db,representation=item["representation_id"]) if getattr(self,"_mix_enabled",False) else None
            if derived is not None:
                if is_mix(document) or document.get("schema")!=2 or item["representation_id"]!=document["master_representation_id"] or derived["device"]!=device_id or derived["project"]!=job.project_id:
                    raise ChannelDenied("derived master source denied")
                if any(derived["binding"][k]!=item[k] for k in item):
                    raise StorageError("derived master source mismatch")
                result.append({**item,"revision":row[0],"kind":row[3],"role":"derived-master",
                    "catalog_location_ids":[derived["location_id"]],"mix_binding":derived["binding"]})
                continue
            if getattr(self,"_mix_enabled",False) and (is_mix(document) or document.get("schema")==2) and (not self._lifecycle_enabled or declared is None or
                    (document.get("schema")==2 and item["representation_id"]==document["master_representation_id"])):
                raise ChannelDenied("device source declaration required")
            if not locations:
                raise StorageError("no authorized catalog location")
            # H2 catalog only registers originals; never accept caller role.
            result.append({**item,"revision":row[0],"kind":row[3],"role":"original",
                           "catalog_location_ids":locations})
        return result

    def _seal_delivery(self,db,job,document,ref,scope,request_id,row):
        schema = document.get("schema")
        budget=self._song_document_budget(db,scope["owner"],job.project_id,scope["device"],document) if getattr(self,"_mix_enabled",False) else None
        maximum=MAX_CANDIDATE_BYTES
        if is_mix(document):
            capability,profile,maximum=MIX_CAPABILITY,document["profile"],mix_max_bytes(document["profile"])
        else:
            validate_pilot_snapshot(document,song_budget=budget)
        if is_mix(document):
            pass
        elif schema == 2:
            if not getattr(self, "_frame_enabled", False) or document["stage_semantics"] != stage_semantics(2):
                raise TransitionError("unsupported frame profile")
            capability, profile = FRAME_CAPABILITY, SONG_FRAME_PROFILE if budget is not None else FRAME_PROFILE
            if budget is not None:
                maximum=SONG_MAX_CANDIDATE_BYTES
        elif schema == 1 and document["stage_semantics"]["id"] == PROFILE:
            capability, profile = CAPABILITY, PROFILE
        else:
            raise TransitionError("unsupported snapshot profile")
        if row is None:
            envelope = {"schema":1,"protocol":PROTOCOL,"capability":capability,"profile":profile,
                        "scope":scope,"request_id":request_id,"snapshot_sha256":snapshot_digest(document),
                        "snapshot":document,"sources":self._sources(db,job,document,scope["device"]),
                        "max_candidate_bytes":maximum}
            if db.execute("SELECT 1 FROM companion_deliveries WHERE request_id=?", (request_id,)).fetchone():
                raise TransitionError("delivery request conflict")
            db.execute("INSERT INTO companion_deliveries(attempt_id,request_id,envelope) VALUES (?,?,?)",
                       (ref.id,request_id,canonical_json(envelope)))
            return envelope
        envelope = json.loads(row[1])
        if (row[0]!=request_id or envelope["scope"]!=scope
                or ((schema == 2 or is_mix(document)) and (envelope["capability"] != capability
                    or envelope["profile"] != profile or envelope["snapshot_sha256"] != snapshot_digest(document)
                    or envelope["snapshot"] != document or envelope["max_candidate_bytes"]!=maximum
                    or (getattr(self,"_mix_enabled",False) and envelope["sources"]!=self._sources(db,job,document,scope["device"]))))):
            raise TransitionError("delivery conflict")
        return envelope

    def issue_companion(self, actor, ref, device_id, origin, environment, request_id, now, ttl, operation, *, peer=None):
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            job, document = self._local_authority(db, actor, ref, peer, (device_id,origin,environment))
            if self._channel_enabled:
                now = int(time.time())
            scope = self._scope(actor, ref, device_id, origin, environment, job.project_id,operation="mix" if is_mix(document) else "export")
            if self._channel_enabled:
                self.check_channel_request(db, ref, request_id)
            row = self._delivery(db, ref)
            if operation == "execute":
                if job.state != JobState.RUNNING:
                    raise TransitionError("execution no longer authorized")
                envelope = self._seal_delivery(db,job,document,ref,scope,request_id,row)
            elif operation == "receipt":
                if job.state != JobState.SUCCEEDED or row is None or row[2] is None:
                    raise TransitionError("receipt not committed")
                envelope = json.loads(row[1])
                if row[0] != request_id or envelope["scope"] != scope:
                    raise TransitionError("delivery conflict")
            else:
                raise TransitionError("invalid operation")
            token = secrets.token_urlsafe(32)
            # Retire previous grants of this operation on explicit reissue.
            db.execute("DELETE FROM companion_grants WHERE attempt_id=? AND operation=?",
                       (ref.id,operation))
            db.execute("INSERT INTO companion_grants VALUES (?,?,?,?,0)",
                       (self._token_hash(token),ref.id,operation,now+ttl))
            return token,envelope

    def _authorized(self, db, actor, ref, device_id, origin, environment, grant, now, operation, peer=None):
        job, document = self._local_authority(db, actor, ref, peer, (device_id,origin,environment))
        if self._channel_enabled:
            now = int(time.time())
        row = self._delivery(db,ref)
        if row is None:
            raise TransitionError("grant denied")
        envelope = json.loads(row[1])
        if envelope["scope"] != self._scope(actor,ref,device_id,origin,environment,job.project_id,operation="mix" if is_mix(document) else "export"):
            raise TransitionError("grant denied")
        budget=self._song_document_budget(db,actor,job.project_id,device_id,document) if getattr(self,"_mix_enabled",False) else None
        if document.get("schema") == 2 and (envelope.get("profile") != (SONG_FRAME_PROFILE if budget is not None else FRAME_PROFILE)
                or envelope.get("max_candidate_bytes") != (SONG_MAX_CANDIDATE_BYTES if budget is not None else MAX_CANDIDATE_BYTES)
                or envelope.get("capability") != FRAME_CAPABILITY
                or envelope.get("snapshot") != document
                or envelope.get("snapshot_sha256") != snapshot_digest(document)):
            raise TransitionError("frame delivery conflict")
        if is_mix(document) and (envelope.get("profile")!=document["profile"] or envelope.get("capability")!=MIX_CAPABILITY
                or envelope.get("snapshot")!=document or envelope.get("snapshot_sha256")!=snapshot_digest(document)
                or envelope.get("max_candidate_bytes")!=mix_max_bytes(document["profile"])):
            raise TransitionError("MIX delivery conflict")
        if getattr(self,"_mix_enabled",False) and (is_mix(document) or document.get("schema")==2) and envelope.get("sources")!=self._sources(db,job,document,device_id):
            raise TransitionError("MIX source binding conflict")
        allowed = db.execute("SELECT operation,expires,revoked FROM companion_grants "
                             "WHERE token_sha256=? AND attempt_id=?",(self._token_hash(grant),ref.id)).fetchone()
        if allowed is None or allowed[0]!=operation or now>=allowed[1] or allowed[2]:
            raise TransitionError("grant denied")
        return job,document,row,envelope

    def authorize_companion_execution(self, actor, ref, device_id, origin, environment, grant,
                                      envelope_sha256, now, *, peer=None):
        with self._connection() as db:
            db.execute("BEGIN")
            job,_,row,envelope = self._authorized(db,actor,ref,device_id,origin,environment,grant,now,"execute",peer)
            if job.state != JobState.RUNNING or row[2] is not None:
                raise TransitionError("execution no longer authorized; reconcile receipt")
            if envelope_digest(envelope) != envelope_sha256:
                raise TransitionError("delivery fingerprint mismatch")
            return envelope

    def commit_companion(self, actor, ref, device_id, origin, environment, grant,
                         envelope_sha256, candidate_manifest, location_id, now, *, peer=None):
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            job,document,row,envelope = self._authorized(db,actor,ref,device_id,origin,environment,grant,now,"execute",peer)
            if envelope_digest(envelope) != envelope_sha256:
                raise TransitionError("delivery fingerprint mismatch")
            if is_mix(document):
                return self._commit_mix(db,job,document,ref,row,envelope,candidate_manifest,location_id,device_id)
            try:
                candidate = candidate_manifest["candidate"]
                expected = SQLitePublicationStore._expected_metadata(ref,document,
                    candidate["sha256"],candidate["size_bytes"],candidate["engine_version"],candidate["engine_revision"])
                if canonical_json(expected)!=canonical_json(candidate_manifest):
                    raise StorageError("candidate attestation mismatch")
                maximum=SONG_MAX_CANDIDATE_BYTES if envelope["profile"]==SONG_FRAME_PROFILE and document.get("schema")==2 else MAX_CANDIDATE_BYTES
                if type(candidate["size_bytes"]) is not int or not 0<candidate["size_bytes"]<=maximum:
                    raise TransitionError("candidate exceeds engineering limit")
            except (KeyError,TypeError,ValueError,RecursionError):
                raise StorageError("invalid candidate attestation") from None
            receipt = {"schema":1,"receipt_id":ref.id,"job_id":ref.job_id,"task_id":ref.task_id,
                       "attempt_id":ref.id,"generation":ref.generation,"recipe_revision_id":document["recipe_revision_id"],
                       "snapshot_sha256":snapshot_digest(document),"envelope_sha256":envelope_sha256,
                       "request_id":row[0],"sha256":candidate["sha256"],"size_bytes":candidate["size_bytes"],
                       "stage_semantics":document["stage_semantics"],"location":{"kind":"local","id":location_id,
                       "device":device_id},"availability":"unverified_local"}
            if row[2] is not None:
                if job.state != JobState.SUCCEEDED or job.result != ref.id or row[2] != canonical_json(receipt):
                    raise TransitionError("conflicting publication replay")
                return json.loads(row[2])
            if job.state != JobState.RUNNING:
                raise TransitionError("attempt no longer active")
            if db.execute("SELECT 1 FROM artifact_publications WHERE attempt_id=?",(ref.id,)).fetchone():
                raise TransitionError("incompatible existing publication")
            if db.execute("SELECT 1 FROM companion_deliveries WHERE location_id=?",(location_id,)).fetchone():
                raise TransitionError("location already committed")
            db.execute("UPDATE companion_deliveries SET receipt=?,location_id=? WHERE attempt_id=?",
                       (canonical_json(receipt),location_id,ref.id))
            SQLitePublicationStore._commit_export(db,ref)
            return receipt

    def read_companion_receipt(self, actor, ref, device_id, origin, environment, grant, now, *, peer=None):
        with self._connection() as db:
            db.execute("BEGIN")
            job,_,row,_ = self._authorized(db,actor,ref,device_id,origin,environment,grant,now,"receipt",peer)
            if job.state != JobState.SUCCEEDED or job.result != ref.id or row[2] is None:
                raise TransitionError("receipt not committed")
            return json.loads(row[2])

    def revoke_companion(self, actor, ref, device_id, origin, environment, grant):
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            job = SQLiteJobStore._read(db,ref.job_id,actor)
            row = self._delivery(db,ref)
            if row is None or json.loads(row[1])["scope"] != self._scope(actor,ref,device_id,origin,environment,job.project_id,
                    operation="mix" if is_mix(json.loads(row[1])["snapshot"]) else "export"):
                raise TransitionError("grant denied")
            if db.execute("UPDATE companion_grants SET revoked=1 WHERE token_sha256=? AND attempt_id=?",
                          (self._token_hash(grant),ref.id)).rowcount != 1:
                raise TransitionError("grant denied")
