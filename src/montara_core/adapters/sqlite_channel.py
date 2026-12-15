"""Persistent certificate registry in Core's existing SQLite lifecycle."""
import time
from montara_core.adapters.sqlite_db import SQLiteDatabase
from montara_core.adapters.sqlite_jobs import SQLiteJobStore
from montara_core.adapters.sqlite_publication import SQLitePublicationStore
from montara_core.domain.channel import Peer, ChannelDenied, ChannelReplay, MAX_NONCES
from montara_core.domain.jobs import JobState, TransitionError
from montara_core.domain.companion import FRAME_CAPABILITY, SONG_CAPABILITY
from montara_core.domain.mix import MIX_CAPABILITY, is_mix


class SQLiteChannelStore(SQLiteDatabase):
    def _peer(self, db, fingerprint):
        if self._lifecycle_enabled:
            self._check_lifecycle_clock(db)
        row=db.execute("SELECT d.owner_id,d.id,d.project_id,d.origin,d.environment "
            "FROM channel_credentials c JOIN channel_devices d ON d.id=c.device_id "
            "JOIN projects p ON p.id=d.project_id AND p.owner_id=d.owner_id "
            "WHERE c.fingerprint=? AND c.revoked=0 AND d.revoked=0 AND c.expires>?",
            (fingerprint,int(time.time()))).fetchone()
        if row is None:
            raise ChannelDenied("peer denied")
        return Peer(fingerprint,*row)

    @staticmethod
    def _device(db, actor, device_id):
        row=db.execute("SELECT d.project_id,d.revoked FROM channel_devices d JOIN projects p "
                       "ON p.id=d.project_id AND p.owner_id=d.owner_id WHERE d.id=? AND d.owner_id=?",
                       (device_id,actor)).fetchone()
        if row is None or row[1]:
            raise ChannelDenied("device denied")
        return row[0]

    def enroll_channel(self, actor, project, device_id, origin, environment, fingerprint, expires):
        if self._pairing_scope is not None:
            raise ChannelDenied("pairing required")
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            self._enroll(db,actor,project,device_id,origin,environment,fingerprint,expires)

    @staticmethod
    def _enroll(db, actor, project, device_id, origin, environment, fingerprint, expires):
        if not db.execute("SELECT 1 FROM projects WHERE id=? AND owner_id=?",(project,actor)).fetchone():
            raise ChannelDenied("project denied")
        if db.execute("SELECT 1 FROM channel_devices WHERE id=?",(device_id,)).fetchone() or db.execute(
                "SELECT 1 FROM channel_credentials WHERE fingerprint=?",(fingerprint,)).fetchone():
            raise ChannelDenied("credential or device already registered")
        db.execute("INSERT INTO channel_devices VALUES (?,?,?,?,?,0)",(device_id,actor,project,origin,environment))
        db.execute("INSERT INTO channel_credentials VALUES (?,?,?,0)",(fingerprint,device_id,expires))

    def _retire(self,db, device_id):
        db.execute("UPDATE channel_credentials SET revoked=1 WHERE device_id=?",(device_id,))
        if self._lifecycle_enabled:
            # Fingerprints remain permanently retired in registry; replay rows
            # for these credentials can no longer authorize any request.
            for table in ("channel_nonces","lifecycle_nonces"):
                db.execute("DELETE FROM "+table+" WHERE fingerprint IN "
                           "(SELECT fingerprint FROM channel_credentials WHERE device_id=? AND revoked=1)",(device_id,))
        db.execute("DELETE FROM companion_grants WHERE attempt_id IN "
                   "(SELECT attempt_id FROM channel_assignments WHERE device_id=?)",(device_id,))

    def rotate_channel(self, actor, device_id, fingerprint, expires):
        if self._pairing_scope is not None:
            raise ChannelDenied("pairing required")
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            self._rotate(db,actor,device_id,fingerprint,expires)

    def _rotate(self, db, actor, device_id, fingerprint, expires):
        self._device(db,actor,device_id)
        if db.execute("SELECT 1 FROM channel_credentials WHERE fingerprint=?",(fingerprint,)).fetchone():
            raise ChannelDenied("credential already registered")
        self._retire(db,device_id)
        db.execute("INSERT INTO channel_credentials VALUES (?,?,?,0)",(fingerprint,device_id,expires))

    def invalidate_admission_grants(self,actor,project,device_id,*,require_idle=False):
        """Scope-specific volatile authorization reset, never a job/receipt reset."""
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            # A revoked configured device must not prevent service for another owner.
            if db.execute("SELECT 1 FROM channel_devices d JOIN projects p ON p.id=d.project_id AND p.owner_id=d.owner_id WHERE d.id=? AND d.owner_id=? AND p.id=?",(device_id,actor,project)).fetchone() is None:
                raise ChannelDenied("admission scope denied")
            if require_idle and db.execute("SELECT 1 FROM jobs WHERE project_id=? AND state IN ('queued','running')",(project,)).fetchone():
                raise ChannelDenied("active work must settle before replacing admission")
            db.execute("DELETE FROM companion_grants WHERE attempt_id IN (SELECT attempt_id FROM channel_assignments WHERE device_id=?)",(device_id,))
            rows=db.execute("SELECT fingerprint FROM channel_credentials WHERE device_id=?",(device_id,)).fetchall()
            with self._frame_ready_lock:
                for (fp,) in rows:
                    for cache in (self._frame_ready,self._mix_ready,self._song_ready):
                        cache.pop(fp,None)

    def revoke_channel(self, actor, device_id):
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            self._device(db,actor,device_id)
            self._retire(db,device_id)
            db.execute("UPDATE channel_devices SET revoked=1 WHERE id=?",(device_id,))

    def note_frame_hello(self, peer):
        """Volatile, certificate-bound evidence of a recent authenticated offer.
        Not a grant, lease or capability persisted across restart/rotation.
        """
        if not getattr(self, "_frame_enabled", False):
            return
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            if self._peer(db, peer.fingerprint) != peer:
                raise ChannelDenied("peer denied")
            with self._frame_ready_lock:
                now = time.monotonic()
                ready=[(self._frame_ready,FRAME_CAPABILITY)]
                if getattr(self,"_mix_enabled",False):
                    ready.append((self._mix_ready,MIX_CAPABILITY))
                    ready.append((self._song_ready,SONG_CAPABILITY))
                for cache,capability in ready:
                    for cert,until in list(cache.items()):
                        if until<=now:
                            del cache[cert]
                    cache.pop(peer.fingerprint,None)
                    if capability in peer.capabilities:
                        if len(cache)>=MAX_NONCES:
                            raise ChannelDenied("capability readiness capacity")
                        cache[peer.fingerprint]=now+120

    def _require_frame_ready(self, db, device_id):
        if not getattr(self, "_frame_enabled", False):
            raise ChannelDenied("frame capability disabled")
        row = db.execute("SELECT fingerprint FROM channel_credentials WHERE device_id=? "
                         "AND revoked=0 AND expires>?", (device_id, int(time.time()))).fetchone()
        with self._frame_ready_lock:
            if row is None or self._frame_ready.get(row[0], 0) <= time.monotonic():
                raise ChannelDenied("fresh frame capability required")

    def _require_mix_ready(self,db,device_id):
        self._mix_gate()
        row=db.execute("SELECT fingerprint FROM channel_credentials WHERE device_id=? AND revoked=0 AND expires>?",
                       (device_id,int(time.time()))).fetchone()
        with self._frame_ready_lock:
            if row is None or self._mix_ready.get(row[0],0)<=time.monotonic():
                raise ChannelDenied("fresh MIX capability required")

    def _require_song_ready(self,db,device_id):
        row=db.execute("SELECT fingerprint FROM channel_credentials WHERE device_id=? AND revoked=0 AND expires>?",(device_id,int(time.time()))).fetchone()
        with self._frame_ready_lock:
            if row is None or self._song_ready.get(row[0],0)<=time.monotonic():
                raise ChannelDenied("fresh full-song capability required")

    def assign_channel(self, actor, ref, device_id, request_id):
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            project=self._device(db,actor,device_id)
            job,document=self._task_authority(db,actor,ref) if getattr(self,'_mix_enabled',False) else SQLitePublicationStore._export_authority(db,actor,ref)
            if job.project_id!=project or job.state!=JobState.RUNNING or not db.execute(
                    "SELECT 1 FROM companion_tasks WHERE task_id=?",(ref.task_id,)).fetchone():
                raise ChannelDenied("assignment denied")
            if self._lifecycle_enabled:
                self._validate_local_sources(db,ref,device_id)
            if is_mix(document):
                self._require_mix_ready(db,device_id)
                row=db.execute("SELECT device_id FROM mix_revisions WHERE id=?",(document["mix_revision_id"],)).fetchone()
                if row!=(device_id,) or db.execute("SELECT request_key FROM jobs WHERE id=?",(job.id,)).fetchone()!=(request_id,):
                    raise ChannelDenied("MIX assignment device/request denied")
            elif document.get("schema") == 2:
                self._require_frame_ready(db, device_id)
                if getattr(self,"_mix_enabled",False):
                    self._require_mix_ready(db,device_id)
                    # Verify every consented source including the derived binding before assignment.
                    self._sources(db,job,document,device_id)
            if getattr(self,"_mix_enabled",False) and self._song_document_budget(db,actor,project,device_id,document) is not None:
                self._require_song_ready(db,device_id)
            existing=db.execute("SELECT device_id,request_id FROM channel_assignments WHERE attempt_id=?",(ref.id,)).fetchone()
            if existing==(device_id,request_id):
                return
            if existing or db.execute("SELECT 1 FROM companion_deliveries WHERE attempt_id=?",(ref.id,)).fetchone() or db.execute(
                    "SELECT 1 FROM channel_assignments WHERE request_id=?",(request_id,)).fetchone():
                raise ChannelDenied("assignment conflict")
            db.execute("INSERT INTO channel_assignments VALUES (?,?,?)",(ref.id,device_id,request_id))

    def consume_channel_nonce(self, fingerprint, nonce):
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            peer=self._peer(db,fingerprint)
            if self._lifecycle_enabled and db.execute("SELECT 1 FROM lifecycle_nonces WHERE fingerprint=? AND nonce=?",(fingerprint,nonce)).fetchone():
                raise ChannelReplay("nonce consumed")
            if db.execute("SELECT 1 FROM channel_nonces WHERE fingerprint=? AND nonce=?",(fingerprint,nonce)).fetchone():
                raise ChannelReplay("nonce consumed")
            if db.execute("SELECT count(*) FROM channel_nonces WHERE fingerprint=?",(fingerprint,)).fetchone()[0]>=MAX_NONCES:
                raise ChannelReplay("credential capacity")
            db.execute("INSERT INTO channel_nonces VALUES (?,?)",(fingerprint,nonce))
            if self._lifecycle_enabled:
                self._advance_lifecycle_clock(db)
            return peer

    def check_channel_peer(self, db, peer, actor, ref, project, binding):
        if (not isinstance(peer,Peer) or self._peer(db,peer.fingerprint)!=peer
                or peer.actor!=actor or peer.project!=project
                or binding!=(peer.device_id,peer.origin,peer.environment)):
            raise ChannelDenied("peer denied")
        if not db.execute("SELECT 1 FROM channel_assignments WHERE attempt_id=? AND device_id=?",
                          (ref.id,peer.device_id)).fetchone():
            raise ChannelDenied("assignment denied")

    @staticmethod
    def check_channel_request(db,ref,request_id):
        if not db.execute("SELECT 1 FROM channel_assignments WHERE attempt_id=? AND request_id=?",
                          (ref.id,request_id)).fetchone():
            raise ChannelDenied("delivery denied")
