"""One-time pairing state in Core SQLite, no second device authority."""
import secrets
import time
from uuid import uuid4
from montara_core.adapters.sqlite_db import SQLiteDatabase
from montara_core.application.pairing import secret_hash, PAIR_TTL, PAIR_CAPACITY, CREDENTIAL_TTL, MAX_DEVICES
from montara_core.domain.channel import ChannelDenied, ChannelReplay


class SQLitePairingStore(SQLiteDatabase):
    def _pending(self,db,code_hash):
        if self._lifecycle_enabled:
            self._advance_lifecycle_clock(db)
        fields=("fingerprint","expires","owner_id","session_hash","project_id","device_id",
                "previous_fingerprint","confirmation_hash","confirm_nonce","start_nonce")
        row=db.execute("SELECT "+",".join(fields)+" FROM pairing_requests WHERE code_hash=?",(code_hash,)).fetchone()
        if row is None or row[1]<=int(time.time()) or row[8] is not None:
            raise ChannelDenied("pairing denied")
        return dict(zip(fields,row))

    @staticmethod
    def _new_certificate(db,cert):
        if db.execute("SELECT 1 FROM channel_credentials WHERE fingerprint=?",(cert,)).fetchone():
            raise ChannelDenied("certificate already registered")

    def _nonce_unused(self,db,cert,nonce):
        if self._lifecycle_enabled and db.execute("SELECT 1 FROM pairing_nonce_history WHERE fingerprint=? AND nonce=?",(cert,nonce)).fetchone():
            raise ChannelReplay("pairing nonce consumed")
        if db.execute("SELECT 1 FROM pairing_requests WHERE fingerprint=? AND (start_nonce=? OR confirm_nonce=?)",
                      (cert,nonce,nonce)).fetchone():
            raise ChannelReplay("pairing nonce consumed")

    def start_pairing(self,cert,nonce):
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            self._new_certificate(db,cert)
            if self._invitations_enabled and db.execute(
                    "SELECT 1 FROM remote_issued_keys WHERE fingerprint=?",(cert,)).fetchone():
                raise ChannelDenied("invitation confirmation required")
            self._nonce_unused(db,cert,nonce)
            now=int(time.time())
            if self._lifecycle_enabled:
                now=self._advance_lifecycle_clock(db)
                self._collect_pairing(db,now)
                if db.execute("SELECT count(*) FROM pairing_nonce_history WHERE fingerprint=?",(cert,)).fetchone()[0]>=PAIR_CAPACITY:
                    raise ChannelDenied("certificate pairing capacity")
            if (db.execute("SELECT count(*) FROM pairing_requests").fetchone()[0]>=PAIR_CAPACITY
                or db.execute("SELECT 1 FROM pairing_requests WHERE fingerprint=? AND expires>? AND confirm_nonce IS NULL",
                              (cert,now)).fetchone()):
                raise ChannelDenied("pairing capacity")
            code=secrets.token_urlsafe(32)
            db.execute("INSERT INTO pairing_requests(code_hash,fingerprint,start_nonce,expires) VALUES (?,?,?,?)",
                       (secret_hash(code),cert,nonce,now+PAIR_TTL))
            return {"code":code,"fingerprint":cert,"expires_at":now+PAIR_TTL}

    @staticmethod
    def _collect_pairing(db,now):
        # Keep replay tombstones for unregistered certs. For enrolled/retired
        # fingerprints, _new_certificate permanently forbids another start.
        db.execute("INSERT OR IGNORE INTO pairing_nonce_history "
                   "SELECT fingerprint,start_nonce FROM pairing_requests r "
                   "WHERE r.expires<=? AND NOT EXISTS(SELECT 1 FROM channel_credentials c WHERE c.fingerprint=r.fingerprint)",(now,))
        db.execute("DELETE FROM pairing_requests WHERE expires<=? OR confirm_nonce IS NOT NULL",(now,))
        db.execute("DELETE FROM pairing_nonce_history WHERE fingerprint IN (SELECT fingerprint FROM channel_credentials)")

    def preview_pairing(self,actor,session_hash,code_hash):
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            row=self._pending(db,code_hash)
            if not db.execute("SELECT 1 FROM oidc_identities WHERE account_id=?",(actor,)).fetchone():
                raise ChannelDenied("OIDC identity required")
            if row["confirmation_hash"] is not None or (row["owner_id"] is not None and
                (row["owner_id"],row["session_hash"])!=(actor,session_hash)):
                raise ChannelDenied("pairing denied")
            db.execute("UPDATE pairing_requests SET owner_id=?,session_hash=? WHERE code_hash=?",
                       (actor,session_hash,code_hash))
            return {"fingerprint":row["fingerprint"],"expires_at":row["expires"]}

    def _rotation_target(self,db,actor,project,device):
        origin,environment=self._pairing_scope
        row=db.execute("SELECT c.fingerprint FROM channel_devices d JOIN channel_credentials c ON c.device_id=d.id "
                       "WHERE d.id=? AND d.owner_id=? AND d.project_id=? AND d.origin=? AND d.environment=? "
                       "AND d.revoked=0 AND c.revoked=0",
                       (device,actor,project,origin,environment)).fetchone()
        if row is None:
            raise ChannelDenied("rotation denied")
        return row[0]

    def _pair_scope(self,actor,project,device):
        # Distinct from SQLiteCompanionStore._scope: do not override that helper.
        origin,environment=self._pairing_scope
        return {"owner":actor,"project":project,"device":device,"origin":origin,"environment":environment}

    def approve_pairing(self,actor,session_hash,code_hash,cert,project,rotate_device):
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            row=self._pending(db,code_hash)
            if ((row["owner_id"],row["session_hash"],row["fingerprint"])!=(actor,session_hash,cert)
                or row["confirmation_hash"] is not None):
                raise ChannelDenied("pairing denied")
            self._new_certificate(db,cert)
            if not db.execute("SELECT 1 FROM projects WHERE id=? AND owner_id=?",(project,actor)).fetchone():
                raise ChannelDenied("project denied")
            previous=None
            device=str(uuid4())
            if rotate_device is not None:
                previous=self._rotation_target(db,actor,project,rotate_device)
                device=rotate_device
            confirmation=secrets.token_urlsafe(32)
            db.execute("UPDATE pairing_requests SET project_id=?,device_id=?,previous_fingerprint=?,confirmation_hash=? "
                       "WHERE code_hash=?",(project,device,previous,secret_hash(confirmation),code_hash))
            return {"confirmation":confirmation,"scope":self._pair_scope(actor,project,device)}

    def confirm_pairing(self,cert,nonce,code_hash,confirmation_hash):
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            row=self._pending(db,code_hash)
            if (row["fingerprint"]!=cert or row["confirmation_hash"] is None
                or not secrets.compare_digest(row["confirmation_hash"],confirmation_hash)):
                raise ChannelDenied("pairing denied")
            self._nonce_unused(db,cert,nonce)
            self._new_certificate(db,cert)
            actor,project,device=row["owner_id"],row["project_id"],row["device_id"]
            origin,environment=self._pairing_scope
            expires=int(time.time())+CREDENTIAL_TTL
            if self._invitations_enabled:
                issued=db.execute("SELECT expires FROM remote_issued_keys WHERE fingerprint=?",(cert,)).fetchone()
                if issued is not None:
                    # An issued certificate can activate ONLY its own invitation.
                    if not db.execute("SELECT 1 FROM remote_invitations WHERE code_hash=? "
                            "AND certificate_sha256=? AND confirmed=0 AND expires>?",
                            (code_hash,cert,int(time.time()))).fetchone() or issued[0]<=int(time.time()):
                        raise ChannelDenied("invitation denied")
                    expires=issued[0]
                    db.execute("UPDATE remote_invitations SET confirmed=1 WHERE code_hash=?",(code_hash,))
            self._activate_pairing(db,row,cert,expires)
            db.execute("UPDATE pairing_requests SET confirm_nonce=? WHERE code_hash=?",(nonce,code_hash))
            return {"scope":self._pair_scope(actor,project,device)}

    def _activate_pairing(self,db,row,cert,expires):
        actor,project,device=row["owner_id"],row["project_id"],row["device_id"]
        origin,environment=self._pairing_scope
        if row["previous_fingerprint"] is not None:
            if self._rotation_target(db,actor,project,device)!=row["previous_fingerprint"]:
                raise ChannelDenied("rotation changed")
            self._rotate(db,actor,device,cert,expires)
        else:
            if db.execute("SELECT count(*) FROM channel_devices WHERE owner_id=? AND revoked=0",
                          (actor,)).fetchone()[0]>=MAX_DEVICES:
                raise ChannelDenied("device capacity")
            self._enroll(db,actor,project,device,origin,environment,cert,expires)
