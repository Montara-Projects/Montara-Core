"""Schema10 invitation/issuance ledger; activation uses existing pairing."""
import secrets
from uuid import uuid4

from montara_core.adapters.sqlite_db import SQLiteDatabase
from montara_core.application.pairing import secret_hash, PAIR_TTL, PAIR_CAPACITY, CREDENTIAL_TTL, MAX_DEVICES
from montara_core.application.invitations import MAX_CERT_BYTES
from montara_core.application.ports import StorageError
from montara_core.domain.channel import ChannelDenied, fingerprint
from montara_core.domain.projects import InvalidValue


class SQLiteInvitationStore(SQLiteDatabase):
    def _invitation_authority(self,db,actor,project,device,previous):
        if not db.execute("SELECT 1 FROM oidc_identities WHERE account_id=?",(actor,)).fetchone():
            raise ChannelDenied("OIDC identity required")
        if not db.execute("SELECT 1 FROM projects WHERE id=? AND owner_id=?",(project,actor)).fetchone():
            raise ChannelDenied("project denied")
        if previous is not None:
            if self._rotation_target(db,actor,project,device)!=previous:
                raise ChannelDenied("rotation changed")
        elif db.execute("SELECT count(*) FROM channel_devices WHERE owner_id=? AND revoked=0",
                        (actor,)).fetchone()[0]>=MAX_DEVICES:
            raise ChannelDenied("device capacity")

    def create_invitation(self,actor,context,project,rotate_device):
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            now=self._advance_lifecycle_clock(db)
            previous=None
            device=str(uuid4())
            if rotate_device is not None:
                previous=self._rotation_target(db,actor,project,rotate_device)
                device=rotate_device
            self._invitation_authority(db,actor,project,device,previous)
            self._collect_pairing(db,now)
            # Compact issued key/fingerprint ledger is retained: never let an
            # issued but unactivated certificate use the legacy ceremony.
            db.execute("DELETE FROM remote_invitations WHERE expires<=?",(now,))
            if (db.execute("SELECT count(*) FROM remote_invitations WHERE confirmed=0").fetchone()[0]>=PAIR_CAPACITY
                or db.execute("SELECT count(*) FROM remote_invitations WHERE owner_id=? AND confirmed=0",
                              (actor,)).fetchone()[0]>=MAX_DEVICES):
                raise ChannelDenied("invitation capacity")
            invitation=secrets.token_urlsafe(32)
            db.execute("INSERT INTO remote_invitations(code_hash,owner_id,session_hash,project_id,device_id,"
                       "previous_fingerprint,expires) VALUES (?,?,?,?,?,?,?)",
                       (secret_hash(invitation),actor,context,project,device,previous,now+PAIR_TTL))
            return {"invitation":invitation,"expires_at":now+PAIR_TTL,"scope":self._pair_scope(actor,project,device)}

    def approve_invitation(self,actor,context,code_hash,csr,digest,confirmation_hash,issuer):
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            now=self._advance_lifecycle_clock(db)
            row=db.execute("SELECT owner_id,session_hash,project_id,device_id,previous_fingerprint,expires,"
                           "csr_sha256,confirmation_hash,certificate_sha256,certificate,confirmed "
                           "FROM remote_invitations WHERE code_hash=?",(code_hash,)).fetchone()
            if row is None or row[:2]!=(actor,context) or row[5]<=now or row[10]:
                raise ChannelDenied("invitation denied")
            _,_,project,device,previous,deadline,old_digest,old_confirmation,cert_hash,cert,_=row
            self._invitation_authority(db,actor,project,device,previous)
            scope=self._pair_scope(actor,project,device)
            if cert_hash is not None:
                if old_digest!=digest or old_confirmation!=confirmation_hash:
                    raise ChannelDenied("invitation changed")
                expires=db.execute("SELECT expires FROM remote_issued_keys WHERE fingerprint=?",(cert_hash,)).fetchone()[0]
                if expires<=now:
                    raise ChannelDenied("credential expired")
                # Exact replay by authenticated owner, no second signing.
                return {"certificate":cert,"certificate_sha256":cert_hash,"expires_at":expires,"scope":scope}
            self._collect_pairing(db,now)
            if db.execute("SELECT count(*) FROM pairing_requests").fetchone()[0]>=PAIR_CAPACITY:
                raise ChannelDenied("pairing capacity")
            try:
                spki=fingerprint(issuer.inspect(csr))
            except (ValueError,TypeError,InvalidValue):
                raise InvalidValue("invalid CSR") from None
            if db.execute("SELECT 1 FROM remote_issued_keys WHERE spki_sha256=?",(spki,)).fetchone():
                raise ChannelDenied("certificate key already issued")
            expires=now+CREDENTIAL_TTL
            try:
                issued=issuer.issue(csr,now=now,expires_at=expires)
                if (not isinstance(issued,dict) or set(issued)!={"certificate","certificate_sha256","spki_sha256","expires_at"}
                    or issued["spki_sha256"]!=spki or type(issued["expires_at"]) is not int
                    or issued["expires_at"]!=expires or not isinstance(issued["certificate"],str)
                    or not issued["certificate"].isascii() or not 1<=len(issued["certificate"])<=MAX_CERT_BYTES):
                    raise ValueError()
                cert_hash=fingerprint(issued["certificate_sha256"])
                cert=issued["certificate"]
            except (ValueError,TypeError,InvalidValue,StorageError):
                raise StorageError("certificate issuance rejected") from None
            # No certificate is returned until persistence commits. If signing
            # fails or the transaction rolls back, the unreturned leaf has no
            # authority. The injected issuer must not expose issued leaves.
            if self._advance_lifecycle_clock(db)>=deadline:
                raise ChannelDenied("invitation expired")
            self._new_certificate(db,cert_hash)
            if (db.execute("SELECT 1 FROM remote_issued_keys WHERE fingerprint=?",(cert_hash,)).fetchone()
                or db.execute("SELECT 1 FROM pairing_requests WHERE fingerprint=? OR code_hash=?",
                              (cert_hash,code_hash)).fetchone()):
                raise ChannelDenied("credential conflict")
            db.execute("INSERT INTO remote_issued_keys VALUES (?,?,?)",(cert_hash,spki,expires))
            db.execute("UPDATE remote_invitations SET csr_sha256=?,confirmation_hash=?,certificate_sha256=?,certificate=? "
                       "WHERE code_hash=?",(digest,confirmation_hash,cert_hash,cert,code_hash))
            # The existing one-time mTLS confirmation is the ONLY activation.
            # start_nonce is internal, not an externally replayable request.
            db.execute("INSERT INTO pairing_requests(code_hash,fingerprint,start_nonce,expires,owner_id,session_hash,"
                       "project_id,device_id,previous_fingerprint,confirmation_hash) VALUES (?,?,?,?,?,?,?,?,?,?)",
                       (code_hash,cert_hash,str(uuid4()),deadline,actor,context,project,device,previous,confirmation_hash))
            return {"certificate":cert,"certificate_sha256":cert_hash,"expires_at":expires,"scope":scope}
