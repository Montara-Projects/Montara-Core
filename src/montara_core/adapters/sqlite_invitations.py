"""Schema10 invitation/issuance ledger; activation uses existing pairing."""
import secrets
from uuid import uuid4

from montara_core.adapters.sqlite_db import SQLiteDatabase
from montara_core.application.pairing import secret_hash, PAIR_TTL, PAIR_CAPACITY, CREDENTIAL_TTL, MAX_DEVICES
from montara_core.application.invitations import MAX_CERT_BYTES, MAX_ISSUED_KEYS
from montara_core.application.ports import StorageError
from montara_core.domain.channel import ChannelDenied, fingerprint
from montara_core.domain.projects import InvalidValue


class SQLiteInvitationStore(SQLiteDatabase):
    def read_admission_credential(self, actor, project, device, context, mode):
        """Read only: exact issued leaf or current confirmed registry binding.

        No caller certificate, owner, expiry or IP can establish authority.
        Only the protected admission adapter calls this port.
        """
        with self._connection() as db:
            db.execute("BEGIN")
            now = self._check_lifecycle_clock(db)
            if (not self._invitations_enabled or
                    not db.execute("SELECT 1 FROM oidc_identities WHERE account_id=?", (actor,)).fetchone() or
                    not db.execute("SELECT 1 FROM projects WHERE id=? AND owner_id=?", (project, actor)).fetchone()):
                raise ChannelDenied("admission authority denied")
            if mode == "initial":
                rows = db.execute(
                    "SELECT i.certificate_sha256,i.certificate,k.expires,i.expires "
                    "FROM remote_invitations i JOIN remote_issued_keys k ON k.fingerprint=i.certificate_sha256 "
                    "JOIN pairing_requests p ON p.code_hash=i.code_hash AND p.fingerprint=k.fingerprint "
                    "WHERE i.owner_id=? AND i.project_id=? AND i.device_id=? AND i.session_hash=? "
                    "AND i.previous_fingerprint IS NULL AND i.confirmed=0 AND i.expires>? AND k.expires>? "
                    "AND p.owner_id=i.owner_id AND p.project_id=i.project_id AND p.device_id=i.device_id "
                    "AND p.session_hash=i.session_hash AND p.previous_fingerprint IS NULL "
                    "AND p.expires=i.expires AND p.confirmation_hash=i.confirmation_hash "
                    "AND p.confirmation_hash IS NOT NULL AND p.confirm_nonce IS NULL",
                    (actor,project,device,context,now,now)).fetchall()
                self._invitation_authority(db,actor,project,device,None)
            elif mode == "existing":
                rows = db.execute(
                    "SELECT c.fingerprint,i.certificate,k.expires,c.expires "
                    "FROM channel_devices d JOIN channel_credentials c ON c.device_id=d.id "
                    "JOIN remote_issued_keys k ON k.fingerprint=c.fingerprint "
                    "JOIN remote_invitations i ON i.certificate_sha256=c.fingerprint "
                    "WHERE d.owner_id=? AND d.project_id=? AND d.id=? AND d.revoked=0 AND c.revoked=0 "
                    "AND d.origin=? AND d.environment=? AND c.expires>? AND c.expires=k.expires "
                    "AND i.owner_id=d.owner_id AND i.project_id=d.project_id AND i.device_id=d.id AND i.confirmed=1",
                    (actor,project,device,*self._pairing_scope,now)).fetchall()
            else:
                raise ChannelDenied("admission mode denied")
            if len(rows) != 1:
                raise ChannelDenied("admission credential denied")
            return rows[0]

    def read_renewal_credential(self,actor,project,device,context,previous,code_hash,cert,*,confirmed):
        """Exact window-issued successor and ledger; no new persisted authority."""
        with self._connection() as db:
            db.execute("BEGIN")
            now=self._check_lifecycle_clock(db)
            row=db.execute(
                "SELECT i.certificate_sha256,i.certificate,k.expires,i.expires,i.confirmed "
                "FROM remote_invitations i JOIN remote_issued_keys k ON k.fingerprint=i.certificate_sha256 "
                "WHERE i.code_hash=? AND i.owner_id=? AND i.project_id=? AND i.device_id=? "
                "AND i.session_hash=? AND i.previous_fingerprint=? AND i.certificate_sha256=?",
                (code_hash,actor,project,device,context,previous,cert)).fetchone()
            if row is None or row[4]!=int(confirmed) or cert==previous or row[2]<=now:
                raise ChannelDenied("renewal ledger denied")
            old=db.execute("SELECT device_id,revoked FROM channel_credentials WHERE fingerprint=?",(previous,)).fetchone()
            if old!=(device,int(confirmed)):
                raise ChannelDenied("renewal predecessor denied")
            if self._rotation_target(db,actor,project,device)!=(cert if confirmed else previous):
                raise ChannelDenied("renewal registry denied")
            if confirmed:
                current=db.execute("SELECT device_id,expires,revoked FROM channel_credentials WHERE fingerprint=?",(cert,)).fetchone()
                if current!=(device,row[2],0):
                    raise ChannelDenied("renewal credential denied")
                return row[:3]+(current[1],)
            pending=db.execute(
                "SELECT 1 FROM pairing_requests p JOIN remote_invitations i ON i.code_hash=p.code_hash "
                "WHERE p.code_hash=? AND p.fingerprint=i.certificate_sha256 AND p.owner_id=i.owner_id "
                "AND p.project_id=i.project_id AND p.device_id=i.device_id AND p.session_hash=i.session_hash "
                "AND p.previous_fingerprint=i.previous_fingerprint AND p.expires=i.expires "
                "AND p.confirmation_hash=i.confirmation_hash AND p.confirmation_hash IS NOT NULL AND p.confirm_nonce IS NULL",
                (code_hash,)).fetchone()
            if not pending or row[3]<=now or db.execute("SELECT 1 FROM channel_credentials WHERE fingerprint=?",(cert,)).fetchone():
                raise ChannelDenied("renewal pending denied")
            return row[:4]

    def _invitation_authority(self,db,actor,project,device,previous):
        if not db.execute("SELECT 1 FROM oidc_identities WHERE account_id=?",(actor,)).fetchone():
            raise ChannelDenied("OIDC identity required")
        if not db.execute("SELECT 1 FROM projects WHERE id=? AND owner_id=?",(project,actor)).fetchone():
            raise ChannelDenied("project denied")
        if previous is not None:
            if self._rotation_target(db,actor,project,device)!=previous:
                raise ChannelDenied("rotation changed")
        elif (db.execute("SELECT 1 FROM channel_devices WHERE id=?",(device,)).fetchone()
              or db.execute("SELECT count(*) FROM channel_devices WHERE owner_id=? AND revoked=0",
                            (actor,)).fetchone()[0]>=MAX_DEVICES):
            raise ChannelDenied("device capacity or identity conflict")

    def create_invitation(self,actor,context,project,rotate_device):
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            now=self._advance_lifecycle_clock(db)
            previous=None
            device=str(uuid4())
            if rotate_device is not None:
                previous=self._rotation_target(db,actor,project,rotate_device)
                device=rotate_device
            return self._create_invitation(db,actor,context,project,device,previous,now)

    def _create_invitation(self,db,actor,context,project,device,previous,now):
        self._invitation_authority(db,actor,project,device,previous)
        self._collect_pairing(db,now)
        # Keep issued invitation evidence, even expired/confirmed. The issued
        # key ledger alone cannot prove the original owner/project/device.
        db.execute("DELETE FROM remote_invitations WHERE expires<=? AND certificate_sha256 IS NULL",(now,))
        if (db.execute("SELECT count(*) FROM remote_issued_keys").fetchone()[0]>=MAX_ISSUED_KEYS
            or db.execute("SELECT count(*) FROM remote_invitations WHERE expires>?",(now,)).fetchone()[0]>=PAIR_CAPACITY
            or db.execute("SELECT count(*) FROM remote_invitations WHERE owner_id=? AND confirmed=0 AND expires>?",
                          (actor,now)).fetchone()[0]>=MAX_DEVICES):
            raise ChannelDenied("invitation capacity")
        invitation=secrets.token_urlsafe(32)
        db.execute("INSERT INTO remote_invitations(code_hash,owner_id,session_hash,project_id,device_id,"
                   "previous_fingerprint,expires) VALUES (?,?,?,?,?,?,?)",
                   (secret_hash(invitation),actor,context,project,device,previous,now+PAIR_TTL))
        return {"invitation":invitation,"expires_at":now+PAIR_TTL,"scope":self._pair_scope(actor,project,device)}

    def recover_invitation(self,actor,context,code_hash,cert,scope,*,create):
        """Reconcile only an exact issued invitation, never caller state.

        A new invitation is fenced to the registry in this same transaction.
        The source must have expired before issuing a successor; this prevents
        a delayed original confirmation racing with recovery.
        """
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            now=self._advance_lifecycle_clock(db)
            row=db.execute("SELECT owner_id,project_id,device_id,previous_fingerprint,expires,confirmed "
                           "FROM remote_invitations WHERE code_hash=? AND certificate_sha256=?",
                           (code_hash,cert)).fetchone()
            issued=db.execute("SELECT expires FROM remote_issued_keys WHERE fingerprint=?",(cert,)).fetchone()
            if row is None or issued is None or row[0]!=actor:
                raise ChannelDenied("recovery denied")
            _,project,device,previous,deadline,confirmed=row
            if scope!=self._pair_scope(actor,project,device):
                raise ChannelDenied("recovery denied")
            # Scope ownership remains live, even when the certificate expires.
            if (not db.execute("SELECT 1 FROM oidc_identities WHERE account_id=?",(actor,)).fetchone()
                or not db.execute("SELECT 1 FROM projects WHERE id=? AND owner_id=?",(project,actor)).fetchone()):
                raise ChannelDenied("recovery denied")
            registry=db.execute("SELECT device_id,expires,revoked FROM channel_credentials WHERE fingerprint=?",
                                (cert,)).fetchone()
            if confirmed:
                if (registry!=(device,issued[0],0) or
                    self._rotation_target(db,actor,project,device)!=cert):
                    raise ChannelDenied("recovery denied")
                state="confirmed"
                current=cert
            else:
                if registry is not None:
                    raise ChannelDenied("recovery denied")
                if previous is not None:
                    if self._rotation_target(db,actor,project,device)!=previous:
                        raise ChannelDenied("recovery denied")
                elif db.execute("SELECT 1 FROM channel_devices WHERE id=?",(device,)).fetchone():
                    raise ChannelDenied("recovery denied")
                state="pending" if deadline>now else "unconfirmed"
                current=previous
            if not create:
                return {"scope":scope,"certificate_sha256":cert,"previous_fingerprint":previous,
                        "state":state,"expires_at":issued[0]}
            if deadline>now or state=="pending":
                raise ChannelDenied("recovery invitation still pending")
            if db.execute("SELECT 1 FROM remote_invitations WHERE device_id=? AND confirmed=0 AND expires>?",
                          (device,now)).fetchone():
                raise ChannelDenied("recovery invitation still pending")
            return self._create_invitation(db,actor,context,project,device,current,now)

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
            if (db.execute("SELECT count(*) FROM pairing_requests").fetchone()[0]>=PAIR_CAPACITY
                or db.execute("SELECT count(*) FROM remote_issued_keys").fetchone()[0]>=MAX_ISSUED_KEYS):
                raise ChannelDenied("pairing or issuance capacity")
            try:
                spki=fingerprint(issuer.inspect(csr))
            except (ValueError,TypeError,InvalidValue):
                raise InvalidValue("invalid CSR") from None
            if db.execute("SELECT 1 FROM remote_issued_keys WHERE spki_sha256=?",(spki,)).fetchone():
                raise ChannelDenied("certificate key already issued")
            expires=now+getattr(self,"_credential_ttl",CREDENTIAL_TTL)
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
