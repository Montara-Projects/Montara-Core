"""Atomic opaque account provisioning for a verified external subject."""
from uuid import uuid4

from montara_core.adapters.sqlite_db import SQLiteDatabase
from montara_core.application.ports import StorageError


class SQLiteIdentityStore(SQLiteDatabase):
    def validate_identity_cohort(self, admitted):
        """Startup guard for the protected single-writer authority only.

        An unadmitted persisted account could otherwise retain mTLS authority
        even if its browser login is denied. Never repair, delete or provision
        identities here. The launcher owns the immutable admitted set and
        checks it before exposing either listener.
        """
        with self._connection() as db:
            db.execute("BEGIN")
            rows = db.execute("SELECT issuer,subject,account_id FROM oidc_identities").fetchall()
            accounts = {row[0] for row in db.execute("SELECT id FROM accounts")}
            if ({row[2] for row in rows} != accounts or
                    len(rows) != len(accounts) or
                    any((issuer, subject) not in admitted for issuer, subject, _ in rows)):
                raise StorageError("persisted identity outside protected cohort")

    def renewal_identity(self,actor,project,device,previous):
        """Read-only maintenance preflight; reject new users and active work."""
        with self._connection() as db:
            db.execute("BEGIN")
            now=self._check_lifecycle_clock(db)
            rows=db.execute("SELECT issuer,subject FROM oidc_identities WHERE account_id=?",(actor,)).fetchall()
            if (len(rows)!=1 or self._rotation_target(db,actor,project,device)!=previous or
                    db.execute("SELECT 1 FROM jobs WHERE state IN ('queued','running')").fetchone() or
                    db.execute("SELECT 1 FROM remote_invitations WHERE confirmed=0 AND expires>?",(now,)).fetchone()):
                raise StorageError("renewal maintenance baseline denied")
            return rows[0]

    def resolve_identity(self, issuer: str, subject: str) -> str:
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT account_id FROM oidc_identities WHERE issuer=? AND subject=?",
                             (issuer, subject)).fetchone()
            if row:
                return row[0]
            account = str(uuid4())
            db.execute("INSERT INTO accounts(id) VALUES (?)", (account,))
            db.execute("INSERT INTO oidc_identities VALUES (?,?,?)", (issuer, subject, account))
            return account
