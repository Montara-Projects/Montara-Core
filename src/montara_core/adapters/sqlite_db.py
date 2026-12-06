"""Shared local database lifecycle and canonical transactional migrations."""
from contextlib import contextmanager
from pathlib import Path
import os
import stat
import sqlite3
from typing import Iterator
from uuid import uuid4

from montara_core.application.ports import StorageError

SCHEMA_VERSION = 5

_MIGRATION_1 = (
    """CREATE TABLE accounts (
        id TEXT PRIMARY KEY NOT NULL CHECK(length(id) = 36)
    )""",
    """CREATE TABLE projects (
        id TEXT PRIMARY KEY NOT NULL CHECK(length(id) = 36),
        owner_id TEXT NOT NULL REFERENCES accounts(id),
        name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 120 AND name = trim(name))
    )""",
    "CREATE INDEX projects_owner_id_idx ON projects(owner_id, id)",
)

_MIGRATION_2 = (
    """CREATE TABLE jobs (
        id TEXT PRIMARY KEY NOT NULL CHECK(length(id) = 36),
        project_id TEXT NOT NULL REFERENCES projects(id),
        request_key TEXT NOT NULL CHECK(length(request_key) BETWEEN 1 AND 120),
        state TEXT NOT NULL CHECK(state IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')),
        generation INTEGER NOT NULL CHECK(generation >= 0),
        result TEXT,
        UNIQUE(project_id, request_key),
        CHECK((state = 'succeeded' AND result IS NOT NULL) OR
              (state <> 'succeeded' AND result IS NULL)),
        CHECK(state IN ('queued', 'cancelled') OR generation > 0)
    )""",
    """CREATE TABLE attempts (
        id TEXT PRIMARY KEY NOT NULL CHECK(length(id) = 36),
        job_id TEXT NOT NULL REFERENCES jobs(id),
        generation INTEGER NOT NULL CHECK(generation > 0),
        state TEXT NOT NULL CHECK(state IN ('running', 'succeeded', 'failed', 'cancelled', 'interrupted')),
        UNIQUE(job_id, generation)
    )""",
    "CREATE UNIQUE INDEX jobs_one_running_idx ON jobs(state) WHERE state = 'running'",
    "CREATE UNIQUE INDEX attempts_one_running_idx ON attempts(job_id) WHERE state = 'running'",
)


# v3 introduces original revisions, local copies, immutable recipes and one
# Task per Job. The old attempt rows are copied into the new Task relationship.
_MEDIA_DDL = (
    """CREATE TABLE assets (
        id TEXT PRIMARY KEY NOT NULL CHECK(length(id) = 36),
        project_id TEXT NOT NULL REFERENCES projects(id),
        kind TEXT NOT NULL CHECK(kind IN ('video', 'audio'))
    )""",
    """CREATE TABLE representations (
        id TEXT PRIMARY KEY NOT NULL CHECK(length(id) = 36),
        asset_id TEXT NOT NULL REFERENCES assets(id),
        revision INTEGER NOT NULL CHECK(revision > 0),
        sha256 TEXT NOT NULL CHECK(length(sha256) = 64),
        size_bytes INTEGER NOT NULL CHECK(size_bytes > 0),
        UNIQUE(asset_id, revision)
    )""",
    """CREATE TABLE media_locations (
        id TEXT PRIMARY KEY NOT NULL CHECK(length(id) = 36),
        representation_id TEXT NOT NULL REFERENCES representations(id),
        locator TEXT NOT NULL,
        UNIQUE(representation_id, locator)
    )""",
    """CREATE TABLE recipe_revisions (
        id TEXT PRIMARY KEY NOT NULL CHECK(length(id) = 36),
        project_id TEXT NOT NULL REFERENCES projects(id),
        revision INTEGER NOT NULL CHECK(revision > 0),
        parent_id TEXT REFERENCES recipe_revisions(id),
        master_id TEXT NOT NULL REFERENCES representations(id),
        shots_json TEXT NOT NULL,
        profile_json TEXT NOT NULL,
        UNIQUE(project_id, revision)
    )""",
    """CREATE TABLE recipe_inputs (
        recipe_id TEXT NOT NULL REFERENCES recipe_revisions(id),
        representation_id TEXT NOT NULL REFERENCES representations(id),
        PRIMARY KEY(recipe_id, representation_id)
    )""",
    """CREATE TABLE tasks (
        id TEXT PRIMARY KEY NOT NULL CHECK(length(id) = 36),
        job_id TEXT NOT NULL UNIQUE REFERENCES jobs(id),
        kind TEXT NOT NULL CHECK(kind IN ('synthetic', 'export')),
        recipe_id TEXT REFERENCES recipe_revisions(id),
        state TEXT NOT NULL CHECK(state IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')),
        UNIQUE(id, job_id),
        CHECK((kind = 'synthetic' AND recipe_id IS NULL) OR
              (kind = 'export' AND recipe_id IS NOT NULL))
    )""",
)
_ATTEMPTS_V3 = """CREATE TABLE attempts (
        id TEXT PRIMARY KEY NOT NULL CHECK(length(id) = 36),
        job_id TEXT NOT NULL REFERENCES jobs(id),
        task_id TEXT NOT NULL,
        generation INTEGER NOT NULL CHECK(generation > 0),
        state TEXT NOT NULL CHECK(state IN ('running', 'succeeded', 'failed', 'cancelled', 'interrupted')),
        UNIQUE(job_id, generation),
        FOREIGN KEY(task_id, job_id) REFERENCES tasks(id, job_id)
    )"""
_ATTEMPTS_INDEX_V3 = "CREATE UNIQUE INDEX attempts_one_running_idx ON attempts(task_id) WHERE state = 'running'"
_SCHEMA_3 = _MIGRATION_1 + (_MIGRATION_2[0], _MIGRATION_2[2]) + _MEDIA_DDL + (
    _ATTEMPTS_V3, _ATTEMPTS_INDEX_V3,
)


# v4 is additive: historical v3 exports have no attributed execution contract.
_PUBLICATION_DDL = (
    """CREATE TABLE export_snapshots (
        task_id TEXT PRIMARY KEY NOT NULL REFERENCES tasks(id),
        document TEXT NOT NULL
    )""",
    """CREATE TABLE artifact_publications (
        attempt_id TEXT PRIMARY KEY NOT NULL REFERENCES attempts(id),
        job_id TEXT NOT NULL REFERENCES jobs(id),
        manifest_json TEXT NOT NULL,
        staging_token TEXT NOT NULL CHECK(length(staging_token) = 36),
        committed INTEGER NOT NULL CHECK(committed IN (0, 1))
    )""",
    "CREATE UNIQUE INDEX artifact_one_committed_idx ON artifact_publications(job_id) WHERE committed = 1",
)
_SCHEMA_4 = _SCHEMA_3 + _PUBLICATION_DDL


_IDENTITY_DDL = (
    """CREATE TABLE oidc_identities (
        issuer TEXT NOT NULL,
        subject TEXT NOT NULL,
        account_id TEXT NOT NULL REFERENCES accounts(id),
        PRIMARY KEY(issuer, subject),
        UNIQUE(account_id)
    )""",
)
_SCHEMA_5 = _SCHEMA_4 + _IDENTITY_DDL

# Explicit H3.2 opt-in, isolated DB only. Existing pilot stays schema 5.
_COMPANION_DDL = (
    """CREATE TABLE companion_tasks (
        task_id TEXT PRIMARY KEY NOT NULL REFERENCES tasks(id)
    )""",
    """CREATE TABLE companion_deliveries (
        attempt_id TEXT PRIMARY KEY NOT NULL REFERENCES attempts(id),
        request_id TEXT NOT NULL UNIQUE,
        envelope TEXT NOT NULL,
        receipt TEXT,
        location_id TEXT UNIQUE,
        CHECK((receipt IS NULL) = (location_id IS NULL))
    )""",
    """CREATE TABLE companion_grants (
        token_sha256 TEXT PRIMARY KEY NOT NULL CHECK(length(token_sha256) = 64),
        attempt_id TEXT NOT NULL REFERENCES companion_deliveries(attempt_id),
        operation TEXT NOT NULL CHECK(operation IN ('execute','receipt')),
        expires INTEGER NOT NULL,
        revoked INTEGER NOT NULL CHECK(revoked IN (0,1))
    )""",
)
_SCHEMA_6 = _SCHEMA_5 + _COMPANION_DDL

_CHANNEL_DDL = (
    """CREATE TABLE channel_devices (
        id TEXT PRIMARY KEY NOT NULL,
        owner_id TEXT NOT NULL REFERENCES accounts(id),
        project_id TEXT NOT NULL REFERENCES projects(id),
        origin TEXT NOT NULL,
        environment TEXT NOT NULL,
        revoked INTEGER NOT NULL CHECK(revoked IN (0,1))
    )""",
    """CREATE TABLE channel_credentials (
        fingerprint TEXT PRIMARY KEY NOT NULL CHECK(length(fingerprint)=64),
        device_id TEXT NOT NULL REFERENCES channel_devices(id),
        expires INTEGER NOT NULL,
        revoked INTEGER NOT NULL CHECK(revoked IN (0,1))
    )""",
    """CREATE UNIQUE INDEX channel_active_credential ON channel_credentials(device_id) WHERE revoked=0""",
    """CREATE TABLE channel_assignments (
        attempt_id TEXT PRIMARY KEY NOT NULL REFERENCES attempts(id),
        device_id TEXT NOT NULL REFERENCES channel_devices(id),
        request_id TEXT NOT NULL UNIQUE
    )""",
    """CREATE TABLE channel_nonces (
        fingerprint TEXT NOT NULL REFERENCES channel_credentials(fingerprint),
        nonce TEXT NOT NULL,
        PRIMARY KEY(fingerprint,nonce)
    )""",
)
_SCHEMA_7 = _SCHEMA_6 + _CHANNEL_DDL

_PAIRING_DDL = (
    """CREATE TABLE pairing_scope (
        singleton INTEGER PRIMARY KEY CHECK(singleton=1),
        origin TEXT NOT NULL,
        environment TEXT NOT NULL
    )""",
    """CREATE TABLE pairing_requests (
        code_hash TEXT PRIMARY KEY NOT NULL CHECK(length(code_hash)=64),
        fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64),
        start_nonce TEXT NOT NULL,
        expires INTEGER NOT NULL,
        owner_id TEXT REFERENCES accounts(id),
        session_hash TEXT,
        project_id TEXT REFERENCES projects(id),
        device_id TEXT,
        previous_fingerprint TEXT REFERENCES channel_credentials(fingerprint),
        confirmation_hash TEXT,
        confirm_nonce TEXT,
        UNIQUE(fingerprint,start_nonce),
        UNIQUE(fingerprint,confirm_nonce)
    )""",
)
_SCHEMA_8 = _SCHEMA_7 + _PAIRING_DDL

_LIFECYCLE_DDL = (
    """CREATE TABLE lifecycle_originals (
        location_id TEXT PRIMARY KEY NOT NULL,
        representation_id TEXT NOT NULL UNIQUE REFERENCES representations(id),
        device_id TEXT NOT NULL REFERENCES channel_devices(id),
        selection_id TEXT NOT NULL,
        UNIQUE(device_id,selection_id)
    )""",
    """CREATE TABLE lifecycle_nonces (
        fingerprint TEXT NOT NULL REFERENCES channel_credentials(fingerprint),
        nonce TEXT NOT NULL,
        issued_at INTEGER NOT NULL,
        PRIMARY KEY(fingerprint,nonce)
    )""",
    """CREATE TABLE lifecycle_clock (
        singleton INTEGER PRIMARY KEY CHECK(singleton=1),
        high_water INTEGER NOT NULL
    )""",
    """CREATE TABLE pairing_nonce_history (
        fingerprint TEXT NOT NULL,
        nonce TEXT NOT NULL,
        PRIMARY KEY(fingerprint,nonce)
    )""",
)
_SCHEMA_9 = _SCHEMA_8 + _LIFECYCLE_DDL

_INVITATION_DDL = (
    """CREATE TABLE remote_invitations (
        code_hash TEXT PRIMARY KEY NOT NULL CHECK(length(code_hash)=64),
        owner_id TEXT NOT NULL REFERENCES accounts(id),
        session_hash TEXT NOT NULL CHECK(length(session_hash)=64),
        project_id TEXT NOT NULL REFERENCES projects(id),
        device_id TEXT NOT NULL,
        previous_fingerprint TEXT REFERENCES channel_credentials(fingerprint),
        expires INTEGER NOT NULL,
        csr_sha256 TEXT,
        confirmation_hash TEXT,
        certificate_sha256 TEXT REFERENCES remote_issued_keys(fingerprint),
        certificate TEXT,
        confirmed INTEGER NOT NULL DEFAULT 0 CHECK(confirmed IN (0,1))
    )""",
    """CREATE TABLE remote_issued_keys (
        fingerprint TEXT PRIMARY KEY NOT NULL CHECK(length(fingerprint)=64),
        spki_sha256 TEXT NOT NULL UNIQUE CHECK(length(spki_sha256)=64),
        expires INTEGER NOT NULL
    )""",
)
_SCHEMA_10 = _SCHEMA_9 + _INVITATION_DDL

# H4.2 isolated MIX experiment. Fresh DB only; never rebuild live tasks,
# invalidate existing foreign keys or weaken the sealed H3 schema10 guard.
_MIX_DDL = (
    """CREATE TABLE mix_revisions (
        id TEXT PRIMARY KEY NOT NULL,
        project_id TEXT NOT NULL REFERENCES projects(id),
        revision INTEGER NOT NULL CHECK(revision > 0),
        parent_id TEXT REFERENCES mix_revisions(id),
        device_id TEXT NOT NULL REFERENCES channel_devices(id),
        plan TEXT NOT NULL,
        plan_sha256 TEXT NOT NULL CHECK(length(plan_sha256)=64),
        UNIQUE(project_id,revision)
    )""",
    """CREATE TABLE mix_tasks (
        task_id TEXT PRIMARY KEY NOT NULL REFERENCES tasks(id),
        mix_revision_id TEXT NOT NULL UNIQUE REFERENCES mix_revisions(id),
        representation_id TEXT UNIQUE REFERENCES representations(id),
        manifest_json TEXT,
        CHECK((representation_id IS NULL) = (manifest_json IS NULL))
    )""",
)

def _mix_schema(invitations):
    base = _SCHEMA_10 if invitations else _SCHEMA_9
    return tuple(s.replace("kind IN ('synthetic', 'export')","kind IN ('synthetic', 'export', 'mix')")
                   .replace("kind = 'synthetic' AND recipe_id IS NULL","kind IN ('synthetic', 'mix') AND recipe_id IS NULL")
                 if s.startswith("CREATE TABLE tasks (") else s for s in base) + _MIX_DDL


class SQLiteDatabase:
    def __init__(self, path: Path, *, enable_companion=False, enable_channel=False, pairing_scope=None, enable_lifecycle=False, enable_invitations=False, reopen_identity=None) -> None:
        if enable_invitations and not enable_lifecycle:
            raise StorageError("invitations require lifecycle")
        self._invitations_enabled = enable_invitations
        if enable_lifecycle and pairing_scope is None:
            raise StorageError("lifecycle requires pairing")
        self._lifecycle_enabled = enable_lifecycle
        if pairing_scope is not None and not enable_channel:
            raise StorageError("pairing requires channel")
        self._pairing_scope = pairing_scope
        if enable_channel and not enable_companion:
            raise StorageError("channel requires companion")
        self._companion_enabled = enable_companion
        self._channel_enabled = enable_channel
        self._path = Path(path)
        if not self._path.is_absolute() or not self._path.parent.is_dir():
            raise StorageError("database requires an absolute path and existing directory")
        self._reopen_identity = reopen_identity
        if reopen_identity is not None and (not enable_invitations or not isinstance(reopen_identity, tuple)
                or len(reopen_identity) != 2 or any(type(n) is not int or n < 0 for n in reopen_identity)):
            raise StorageError("explicit protected database identity required")
        self._initialize()

    def _open_connection(self) -> sqlite3.Connection:
        # Protected seam for isolated test instrumentation, not a wire/config
        # option. Preserve path, timeout and all checks in _connection.
        if self._reopen_identity is None:
            return sqlite3.connect(self._path, timeout=5.0)
        self._verify_reopen_file()
        connection = sqlite3.connect(self._path.as_uri() + "?mode=rw", uri=True, timeout=5.0)
        try:
            self._verify_reopen_file()
            return connection
        except BaseException:
            connection.close()
            raise

    def _verify_reopen_file(self):
        # Private slot, one trusted writer, no live replacement or symlink.
        # Pin is externally retained; this does not attest backup freshness.
        try:
            parent = self._path.parent.stat()
            info = self._path.lstat()
            if (os.name != "posix" or os.geteuid() == 0 or self._path.resolve() != self._path
                    or parent.st_uid != os.geteuid() or stat.S_IMODE(parent.st_mode) != 0o700
                    or not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                    or info.st_size == 0 or (info.st_dev, info.st_ino) != self._reopen_identity):
                raise StorageError("expected private pilot database unavailable")
        except OSError:
            raise StorageError("expected private pilot database unavailable") from None

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        connection = None
        try:
            connection = self._open_connection()
            connection.execute("PRAGMA synchronous = FULL")
            connection.execute("PRAGMA foreign_keys = ON")
            if connection.execute("PRAGMA foreign_keys").fetchone() != (1,):
                raise StorageError("foreign key enforcement unavailable")
            with connection:
                yield connection
        except sqlite3.Error:
            raise StorageError("SQLite operation failed") from None
        finally:
            if connection is not None:
                connection.close()

    def _initialize(self) -> None:
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            # A pinned database is never a request to initialize or migrate.
            # This guard MUST precede all schema branches, including MIX v0.
            if self._reopen_identity is not None:
                expected = 12 if getattr(self,"_mix_enabled",False) else 10
                if version != expected:
                    raise StorageError(f"pilot reopening requires existing schema{expected}")
            if getattr(self,"_mix_enabled",False):
                expected = 12 if self._invitations_enabled else 11
                ddl = _mix_schema(self._invitations_enabled)
                if version == 0:
                    if connection.execute("SELECT 1 FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' LIMIT 1").fetchone():
                        raise StorageError("MIX needs empty laboratory database")
                    for statement in ddl:
                        connection.execute(statement)
                    connection.execute("INSERT INTO pairing_scope VALUES (1,?,?)",self._pairing_scope)
                    connection.execute("INSERT INTO lifecycle_clock VALUES (1,0)")
                    connection.execute("PRAGMA user_version = "+str(expected))
                elif version != expected:
                    raise StorageError("MIX requires fresh or same-profile laboratory database")
                self._validate_schema(connection,ddl)
                if (connection.execute("PRAGMA foreign_key_check").fetchone() or
                    connection.execute("SELECT origin,environment FROM pairing_scope WHERE singleton=1").fetchone()!=self._pairing_scope):
                    raise StorageError("incompatible MIX laboratory scope")
                # On protected reopen, check stored pages and indices too.
                # No repair, migration or automatic recovery of authority.
                if self._reopen_identity is not None and connection.execute(
                        "PRAGMA integrity_check").fetchall() != [("ok",)]:
                    raise StorageError("invalid protected MIX database integrity")
                return
            if version == 0:
                if connection.execute(
                    "SELECT 1 FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' LIMIT 1"
                ).fetchone():
                    raise StorageError("refusing nonempty unversioned database")
                for statement in _MIGRATION_1:
                    connection.execute(statement)
                connection.execute("PRAGMA user_version = 1")
                version = 1
            if version == 1:
                self._validate_schema(connection, _MIGRATION_1)
                if connection.execute("PRAGMA foreign_key_check").fetchone():
                    raise StorageError("invalid foreign keys in source database")
                for statement in _MIGRATION_2:
                    connection.execute(statement)
                connection.execute("PRAGMA user_version = 2")
                self._validate_schema(connection, _MIGRATION_1 + _MIGRATION_2)
                if connection.execute("PRAGMA foreign_key_check").fetchone():
                    raise StorageError("invalid foreign keys in migrated database")
                version = 2
            if version == 2:
                self._validate_schema(connection, _MIGRATION_1 + _MIGRATION_2)
                if connection.execute("PRAGMA foreign_key_check").fetchone():
                    raise StorageError("invalid foreign keys in source database")
                for statement in _MEDIA_DDL:
                    connection.execute(statement)
                for job_id, state in connection.execute("SELECT id, state FROM jobs").fetchall():
                    connection.execute(
                        "INSERT INTO tasks(id, job_id, kind, state) VALUES (?, ?, 'synthetic', ?)",
                        (str(uuid4()), job_id, state),
                    )
                connection.execute("DROP INDEX attempts_one_running_idx")
                connection.execute("ALTER TABLE attempts RENAME TO attempts_v2")
                connection.execute(_ATTEMPTS_V3)
                connection.execute(
                    "INSERT INTO attempts(id, job_id, task_id, generation, state) "
                    "SELECT a.id, a.job_id, t.id, a.generation, a.state "
                    "FROM attempts_v2 a JOIN tasks t ON t.job_id = a.job_id"
                )
                connection.execute("DROP TABLE attempts_v2")
                connection.execute(_ATTEMPTS_INDEX_V3)
                connection.execute("PRAGMA user_version = 3")
                self._validate_schema(connection, _SCHEMA_3)
                if connection.execute("PRAGMA foreign_key_check").fetchone():
                    raise StorageError("invalid foreign keys in migrated database")
                version = 3
            if version == 3:
                self._validate_schema(connection, _SCHEMA_3)
                if connection.execute("PRAGMA foreign_key_check").fetchone():
                    raise StorageError("invalid foreign keys in source database")
                for statement in _PUBLICATION_DDL:
                    connection.execute(statement)
                connection.execute("PRAGMA user_version = 4")
                self._validate_schema(connection, _SCHEMA_4)
                if connection.execute("PRAGMA foreign_key_check").fetchone():
                    raise StorageError("invalid foreign keys in migrated database")
                version = 4
            if version == 4:
                self._validate_schema(connection, _SCHEMA_4)
                if connection.execute("PRAGMA foreign_key_check").fetchone():
                    raise StorageError("invalid foreign keys in source database")
                for statement in _IDENTITY_DDL:
                    connection.execute(statement)
                connection.execute("PRAGMA user_version = 5")
                self._validate_schema(connection, _SCHEMA_5)
                if connection.execute("PRAGMA foreign_key_check").fetchone():
                    raise StorageError("invalid foreign keys in migrated database")
                version = 5
            if version == SCHEMA_VERSION:
                self._validate_schema(connection, _SCHEMA_5)
                if self._companion_enabled:
                    for statement in _COMPANION_DDL:
                        connection.execute(statement)
                    connection.execute("PRAGMA user_version = 6")
                    version = 6
            if version == 6 and self._companion_enabled:
                self._validate_schema(connection, _SCHEMA_6)
                if connection.execute("PRAGMA foreign_key_check").fetchone():
                    raise StorageError("invalid foreign keys in companion database")
                if self._channel_enabled:
                    for statement in _CHANNEL_DDL:
                        connection.execute(statement)
                    connection.execute("PRAGMA user_version = 7")
                    version = 7
            if version == 7 and self._channel_enabled:
                self._validate_schema(connection, _SCHEMA_7)
                if connection.execute("PRAGMA foreign_key_check").fetchone():
                    raise StorageError("invalid channel foreign keys")
                if self._pairing_scope is not None:
                    # Operator-enrolled H3.3 credentials are not OIDC consent.
                    if connection.execute("SELECT 1 FROM channel_devices LIMIT 1").fetchone():
                        raise StorageError("refusing adoption of unpaired devices")
                    for statement in _PAIRING_DDL:
                        connection.execute(statement)
                    connection.execute("INSERT INTO pairing_scope VALUES (1,?,?)",self._pairing_scope)
                    connection.execute("PRAGMA user_version = 8")
                    version = 8
            if version == 8 and self._pairing_scope is not None:
                self._validate_schema(connection, _SCHEMA_8)
                if (connection.execute("PRAGMA foreign_key_check").fetchone() or
                    connection.execute("SELECT origin,environment FROM pairing_scope WHERE singleton=1").fetchone()
                    != self._pairing_scope):
                    raise StorageError("incompatible pairing scope")
                if self._lifecycle_enabled:
                    for statement in _LIFECYCLE_DDL:
                        connection.execute(statement)
                    connection.execute("INSERT INTO lifecycle_clock VALUES (1,0)")
                    connection.execute("PRAGMA user_version = 9")
                    version = 9
            if version == 9 and self._lifecycle_enabled:
                self._validate_schema(connection, _SCHEMA_9)
                if (connection.execute("PRAGMA foreign_key_check").fetchone() or
                    connection.execute("SELECT origin,environment FROM pairing_scope WHERE singleton=1").fetchone()
                    != self._pairing_scope):
                    raise StorageError("incompatible lifecycle scope")
                if self._invitations_enabled:
                    for statement in _INVITATION_DDL:
                        connection.execute(statement)
                    connection.execute("PRAGMA user_version = 10")
                    version = 10
            if version == 10 and self._invitations_enabled:
                self._validate_schema(connection, _SCHEMA_10)
                if (connection.execute("PRAGMA foreign_key_check").fetchone() or
                    connection.execute("SELECT origin,environment FROM pairing_scope WHERE singleton=1").fetchone()
                    != self._pairing_scope):
                    raise StorageError("incompatible invitation scope")
            elif (version not in (SCHEMA_VERSION,6,7,8,9)
                  or (version == 9 and not self._lifecycle_enabled)
                  or (version == 6 and not self._companion_enabled)
                  or (version == 7 and not self._channel_enabled)
                  or (version == 8 and self._pairing_scope is None)):
                raise StorageError("unsupported database schema version")

    @staticmethod
    def _validate_schema(connection: sqlite3.Connection, ddl: tuple[str, ...]) -> None:
        actual = connection.execute(
            "SELECT sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'"
        ).fetchall()
        if set(actual) != {(statement,) for statement in ddl}:
            raise StorageError("incompatible database schema")
