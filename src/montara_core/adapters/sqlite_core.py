"""Compose the existing project and job adapters over one SQLite lifecycle."""
from pathlib import Path

from montara_core.adapters.local_media import LocalMedia
from montara_core.adapters.sqlite_jobs import SQLiteJobStore
from montara_core.adapters.sqlite_media import SQLiteMediaStore
from montara_core.adapters.sqlite_projects import SQLiteProjectStore
from montara_core.adapters.sqlite_publication import SQLitePublicationStore
from montara_core.adapters.sqlite_identity import SQLiteIdentityStore
from montara_core.adapters.sqlite_companion import SQLiteCompanionStore
from montara_core.adapters.sqlite_channel import SQLiteChannelStore
from montara_core.adapters.sqlite_pairing import SQLitePairingStore
from montara_core.adapters.sqlite_lifecycle import SQLiteLifecycleStore
from montara_core.adapters.sqlite_invitations import SQLiteInvitationStore


class SQLiteCoreStore(SQLiteProjectStore, SQLiteJobStore, SQLiteMediaStore, SQLitePublicationStore, SQLiteIdentityStore, SQLiteCompanionStore, SQLiteChannelStore, SQLitePairingStore, SQLiteLifecycleStore, SQLiteInvitationStore):
    """All ports share one initialized database; no new persistence authority."""

    def __init__(self, path: Path, local: LocalMedia | None = None,
                 artifact_root: Path | None = None, pilot=None, fixture_bank=None, *, enable_companion=False, enable_channel=False, pairing_scope=None, enable_lifecycle=False, enable_invitations=False, reopen_identity=None) -> None:
        self._local = local
        self._artifact_root = artifact_root
        self._pilot = pilot
        self._fixture_bank = fixture_bank
        super().__init__(path, enable_companion=enable_companion, enable_channel=enable_channel, pairing_scope=pairing_scope, enable_lifecycle=enable_lifecycle, enable_invitations=enable_invitations, reopen_identity=reopen_identity)
