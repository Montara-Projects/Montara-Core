"""Compose the existing project and job adapters over one SQLite lifecycle."""
from pathlib import Path
from threading import Lock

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
from montara_core.adapters.sqlite_mix import SQLiteMixStore


class SQLiteCoreStore(SQLiteProjectStore, SQLiteJobStore, SQLiteMediaStore, SQLitePublicationStore, SQLiteIdentityStore, SQLiteCompanionStore, SQLiteChannelStore, SQLitePairingStore, SQLiteLifecycleStore, SQLiteInvitationStore, SQLiteMixStore):
    """All ports share one initialized database; no new persistence authority."""

    def __init__(self, path: Path, local: LocalMedia | None = None,
                 artifact_root: Path | None = None, pilot=None, fixture_bank=None, *, enable_companion=False, enable_channel=False, pairing_scope=None, enable_lifecycle=False, enable_invitations=False, reopen_identity=None, enable_frame_recipes=False, enable_mix=False) -> None:
        self._local = local
        self._artifact_root = artifact_root
        self._pilot = pilot
        self._fixture_bank = fixture_bank
        if enable_frame_recipes and not (enable_lifecycle and pairing_scope is not None and enable_channel and enable_companion):
            raise ValueError("frame recipes require isolated lifecycle")
        if enable_mix and not (enable_frame_recipes and enable_lifecycle and pairing_scope is not None
                               and pilot is None):
            raise ValueError("MIX requires isolated frame laboratory")
        if enable_mix and reopen_identity is not None and not enable_invitations:
            raise ValueError("protected MIX requires isolated certificate issuer")
        self._mix_enabled = enable_mix is True
        self._mix_ready = {}
        self._frame_enabled = enable_frame_recipes is True
        self._frame_ready = {}
        self._frame_ready_lock = Lock()
        super().__init__(path, enable_companion=enable_companion, enable_channel=enable_channel, pairing_scope=pairing_scope, enable_lifecycle=enable_lifecycle, enable_invitations=enable_invitations, reopen_identity=reopen_identity)
