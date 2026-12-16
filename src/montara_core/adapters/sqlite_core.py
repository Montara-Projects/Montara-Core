"""Compose the existing project and job adapters over one SQLite lifecycle."""
from pathlib import Path
from threading import Lock
from montara_core.domain.projects import validate_id
from montara_core.domain.companion import SONG_DEFAULT_ORIGINAL_BYTES
from montara_core.application.pairing import CREDENTIAL_TTL, SONG_CREDENTIAL_TTL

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
                 artifact_root: Path | None = None, pilot=None, fixture_bank=None, *, enable_companion=False, enable_channel=False, pairing_scope=None, enable_lifecycle=False, enable_invitations=False, reopen_identity=None, enable_frame_recipes=False, enable_mix=False, song_scopes=(), song_original_bytes=SONG_DEFAULT_ORIGINAL_BYTES, credential_ttl=CREDENTIAL_TTL) -> None:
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
        # Trusted composition only: (owner, project, device, fixed historical bytes).
        if (type(song_scopes) is not tuple or len(song_scopes)>2 or
                type(song_original_bytes) is not int or not 0<song_original_bytes<=2**53-1 or
                type(credential_ttl) is not int or credential_ttl not in (CREDENTIAL_TTL, SONG_CREDENTIAL_TTL)):
            raise ValueError("invalid private product policy")
        if (song_scopes or credential_ttl==SONG_CREDENTIAL_TTL) and not (enable_mix and enable_invitations):
            raise ValueError("product policy requires isolated issued MIX credentials")
        self._song_scopes = {}
        for row in song_scopes:
            if type(row) is not tuple or len(row)!=4:
                raise ValueError("invalid song scope")
            owner,project,device,historical=row
            for value in (owner,project,device):
                validate_id(value)
            if (type(historical) is not int or not 0<=historical<=2**53-1-song_original_bytes or
                    (owner,project,device) in self._song_scopes or
                    any(owner==k[0] or project==k[1] or device==k[2] for k in self._song_scopes)):
                raise ValueError("invalid song history budget")
            self._song_scopes[(owner,project,device)] = historical
        self._song_original_bytes = song_original_bytes
        self._credential_ttl = credential_ttl
        self._song_ready = {}
        self._mix_ready = {}
        self._frame_enabled = enable_frame_recipes is True
        self._frame_ready = {}
        self._frame_ready_lock = Lock()
        super().__init__(path, enable_companion=enable_companion, enable_channel=enable_channel, pairing_scope=pairing_scope, enable_lifecycle=enable_lifecycle, enable_invitations=enable_invitations, reopen_identity=reopen_identity)

    def song_budget(self, actor, project, device):
        if (actor,project,device) in self._song_scopes:
            return self._song_original_bytes
        return None

    def song_quota(self, actor, project, device):
        budget=self.song_budget(actor,project,device)
        return None if budget is None else self._song_scopes[(actor,project,device)]+budget
