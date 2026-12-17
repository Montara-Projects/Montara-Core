"""Internal development composition boundary, not a public or authenticated API."""
from dataclasses import dataclass

from montara_core.adapters.sqlite_core import SQLiteCoreStore
from montara_core.application.jobs import JobService
from montara_core.application.companion import CompanionService
from montara_core.application.channel import ChannelService
from montara_core.application.pairing import PairingService, pairing_binding
from montara_core.application.identity import IdentityStore
from montara_core.application.media import MediaService
from montara_core.application.publication import PublicationService
from montara_core.adapters.local_media import LocalMedia
from montara_core.domain.pilot import MAX_FILE_BYTES
from montara_core.domain.companion import SONG_DEFAULT_ORIGINAL_BYTES
from montara_core.application.pairing import CREDENTIAL_TTL
from montara_core.application.ports import StorageError
from montara_core.application.projects import ProjectService
from montara_core.bootstrap.config import Config, ConfigError, validate_roots, validate_artifact_root, validate_fixture_bank_root


@dataclass(frozen=True)
class CoreServices:
    """Trusted in-process callers only; no actor claims from untrusted input."""

    projects: ProjectService
    jobs: JobService
    media: MediaService
    publication: PublicationService
    identity: IdentityStore
    companion: CompanionService | None = None
    channel: ChannelService | None = None
    pairing: PairingService | None = None


def build_core(config: Config, *, enable_companion=False, enable_channel=False, pairing_environment=None, enable_lifecycle=False, certificate_issuer=None, reopen_identity=None, enable_frame_recipes=False, enable_mix=False, song_scopes=(), song_original_bytes=SONG_DEFAULT_ORIGINAL_BYTES, credential_ttl=CREDENTIAL_TTL) -> CoreServices:
    pairing_scope = None
    if pairing_environment is not None:
        if not (enable_companion and enable_channel and config.oidc is not None) or config.pilot is not None:
            raise StorageError("pairing requires isolated OIDC and channel")
        pairing_scope = pairing_binding(config.oidc.public_origin,pairing_environment)
    if certificate_issuer is not None and (not enable_lifecycle or pairing_scope is None
            or not callable(getattr(certificate_issuer,"inspect",None))
            or not callable(getattr(certificate_issuer,"issue",None))):
        raise StorageError("isolated lifecycle certificate issuer required")
    if enable_frame_recipes and not (enable_lifecycle and pairing_scope is not None):
        raise StorageError("frame recipes require isolated lifecycle")
    if enable_lifecycle and pairing_scope is None:
        raise StorageError("lifecycle requires isolated pairing")
    if enable_channel and not enable_companion:
        raise StorageError("channel requires companion")
    if enable_companion and (config.pilot is not None or (config.oidc is not None and pairing_scope is None)):
        raise StorageError("companion authority is isolated in-process only")
    if config.sqlite_path is None:
        raise StorageError("Core storage is not configured")
    if (config.media_root is None) != (config.workspace_root is None):
        raise StorageError("media roots must be configured together")
    local = None
    if config.media_root is not None:
        try:
            validate_roots(config.sqlite_path, config.media_root, config.workspace_root)
        except ConfigError as exc:
            raise StorageError("invalid local media roots") from exc
        local = LocalMedia(config.media_root, config.workspace_root,
                           max_bytes=MAX_FILE_BYTES if config.pilot else None)
    if config.artifact_root is not None:
        if local is None:
            raise StorageError("artifact root requires media and workspace roots")
        try:
            validate_artifact_root(config.sqlite_path, config.media_root, config.workspace_root,
                                   config.artifact_root)
        except ConfigError as exc:
            raise StorageError("invalid artifact root") from exc
    fixture_bank = None
    if config.pilot and config.pilot.fixture_bank_root is not None:
        if config.oidc is None or local is None or config.artifact_root is None:
            raise StorageError("fixture bank requires authenticated pilot and private roots")
        try:
            validate_fixture_bank_root(config.sqlite_path, config.media_root, config.workspace_root,
                                       config.artifact_root, config.pilot)
        except ConfigError:
            raise StorageError("invalid fixture bank root") from None
        from montara_core.adapters.local_fixture import LocalFixtureBank
        fixture_bank = LocalFixtureBank(config.pilot.fixture_bank_root, config.media_root)
    store = SQLiteCoreStore(config.sqlite_path, local=local, artifact_root=config.artifact_root,
                            pilot=config.pilot, fixture_bank=fixture_bank, enable_companion=enable_companion, enable_channel=enable_channel, pairing_scope=pairing_scope, enable_lifecycle=enable_lifecycle, enable_invitations=certificate_issuer is not None, reopen_identity=reopen_identity, enable_frame_recipes=enable_frame_recipes, enable_mix=enable_mix, song_scopes=song_scopes, song_original_bytes=song_original_bytes, credential_ttl=credential_ttl)
    media = MediaService(store)
    pairing = PairingService(store,*pairing_scope,lifecycle=enable_lifecycle,certificate_issuer=certificate_issuer) if pairing_scope is not None else None
    return CoreServices(ProjectService(store), JobService(store), media,
                        PublicationService(store, media), store,
                        CompanionService(store) if enable_companion else None,
                        ChannelService(store,pairing=pairing,lifecycle=enable_lifecycle,frame_recipes=enable_frame_recipes,mix_enabled=enable_mix,full_song=bool(song_scopes)) if enable_channel else None,
                        pairing)
