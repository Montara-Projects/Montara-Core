"""Portable H3.2 values, independent of transport and local filesystem."""
from hashlib import sha256
from urllib.parse import urlsplit

from montara_core.domain.execution import canonical_json
from montara_core.domain.projects import InvalidValue, validate_id
from montara_core.domain.jobs import AttemptRef, validate_key

PROTOCOL = 1
CAPABILITY = "export.stage-engineering-v0"
PROFILE = "stage-engineering-v0"
FRAME_CAPABILITY = "export.stage-frame-v1"
FRAME_PROFILE = "stage-frame-v1"
SONG_FRAME_PROFILE = "stage-frame-song-v1"
SONG_CAPABILITY = "song.full.v1"
SONG_MAX_CANDIDATE_BYTES = 2 * 1024**3
SONG_DEFAULT_ORIGINAL_BYTES = 8 * 1024**3
MAX_TTL = 300
MAX_CANDIDATE_BYTES = 256 * 1024 * 1024


def envelope_digest(envelope):
    return sha256(canonical_json(envelope).encode("utf-8")).hexdigest()


def validate_scope(actor, ref, device_id, origin, environment):
    validate_id(actor)
    validate_id(device_id)
    if not isinstance(ref, AttemptRef) or ref.task_id is None:
        raise InvalidValue("exact export attempt required")
    validate_key(environment)
    if not isinstance(origin, str) or len(origin) > 256:
        raise InvalidValue("exact origin required")
    try:
        parsed = urlsplit(origin)
        port = parsed.port
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
                or parsed.password is not None or origin != "https://" + parsed.netloc
                or any(ord(c) < 33 or ord(c) > 126 for c in origin)):
            raise ValueError()
    except ValueError:
        raise InvalidValue("exact HTTPS origin required") from None


def validate_clock(now, ttl=None):
    if type(now) is not int or not 0 <= now <= 2**62:
        raise InvalidValue("invalid trusted clock")
    if ttl is not None and (type(ttl) is not int or not 1 <= ttl <= MAX_TTL):
        raise InvalidValue("invalid grant duration")
