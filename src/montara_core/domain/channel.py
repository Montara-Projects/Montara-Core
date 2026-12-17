"""H3.3 channel identity and negotiation; no cryptographic primitives invented."""
from dataclasses import dataclass, field
import re
from montara_core.domain.projects import InvalidValue, validate_id
from montara_core.domain.jobs import validate_key
from montara_core.domain.companion import CAPABILITY, PROTOCOL, FRAME_CAPABILITY, SONG_CAPABILITY
from urllib.parse import urlsplit
from montara_core.domain.mix import MIX_CAPABILITY

CAPABILITIES = frozenset((CAPABILITY, "relink.sha256.v1", "receipt.v1"))
LIFECYCLE = "lifecycle.v1"
NONCE_WINDOW = 120
MAX_NONCES = 4096
MAX_BODY = 64 * 1024
MAX_CREDENTIAL_SECONDS = 86400 * 30


class ChannelDenied(RuntimeError):
    """No authenticated authority for the operation."""


class ChannelReplay(ChannelDenied):
    """Nonce already consumed or credential capacity exhausted."""


@dataclass(frozen=True)
class Peer:
    fingerprint: str
    actor: str
    device_id: str
    project: str
    origin: str
    environment: str
    # Negotiated by the trusted transport adapter for this request, not
    # identity. Equality continues to compare the persistent peer binding.
    capabilities: frozenset[str] = field(default_factory=frozenset, compare=False)

    def scope(self):
        return {"owner":self.actor,"device":self.device_id,"project":self.project,
                "origin":self.origin,"environment":self.environment}


def fingerprint(value):
    if not isinstance(value,str) or not re.fullmatch(r"[0-9a-f]{64}",value):
        raise InvalidValue("invalid certificate fingerprint")
    return value


def validate_binding(actor, project, device_id, origin, environment):
    for value in (actor,project,device_id):
        validate_id(value)
    validate_origin_environment(origin,environment)


def validate_origin_environment(origin, environment):
    validate_key(environment)
    if not isinstance(origin,str) or len(origin)>256:
        raise InvalidValue("invalid origin")
    try:
        parsed=urlsplit(origin)
        _=parsed.port
        if (parsed.scheme!="https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or origin!="https://"+parsed.netloc
            or any(ord(c)<33 or ord(c)>126 for c in origin)):
            raise ValueError()
    except ValueError:
        raise InvalidValue("invalid origin") from None


def negotiate(low, high, offered, *, lifecycle=False, frame_recipes=False, mix_enabled=False, full_song=False):
    if (type(low) is not int or type(high) is not int or not 1<=low<=PROTOCOL<=high<=65535
        or not isinstance(offered,list) or len(offered)>32
        or any(not isinstance(v,str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,80}",v) for v in offered)
        or len(set(offered))!=len(offered)):
        raise InvalidValue("invalid negotiation")
    supported = CAPABILITIES | ({LIFECYCLE} if lifecycle else set())
    if lifecycle and frame_recipes and (CAPABILITIES | {LIFECYCLE}).issubset(offered):
        supported |= {FRAME_CAPABILITY}
    if lifecycle and mix_enabled and (CAPABILITIES | {LIFECYCLE}).issubset(offered):
        supported |= {MIX_CAPABILITY}
    if full_song and frame_recipes and mix_enabled and lifecycle and (CAPABILITIES | {LIFECYCLE, MIX_CAPABILITY}).issubset(offered):
        supported |= {SONG_CAPABILITY}
    return sorted(supported.intersection(offered))
