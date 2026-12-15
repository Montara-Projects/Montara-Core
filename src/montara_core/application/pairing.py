"""Explicit two-sided pairing, using authenticated browser session and mTLS peer."""
import re
from hashlib import sha256
from montara_core.domain.channel import fingerprint, validate_origin_environment, ChannelDenied
from montara_core.domain.projects import InvalidValue, validate_id
from montara_core.domain.jobs import AttemptRef, validate_key
from montara_core.application.identity import Session

PAIR_TTL = 300
PAIR_CAPACITY = 4096
CREDENTIAL_TTL = 86400
SONG_CREDENTIAL_TTL = 7 * 86400
MAX_DEVICES = 8


def pairing_binding(origin,environment):
    validate_origin_environment(origin,environment)
    return origin,environment


def secret_hash(value):
    if not isinstance(value,str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}",value):
        raise InvalidValue("invalid pairing value")
    return sha256(value.encode("ascii")).hexdigest()


class PairingService:
    def __init__(self,store,origin,environment,*,lifecycle=False,certificate_issuer=None):
        self._certificate_issuer=certificate_issuer
        self._lifecycle=lifecycle
        self._store=store
        self.origin=origin
        self.environment=environment

    def device_request(self,certificate_sha256,operation,body):
        # Only called with actual TLS peer fingerprint by channel adapter.
        cert=fingerprint(certificate_sha256)
        if not isinstance(body,dict):
            raise InvalidValue("invalid request")
        if operation=="pair-start" and set(body)=={"nonce"}:
            validate_id(body["nonce"])
            return self._store.start_pairing(cert,body["nonce"])
        if operation=="pair-confirm" and set(body)=={"nonce","code","confirmation"}:
            validate_id(body["nonce"])
            return self._store.confirm_pairing(cert,body["nonce"],secret_hash(body["code"]),
                                                secret_hash(body["confirmation"]))
        raise InvalidValue("invalid pairing request")

    def browser_request(self,session,operation,body):
        # The browser adapter has already verified OIDC session, exact Origin,
        # and N1 context. The device NEVER receives this object or its cookie.
        if not isinstance(session,Session) or not isinstance(body,dict):
            raise ChannelDenied("session required")
        actor=session.account
        validate_id(actor)
        context=secret_hash(session.context)
        if self._certificate_issuer is not None and operation in ("invite","invite-approve","invite-recovery-status","invite-recover"):
            from montara_core.application.invitations import invitation_browser_request
            return invitation_browser_request(self._store,self._certificate_issuer,actor,context,operation,body)
        if operation=="pair-preview" and set(body)=={"code"}:
            return self._store.preview_pairing(actor,context,secret_hash(body["code"]))
        if operation=="pair-approve" and set(body)=={"code","fingerprint","project_id","consent","rotate_device_id"}:
            if body["consent"] is not True:
                raise ChannelDenied("consent required")
            validate_id(body["project_id"])
            if body["rotate_device_id"] is not None:
                validate_id(body["rotate_device_id"])
            return self._store.approve_pairing(actor,context,secret_hash(body["code"]),
                fingerprint(body["fingerprint"]),body["project_id"],body["rotate_device_id"])
        if self._lifecycle and operation in ("save-mix-recipe","get-mix-recipe","create-mix-job"):
            return self._store.mix_owner_request(actor,operation,body)
        if self._lifecycle and operation in ("save-recipe","save-frame-recipe","create-job","claim"):
            return self._store.lifecycle_owner_request(actor,operation,body)
        if operation=="revoke" and set(body)=={"device_id","consent"}:
            if body["consent"] is not True:
                raise ChannelDenied("consent required")
            validate_id(body["device_id"])
            self._store.revoke_channel(actor,body["device_id"])
            return {"revoked":True}
        if operation=="assign" and set(body)=={"device_id","ref","request_id","consent"}:
            if body["consent"] is not True:
                raise ChannelDenied("consent required")
            validate_id(body["device_id"])
            validate_key(body["request_id"])
            ref=body["ref"]
            if not isinstance(ref,dict) or set(ref)!={"job_id","id","generation","task_id"} or ref["task_id"] is None:
                raise InvalidValue("invalid attempt reference")
            self._store.assign_channel(actor,AttemptRef(**ref),body["device_id"],body["request_id"])
            return {"assigned":True}
        raise InvalidValue("invalid pairing request")
