"""Trusted operator and authenticated device protocol. No HTTP actor/clock claims."""
import time
from dataclasses import replace
from montara_core.domain.channel import (CAPABILITIES, ChannelDenied, MAX_CREDENTIAL_SECONDS,
    fingerprint, validate_binding, negotiate, LIFECYCLE)
from montara_core.domain.companion import CAPABILITY, PROTOCOL, FRAME_CAPABILITY, SONG_CAPABILITY
from montara_core.domain.jobs import AttemptRef, validate_key
from montara_core.domain.mix import MIX_CAPABILITY
from montara_core.domain.projects import validate_id, InvalidValue

FIELDS = {
    "hello": {"protocol_min","protocol_max","capabilities"},
    "issue-execution": {"protocol","capabilities","ref","request_id"},
    "authorize-execution": {"protocol","capabilities","ref","grant","envelope_sha256"},
    "commit": {"protocol","capabilities","ref","grant","envelope_sha256","candidate_manifest","location_id"},
    "issue-receipt": {"protocol","capabilities","ref","request_id"},
    "read-receipt": {"protocol","capabilities","ref","grant"},
}


class ChannelService:
    def __init__(self,store,*,pairing=None,lifecycle=False,frame_recipes=False,mix_enabled=False, full_song=False):
        self._store=store
        self._pairing=pairing
        self._lifecycle=lifecycle
        self._frame_recipes=frame_recipes is True
        self._mix_enabled=mix_enabled is True
        self._full_song=full_song is True

    @property
    def lifecycle_enabled(self):
        return self._lifecycle

    @staticmethod
    def _expiry(expires_at, consent):
        now=int(time.time())
        if consent is not True or type(expires_at) is not int or not now<expires_at<=now+MAX_CREDENTIAL_SECONDS:
            raise InvalidValue("explicit consent and bounded credential expiry required")

    def enroll(self,actor,project,device_id,origin,environment,certificate_sha256,expires_at,*,consent=False):
        validate_binding(actor,project,device_id,origin,environment)
        self._expiry(expires_at,consent)
        self._store.enroll_channel(actor,project,device_id,origin,environment,fingerprint(certificate_sha256),expires_at)

    def rotate(self,actor,device_id,certificate_sha256,expires_at,*,consent=False):
        validate_id(actor)
        validate_id(device_id)
        self._expiry(expires_at,consent)
        self._store.rotate_channel(actor,device_id,fingerprint(certificate_sha256),expires_at)

    def revoke(self,actor,device_id):
        validate_id(actor)
        validate_id(device_id)
        self._store.revoke_channel(actor,device_id)

    def assign(self,actor,ref,device_id,request_id):
        validate_id(actor)
        validate_id(device_id)
        if not isinstance(ref,AttemptRef) or ref.task_id is None:
            raise InvalidValue("exact attempt required")
        validate_key(request_id)
        self._store.assign_channel(actor,ref,device_id,request_id)

    def dispatch(self,certificate_sha256,operation,body):
        # The fingerprint comes ONLY from a TLS-verified socket in the HTTP adapter.
        if self._pairing is not None and operation in ("pair-start","pair-confirm"):
            return self._pairing.device_request(certificate_sha256,operation,body)
        extensions={
            "discover":{"protocol","capabilities"},
            "status":{"protocol","capabilities","ref"},
            "register-original":{"protocol","capabilities","selection_id","kind","role","sha256","size_bytes","consent"},
        }
        if self._mix_enabled:
            extensions.update({"read-mix-binding":{"protocol","capabilities","mix_revision_id"},
                               "read-preview":{"protocol","capabilities","recipe_revision_id"}})
        fields=FIELDS.get(operation)
        if self._lifecycle and operation in extensions:
            fields=extensions[operation]
        if fields is None or not isinstance(body,dict):
            raise InvalidValue("invalid request schema")
        timed="issued_at" in body
        if set(body)!=fields|{"nonce"}|({"issued_at"} if timed else set()):
            raise InvalidValue("invalid request schema")
        if operation=="hello":
            caps=negotiate(body["protocol_min"],body["protocol_max"],body["capabilities"],lifecycle=self._lifecycle,frame_recipes=self._frame_recipes,mix_enabled=self._mix_enabled,full_song=self._full_song)
        else:
            caps=negotiate(body["protocol"],body["protocol"],body["capabilities"],lifecycle=self._lifecycle,frame_recipes=self._frame_recipes,mix_enabled=self._mix_enabled,full_song=self._full_song)
        if ({FRAME_CAPABILITY,MIX_CAPABILITY,SONG_CAPABILITY}.intersection(caps)) and not timed:
            raise ChannelDenied("frame capability requires timed lifecycle request")
        if (timed and LIFECYCLE not in caps) or (operation in extensions and (not timed or LIFECYCLE not in caps)):
            raise ChannelDenied("lifecycle capability required")
        validate_id(body["nonce"])
        cert=fingerprint(certificate_sha256)
        peer=(self._store.consume_lifecycle_nonce(cert,body["nonce"],body["issued_at"]) if timed
              else self._store.consume_channel_nonce(cert,body["nonce"]))
        if SONG_CAPABILITY in caps and self._store.song_budget(peer.actor,peer.project,peer.device_id) is None:
            caps.remove(SONG_CAPABILITY)
        peer = replace(peer, capabilities=frozenset(caps))
        if operation=="hello":
            if self._frame_recipes:
                self._store.note_frame_hello(peer)
            return {"protocol":PROTOCOL,"capabilities":caps,"scope":peer.scope()}
        if operation in extensions:
            if operation in ("read-mix-binding","read-preview"):
                if MIX_CAPABILITY not in caps:
                    raise ChannelDenied("MIX capability missing")
                if operation=="read-mix-binding":
                    return self._store.read_mix_binding(peer,body["mix_revision_id"])
                return self._store.read_preview(peer,body["recipe_revision_id"])
            if operation=="register-original":
                if not {"relink.sha256.v1",LIFECYCLE}.issubset(caps):
                    raise ChannelDenied("capability missing")
                return self._store.register_lifecycle_original(peer,body)
            if not {CAPABILITY,"relink.sha256.v1",LIFECYCLE}.issubset(caps):
                raise ChannelDenied("capability missing")
            if operation=="discover":
                return self._store.discover_lifecycle(peer)
            ref=body["ref"]
            if not isinstance(ref,dict) or set(ref)!={"job_id","id","generation","task_id"} or ref["task_id"] is None:
                raise InvalidValue("invalid attempt reference")
            return self._store.status_lifecycle(peer,AttemptRef(**ref))
        required={"receipt.v1"} if operation in ("issue-receipt","read-receipt") else {CAPABILITY,"relink.sha256.v1"}
        if not required.issubset(caps):
            raise ChannelDenied("capability missing")
        ref=body["ref"]
        if not isinstance(ref,dict) or set(ref)!={"job_id","id","generation","task_id"} or ref["task_id"] is None:
            raise InvalidValue("invalid attempt reference")
        ref=AttemptRef(**ref)
        args=(peer.actor,ref,peer.device_id,peer.origin,peer.environment)
        now=int(time.time())
        if operation in ("issue-execution","issue-receipt"):
            validate_key(body["request_id"])
            token,envelope=self._store.issue_companion(*args,body["request_id"],now,120,
                 "execute" if operation=="issue-execution" else "receipt",peer=peer)
            return {"grant":token,"envelope":envelope} if operation=="issue-execution" else {"grant":token}
        if operation=="read-receipt":
            return self._store.read_companion_receipt(*args,body["grant"],now,peer=peer)
        fingerprint(body["envelope_sha256"])
        if operation=="authorize-execution":
            return self._store.authorize_companion_execution(*args,body["grant"],body["envelope_sha256"],now,peer=peer)
        validate_id(body["location_id"])
        return self._store.commit_companion(*args,body["grant"],body["envelope_sha256"],
             body["candidate_manifest"],body["location_id"],now,peer=peer)
