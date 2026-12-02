"""Owner-only invitation ceremony, with a trusted injected certificate issuer."""
from hashlib import sha256
from typing import Protocol, TypedDict

from montara_core.application.pairing import secret_hash
from montara_core.domain.channel import ChannelDenied, fingerprint
from montara_core.domain.projects import InvalidValue, validate_id

MAX_CSR_BYTES = 8192
MAX_CERT_BYTES = 8192
# Bounded temporary pilot; do not delete issued-key tombstones to make room.
MAX_ISSUED_KEYS = 4096


class IssuedCertificate(TypedDict):
    certificate: str
    certificate_sha256: str
    spki_sha256: str
    expires_at: int


class CertificateIssuer(Protocol):
    """Trusted local signer, never a network/caller supplied authority.

    inspect validates a single signed P-256 SHA256 PKCS10 CSR without extensions.
    issue repeats that check, issues clientAuth only and binds leaf to the CSR
    key, exactly the requested expiry, returns SHA256 DER leaf and SPKI.
    No identity claims in CSR are used as Core authority.
    """
    def inspect(self, csr_pem: str) -> str: ...
    def issue(self, csr_pem: str, *, now: int, expires_at: int) -> IssuedCertificate: ...


def invitation_browser_request(store,issuer,actor,context,operation,body):
    if body.get("consent") is not True:
        raise ChannelDenied("consent required")
    if operation in ("invite-recovery-status","invite-recover") and set(body)=={
            "invitation_sha256","certificate_sha256","scope","consent"}:
        scope=body["scope"]
        if not isinstance(scope,dict) or set(scope)!={"owner","project","device","origin","environment"}:
            raise InvalidValue("invalid recovery scope")
        from montara_core.domain.channel import validate_binding
        validate_binding(scope["owner"],scope["project"],scope["device"],scope["origin"],scope["environment"])
        if scope["owner"]!=actor:
            raise ChannelDenied("recovery denied")
        return store.recover_invitation(actor,context,fingerprint(body["invitation_sha256"]),
            fingerprint(body["certificate_sha256"]),scope,create=operation=="invite-recover")
    if operation=="invite" and set(body)=={"project_id","rotate_device_id","consent"}:
        validate_id(body["project_id"])
        if body["rotate_device_id"] is not None:
            validate_id(body["rotate_device_id"])
        return store.create_invitation(actor,context,body["project_id"],body["rotate_device_id"])
    if operation=="invite-approve" and set(body)=={
            "invitation","csr","csr_sha256","confirmation_sha256","consent"}:
        code_hash=secret_hash(body["invitation"])
        csr=body["csr"]
        if not isinstance(csr,str) or not csr.isascii() or not 1<=len(csr)<=MAX_CSR_BYTES:
            raise InvalidValue("invalid CSR")
        digest=fingerprint(body["csr_sha256"])
        if sha256(csr.encode("ascii")).hexdigest()!=digest:
            raise InvalidValue("CSR fingerprint mismatch")
        return store.approve_invitation(actor,context,code_hash,csr,digest,
                                        fingerprint(body["confirmation_sha256"]),issuer)
    raise InvalidValue("invalid invitation request")
