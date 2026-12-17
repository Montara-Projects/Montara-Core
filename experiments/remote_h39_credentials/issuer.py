"""Opt-in in-process experimental client CA; no network or persistent key.

Core alone decides eligibility, idempotency, confirmation and revocation.
Use only an ephemeral synthetic CA in an isolated laboratory.
"""
from datetime import datetime,timezone
from hashlib import sha256
import re
import time
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID

MAX_CSR_BYTES=8192
MAX_VALIDITY=86400
CA_VALIDITY=172800
PEM_PATTERN=re.compile(r"-----BEGIN CERTIFICATE REQUEST-----\r?\n(?:[A-Za-z0-9+/=]+\r?\n)+-----END CERTIFICATE REQUEST-----\r?\n?\Z",re.ASCII)

class IssuerError(ValueError):
    """Sanitized rejection; no CSR, subject, key or path in message."""

def utc(seconds):
    if type(seconds) is not int or not 0<=seconds<=253402300799:
        raise IssuerError("invalid issuer time")
    return datetime.fromtimestamp(seconds,timezone.utc)

def digest_spki(key):
    return sha256(key.public_bytes(serialization.Encoding.DER,
                                    serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()

def _parse(csr_pem):
    if (type(csr_pem) is not str or len(csr_pem)>MAX_CSR_BYTES or not csr_pem.isascii()
        or not PEM_PATTERN.fullmatch(csr_pem)):
        raise IssuerError("invalid CSR envelope")
    try:
        csr=x509.load_pem_x509_csr(csr_pem.encode("ascii"))
        key=csr.public_key()
        if (not isinstance(key,ec.EllipticCurvePublicKey) or not isinstance(key.curve,ec.SECP256R1)
            or not isinstance(csr.signature_hash_algorithm,hashes.SHA256)
            or not csr.is_signature_valid or len(csr.extensions)!=0):
            raise IssuerError("CSR policy refused")
    except IssuerError:raise
    except Exception:
        raise IssuerError("invalid CSR") from None
    return key

def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,cn)])

def _key_usage(*,ca):
    return x509.KeyUsage(digital_signature=not ca,content_commitment=False,key_encipherment=False,
        data_encipherment=False,key_agreement=False,key_cert_sign=ca,crl_sign=ca,
        encipher_only=False,decipher_only=False)

class LabIssuer:
    """One synthetic CA, no key export or filesystem operations.

    Construction generates an independent CA. The caller must keep this
    object within its trusted issuing boundary; Python object privacy is
    not process/UID isolation. The public CA cert may be exported.
    """
    def __init__(self,*,now=None):
        now=int(time.time()) if now is None else now
        start=utc(now-60);end=utc(now+CA_VALIDITY)
        self._key=ec.generate_private_key(ec.SECP256R1())
        subject=_name("Montara experimental client CA")
        self._ca=(x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(self._key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(start).not_valid_after(end)
            .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
            .add_extension(_key_usage(ca=True),critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(self._key.public_key()),critical=False)
            .sign(self._key,hashes.SHA256()))
        self.ca_expires_at=now+CA_VALIDITY

    @property
    def ca_pem(self):
        return self._ca.public_bytes(serialization.Encoding.PEM).decode("ascii")

    def inspect(self,csr_pem):
        return digest_spki(_parse(csr_pem))

    def _max_leaf_validity(self):
        return MAX_VALIDITY

    def issue(self,csr_pem,*,now,expires_at):
        at=utc(now);end=utc(expires_at)
        if (not 0<expires_at-now<=self._max_leaf_validity()
            or at<self._ca.not_valid_before_utc or at>=self._ca.not_valid_after_utc
            or end>self._ca.not_valid_after_utc):
            raise IssuerError("certificate validity refused")
        key=_parse(csr_pem)
        start=max(self._ca.not_valid_before_utc,utc(max(0,now-60)))
        # Never copy subject, requested SAN or extensions from the CSR.
        cert=(x509.CertificateBuilder().subject_name(_name("Montara experimental device"))
            .issuer_name(self._ca.subject).public_key(key)
            .serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(end)
            .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
            .add_extension(_key_usage(ca=False),critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key),critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self._key.public_key()),critical=False)
            .sign(self._key,hashes.SHA256()))
        return {"certificate":cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
            "certificate_sha256":cert.fingerprint(hashes.SHA256()).hex(),
            "spki_sha256":digest_spki(key),"expires_at":expires_at}
