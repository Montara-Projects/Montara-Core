"""Explicit POSIX pilot CA custody, reusing H3.9b leaf policy.

The caller supplies an independently retained public CA fingerprint at every
load/copy. Never infer initialization from a failed load. No key is printed.
"""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import stat
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from issuer import LabIssuer,IssuerError,utc,digest_spki,_name,_key_usage,MAX_VALIDITY

CA_SECONDS=7*86400
LEGACY_POLICY="h43-7d-v1"
EPOCH_POLICY="h44-180d-v1"
LEAF_LAB_POLICY="leaf-24h-v1"
LEAF_BETA_POLICY="leaf-7d-v1"


def leaf_seconds(ca_policy,leaf_policy):
    require(type(leaf_policy) is str and leaf_policy in (LEAF_LAB_POLICY,LEAF_BETA_POLICY))
    require(leaf_policy!=LEAF_BETA_POLICY or ca_policy==EPOCH_POLICY)
    return MAX_VALIDITY if leaf_policy==LEAF_LAB_POLICY else 7*86400


def policy_seconds(policy):
    require(type(policy) is str and policy in (LEGACY_POLICY,EPOCH_POLICY))
    return CA_SECONDS if policy==LEGACY_POLICY else 180*86400

FILE="authority.json"
MAX_BYTES=16384
PIN=re.compile("[0-9a-f]{64}")

def require(ok):
    if not ok:raise IssuerError("private authority custody refused")

def private_dir(fd):
    s=os.fstat(fd)
    require(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o700)

@contextmanager
def directory(path):
    # Every component opened without following links; the final directory
    # must be owned and private. Parent of a new authority is also private.
    require(os.name=="posix" and os.geteuid()!=0 and hasattr(os,"O_NOFOLLOW"))
    p=Path(path);require(p.is_absolute() and ".." not in p.parts)
    flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW
    fd=os.open("/",flags)
    try:
        for part in p.parts[1:]:
            nextfd=os.open(part,flags,dir_fd=fd)
            os.close(fd);fd=nextfd
        private_dir(fd)
        yield fd
    finally:os.close(fd)

def _bytes(path):
    with directory(path) as d:
        require(set(os.listdir(d))=={FILE})
        fd=os.open(FILE,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=d)
        with os.fdopen(fd,"rb") as f:
            s=os.fstat(f.fileno())
            require(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid()
                and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1 and 0<s.st_size<=MAX_BYTES)
            raw=f.read(MAX_BYTES+1)
            require(len(raw)==s.st_size<=MAX_BYTES)
        return raw

def _store(path,raw):
    p=Path(path);require(p.name not in ("",".","..") and len(raw)<=MAX_BYTES)
    with directory(p.parent) as parent:
        os.mkdir(p.name,mode=0o700,dir_fd=parent) # exclusive; never overwrite
        os.fsync(parent)
        d=os.open(p.name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent)
        try:
            private_dir(d)
            fd=os.open(FILE,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=d)
            with os.fdopen(fd,"wb") as f:
                f.write(raw);f.flush();os.fsync(f.fileno())
            os.fsync(d);os.fsync(parent)
        finally:os.close(d)
    require(_bytes(p)==raw)

def _encode(key,cert):
    return (json.dumps({"format":1,"private_key":key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,serialization.NoEncryption()).decode("ascii"),
        "certificate":cert.public_bytes(serialization.Encoding.PEM).decode("ascii")},
        sort_keys=True,separators=(",",":"))+"\n").encode("ascii")

def _decode(raw,pin,now,policy=LEGACY_POLICY,*,leaf_policy=LEAF_LAB_POLICY):
    require(type(pin) is str and PIN.fullmatch(pin) is not None)
    try:
        leaf_limit=leaf_seconds(policy,leaf_policy)
        obj=json.loads(raw)
        require(type(obj) is dict and set(obj)=={"format","private_key","certificate"} and type(obj["format"]) is int and obj["format"]==1)
        key=serialization.load_pem_private_key(obj["private_key"].encode("ascii"),password=None)
        cert=x509.load_pem_x509_certificate(obj["certificate"].encode("ascii"))
        require(isinstance(key,ec.EllipticCurvePrivateKey) and isinstance(key.curve,ec.SECP256R1)
            and isinstance(cert.public_key(),ec.EllipticCurvePublicKey)
            and isinstance(cert.public_key().curve,ec.SECP256R1))
        require(_encode(key,cert)==raw and digest_spki(key.public_key())==digest_spki(cert.public_key())
            and cert.fingerprint(hashes.SHA256()).hex()==pin)
        require(cert.subject==cert.issuer==_name("Montara experimental client CA")
            and isinstance(cert.signature_hash_algorithm,hashes.SHA256))
        cert.public_key().verify(cert.signature,cert.tbs_certificate_bytes,ec.ECDSA(hashes.SHA256()))
        bc=cert.extensions.get_extension_for_class(x509.BasicConstraints)
        ku=cert.extensions.get_extension_for_class(x509.KeyUsage)
        ski=cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
        require(len(cert.extensions)==3 and bc.critical and bc.value.ca and bc.value.path_length==0
            and ku.critical and ku.value==_key_usage(ca=True)
            and not ski.critical and ski.value==x509.SubjectKeyIdentifier.from_public_key(key.public_key()))
        require(cert.not_valid_before_utc<=utc(now)<cert.not_valid_after_utc
            and (cert.not_valid_after_utc-cert.not_valid_before_utc).total_seconds()==policy_seconds(policy)+60)
        result=object.__new__(PersistentIssuer)
        result._key=key;result._ca=cert;result.ca_expires_at=int(cert.not_valid_after_utc.timestamp())
        result._leaf_limit=leaf_limit
        return result
    except Exception:
        raise IssuerError("private authority invalid or unavailable") from None

class PersistentIssuer(LabIssuer):
    def __init__(self,*args,**kwargs):
        raise IssuerError("use explicit initialize or load")

    def _max_leaf_validity(self):
        # Only the trusted composition loading the existing private CA selects this.
        # Never a request/CSR field or a change to the CA custody record.
        return self._leaf_limit

    @property
    def ca_sha256(self):
        return self._ca.fingerprint(hashes.SHA256()).hex()

    @classmethod
    def initialize(cls,path,*,now,policy=LEGACY_POLICY):
        # Only an explicit exclusive create. Never called by load or Core.
        try:
            key=ec.generate_private_key(ec.SECP256R1());subject=_name("Montara experimental client CA")
            cert=(x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(utc(now-60)).not_valid_after(utc(now+policy_seconds(policy)))
                .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
                .add_extension(_key_usage(ca=True),critical=True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),critical=False)
                .sign(key,hashes.SHA256()))
            raw=_encode(key,cert);pin=cert.fingerprint(hashes.SHA256()).hex()
            _decode(raw,pin,now,policy)
            _store(path,raw)
            return cls.load(path,expected_ca_sha256=pin,now=now,policy=policy)
        except Exception:
            raise IssuerError("authority initialization refused; preserve partial state") from None

    @classmethod
    def load(cls,path,*,expected_ca_sha256,now,policy=LEGACY_POLICY,leaf_policy=LEAF_LAB_POLICY):
        try:return _decode(_bytes(path),expected_ca_sha256,now,policy,leaf_policy=leaf_policy)
        except Exception:raise IssuerError("authority load refused; no regeneration") from None

def copy_authority(source,destination,*,expected_ca_sha256,now,policy=LEGACY_POLICY):
    """Explicit backup or restore into a NEW private directory only.

    Copy is not a DB backup; coordinate a consistent DB checkpoint and pin
    separately. Both copies contain a private key and require equal custody.
    """
    try:
        raw=_bytes(source);_decode(raw,expected_ca_sha256,now,policy)
        _store(destination,raw)
        return PersistentIssuer.load(destination,expected_ca_sha256=expected_ca_sha256,now=now,policy=policy)
    except Exception:raise IssuerError("authority copy refused; preserve both locations") from None
