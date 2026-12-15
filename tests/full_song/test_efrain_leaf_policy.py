"""Differential issuer contract only; synthetic CA, no service or custody paths."""
import hashlib
import pathlib
import sys
import unittest

ROOT=pathlib.Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/"experiments/remote_h39_credentials"),str(ROOT/"experiments/remote_h39_pilot")]
from issuer import LabIssuer,IssuerError
from persistent_issuer import (_decode,_encode,leaf_seconds,LEGACY_POLICY,EPOCH_POLICY,
                               LEAF_LAB_POLICY,LEAF_BETA_POLICY)
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from issuer import _name,_key_usage,utc
import persistent_issuer as custody
from unittest.mock import patch
import inspect

def diagnostic_decode(*args,**kw):
    # Only for a synthetic in-memory CA; report guard line, never bytes.
    def traced(ok):
        if not ok:
            print('SYNTHETIC_GUARD_LINE='+str(inspect.currentframe().f_back.f_lineno),flush=True)
            raise IssuerError('fixture guard')
    def trace(frame,event,arg):
        if event=='exception' and frame.f_code is custody._decode.__code__:
            print('SYNTHETIC_EXCEPTION_LINE='+str(frame.f_lineno)+' TYPE='+arg[0].__name__,flush=True)
        return trace
    sys.settrace(trace)
    try:
        with patch.object(custody,'require',traced):return custody._decode(*args,**kw)
    finally:sys.settrace(None)


NOW=1800000000
def fixture():
    # Create one in-memory CA with exact custody schema. No filesystem writes.
    key=ec.generate_private_key(ec.SECP256R1())
    name=_name("Montara experimental client CA")
    cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name)
          .public_key(key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(utc(NOW-60)).not_valid_after(utc(NOW+180*86400))
          .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
          .add_extension(_key_usage(ca=True),critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),critical=False)
          .sign(key,hashes.SHA256()))
    raw=_encode(key,cert);pin=cert.fingerprint(hashes.SHA256()).hex()
    # The donor requires the exact canonical serialized key and certificate.
    self_key=serialization.load_pem_private_key(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()),password=None)
    assert _encode(self_key,cert)==raw
    client=ec.generate_private_key(ec.SECP256R1())
    csr=x509.CertificateSigningRequestBuilder().subject_name(_name("fixture")).sign(client,hashes.SHA256())
    return raw,pin,csr.public_bytes(serialization.Encoding.PEM).decode("ascii")

class LeafDelta(unittest.TestCase):
    def test_exact_week_and_custody_unchanged(self):
        raw,pin,csr=fixture()
        issuer=diagnostic_decode(raw,pin,NOW,EPOCH_POLICY,leaf_policy=LEAF_BETA_POLICY)
        bundle=issuer.issue(csr,now=NOW,expires_at=NOW+604800)
        cert=x509.load_pem_x509_certificate(bundle["certificate"].encode("ascii"))
        self.assertEqual(int(cert.not_valid_after_utc.timestamp()),NOW+604800)
        self.assertEqual(int((cert.not_valid_after_utc-cert.not_valid_before_utc).total_seconds()),604860)
        self.assertEqual(bundle["certificate_sha256"],cert.fingerprint(hashes.SHA256()).hex())
        self.assertEqual(issuer.ca_sha256,pin)
        self.assertEqual(_encode(issuer._key,issuer._ca),raw)
        with self.assertRaises(IssuerError):issuer.issue(csr,now=NOW,expires_at=NOW+604801)
        with self.assertRaises(IssuerError):issuer.issue(csr,now=NOW+179*86400,expires_at=NOW+186*86400)

    def test_no_default_or_request_upgrade(self):
        raw,pin,csr=fixture()
        for issuer in (LabIssuer(now=NOW),diagnostic_decode(raw,pin,NOW,EPOCH_POLICY)):
            with self.assertRaises(IssuerError):issuer.issue(csr,now=NOW,expires_at=NOW+86401)
        with self.assertRaises(IssuerError):leaf_seconds(LEGACY_POLICY,LEAF_BETA_POLICY)
        with self.assertRaises(IssuerError):_decode(raw,pin,NOW,EPOCH_POLICY,leaf_policy="unknown")
        with self.assertRaises(IssuerError):_decode(raw,"0"*64,NOW,EPOCH_POLICY,leaf_policy=LEAF_BETA_POLICY)

if __name__=="__main__":unittest.main(verbosity=2)
