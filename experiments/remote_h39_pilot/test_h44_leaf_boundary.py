"""Focal regression for the admission certificate dependency boundary.

No network, media, CA mutation or invitation/lease replay. The real parser
is injected by the existing protected composition.
"""
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import ssl
import sys
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

sys.path.insert(0,str(Path(__file__).resolve().parent))
from core_start_h43 import inspect_admission_leaf
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from montara_core.application.network_admission import NetworkAdmission
from montara_core.domain.channel import ChannelDenied


class LeafBoundaryTests(unittest.TestCase):
    NOW = 1796000000

    def leaf(self, start, end):
        key=ec.generate_private_key(ec.SECP256R1())
        name=x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,"synthetic")])
        cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name)
              .public_key(key.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(datetime.fromtimestamp(start,timezone.utc))
              .not_valid_after(datetime.fromtimestamp(end,timezone.utc))
              .sign(key,hashes.SHA256()))
        pem=cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
        fp=hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
        return fp,pem

    def test_exact_metadata_and_denials(self):
        now=self.NOW
        fp,pem=self.leaf(now-60,now+600)
        # Compare with independent stdlib DER hashing, not a second authority.
        self.assertEqual(inspect_admission_leaf(pem),(fp,float(now-60),now+600))
        self.assertEqual(hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest(),fp)
        actor,project,assoc,device,window=(str(uuid4()) for _ in range(5))
        valid=(fp,pem,now+600,now+500)
        rows=[valid]
        core=SimpleNamespace(identity=SimpleNamespace(read_admission_credential=lambda *a:rows[0]))
        profile={"schema":1,"window_id":window,"ingress":"exclusive-vpc-v1",
                 "plans":[{"owner":actor,"project":project,"association_id":assoc,
                           "mode":"existing","device_id":device}]}
        with patch("montara_core.application.network_admission.time.time",return_value=now):
            admission=NetworkAdmission(core,profile,close_at=now+100,ca_until=now+1000,
                                       transport=None,inspect_leaf=inspect_admission_leaf)
            for mode in ("initial","existing"):
                def read():
                    return admission._credential(actor,project,device,"a"*64,mode)
                self.assertEqual(read(),(fp,now+600,now+500))
                foreign,foreign_pem=self.leaf(now-60,now+600)
                future,future_pem=self.leaf(now+1,now+600)
                expired,expired_pem=self.leaf(now-60,now-1)
                near,near_pem=self.leaf(now-60,now+8)
                for label,row in (
                    ("wrong_fingerprint",(foreign,pem,now+600,now+500)),
                    ("different_leaf",(fp,foreign_pem,now+600,now+500)),
                    ("malformed",(fp,"invalid",now+600,now+500)),
                    ("non_ascii",(fp,"é",now+600,now+500)),
                    ("future",(future,future_pem,now+600,now+500)),
                    ("expired",(expired,expired_pem,now-1,now+500)),
                    ("leaf_margin",(near,near_pem,now+8,now+500)),
                    ("ledger_expiry",(fp,pem,now+601,now+500)),
                    ("registry_margin",(fp,pem,now+600,now+8)),
                    ("bool_expiry",(fp,pem,True,now+500)),
                ):
                    with self.subTest(mode=mode,label=label):
                        rows[0]=row
                        with self.assertRaisesRegex(ChannelDenied,"admission denied|admission credential denied"):
                            read()
                rows[0]=valid
                admission._ca=now+8
                with self.assertRaises(ChannelDenied):
                    read()
                admission._ca=now+1000
                self.assertEqual(read(),(fp,now+600,now+500))
        print("H44_LEAF_BOUNDARY=PASS DER_SHA256 UTC_BOUNDS INITIAL_EXISTING MALFORMED FINGERPRINT NOT_YET_VALID EXPIRED LEDGER REGISTRY CA_MARGIN NO_AV",flush=True)


if __name__=="__main__":
    unittest.main(verbosity=2)
