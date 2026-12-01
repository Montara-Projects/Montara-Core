"""Only the moved leaf SAN seam and SSLContext composition; no lifecycle/AV."""
from pathlib import Path
import ssl
import tempfile
import unittest

from montara_core.adapters.tls_certificate import require_service_dns_san
from montara_core.application.ports import StorageError
from montara_core.bootstrap.remote_channel import _server_context
from test_companion_channel import make_ca
from test_companion_remote_channel import SERVICE, service_cert


class RemoteTLSCertificateTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.ca=make_ca(self.root,"tls-seam-ca")
        self.valid=service_cert(self.root,"valid",self.ca)

    def test_exact_leaf_san_and_context(self):
        require_service_dns_san(self.valid[0],SERVICE)
        context=_server_context(*self.valid,self.ca[2],SERVICE)
        self.assertEqual(context.minimum_version,ssl.TLSVersion.TLSv1_2)
        self.assertEqual(context.verify_mode,ssl.CERT_REQUIRED)
        self.assertTrue(context.options & ssl.OP_NO_TICKET)
        self.assertEqual(context.num_tickets,0)
        self.assertIsNone(context.sni_callback(None,SERVICE,context))
        for name in (None,"other.montara.test",SERVICE.upper()):
            self.assertEqual(context.sni_callback(None,name,context),
                             ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME)
        # Existing SSLContext still rejects a mismatched private key.
        other=service_cert(self.root,"other-key",self.ca)
        with self.assertRaises(StorageError):
            _server_context(self.valid[0],other[1],self.ca[2],SERVICE)

    def test_nonliteral_or_absent_dns_san_rejected(self):
        # The fixture CN is SERVICE even for a wrong or absent SAN.
        for label,dns in (("foreign","other.montara.test"),("wildcard","*.montara.test"),
                          ("cn-only",None),("uppercase",SERVICE.upper())):
            with self.subTest(dns=dns):
                pair=service_cert(self.root,label,self.ca,dns=dns)
                with self.assertRaises(StorageError):
                    require_service_dns_san(pair[0],SERVICE)
                with self.assertRaises(StorageError):
                    _server_context(*pair,self.ca[2],SERVICE)

    def test_malformed_missing_and_chain_leaf_order(self):
        malformed=self.root/"invalid.pem"
        malformed.write_bytes(b"not a PEM certificate")
        wrong=service_cert(self.root,"wrong-first",self.ca,dns="other.montara.test")
        chain=self.root/"chain.pem"
        chain.write_bytes(wrong[0].read_bytes()+self.valid[0].read_bytes())
        for cert in (malformed,self.root/"missing.pem",chain):
            with self.subTest(cert=cert.name):
                with self.assertRaises(StorageError):
                    require_service_dns_san(cert,SERVICE)
