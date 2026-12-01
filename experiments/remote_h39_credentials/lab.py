"""Fixture only: independent server trust and ephemeral client CA.

Only public client CA is written. Server private key stays in the server
fixture directory; device key files are made by test clients, never issuer.
All are synthetic; no production credential import or listener startup.
"""
from contextlib import contextmanager
from datetime import datetime,timezone,timedelta
from pathlib import Path
import os
import tempfile
import time
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
from issuer import LabIssuer

SERVICE="companion.montara.test"

def private_write(path,data):
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),"wb") as file:
        file.write(data)
    return path

def name(label):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,label)])

def server_fixture(root,now):
    """Separate server CA. Its signing key is not retained/exported."""
    root.mkdir(mode=0o700)
    at=datetime.fromtimestamp(now,timezone.utc)
    ca_key=ec.generate_private_key(ec.SECP256R1())
    ca_name=name("Montara experimental server CA")
    ca=(x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(at-timedelta(minutes=1)).not_valid_after(at+timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
        .add_extension(x509.KeyUsage(digital_signature=False,content_commitment=False,
            key_encipherment=False,data_encipherment=False,key_agreement=False,
            key_cert_sign=True,crl_sign=True,encipher_only=False,decipher_only=False),critical=True)
        .sign(ca_key,hashes.SHA256()))
    key=ec.generate_private_key(ec.SECP256R1())
    cert=(x509.CertificateBuilder().subject_name(name(SERVICE)).issuer_name(ca_name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(at-timedelta(minutes=1)).not_valid_after(at+timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(SERVICE)]),critical=False)
        .sign(ca_key,hashes.SHA256()))
    return (private_write(root/"server-ca.pem",ca.public_bytes(serialization.Encoding.PEM)),
        private_write(root/"server.crt",cert.public_bytes(serialization.Encoding.PEM)),
        private_write(root/"server.key",key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,serialization.NoEncryption())))

@contextmanager
def credential_lab():
    """QA may create an isolated Core with certificate_issuer=lab['issuer'].

    Trust anchors are intentionally distinct. No real user material.
    On close, only owned temporary files are removed. A new lab cannot
    recover a prior CA; production custody/rotation is out of scope.
    """
    with tempfile.TemporaryDirectory(prefix="h39b-") as tmp:
        root=Path(tmp);now=int(time.time())
        issuer=LabIssuer(now=now)
        server_ca,server_cert,server_key=server_fixture(root/"server",now)
        client_ca=private_write(root/"client-ca.pem",issuer.ca_pem.encode("ascii"))
        yield dict(root=root,issuer=issuer,server_ca=server_ca,server_cert=server_cert,
                   server_key=server_key,client_ca=client_ca,service_name=SERVICE,now=now)
