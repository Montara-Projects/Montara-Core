"""New seam only: actual private files/X509 and mocked pair-confirm/hello.
No network, OS launcher, media, old epoch reenactment or packaging.
"""
import json
import tempfile
import unittest
from datetime import datetime,timezone
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID,NameOID
from credentials import CredentialProfile,put,sha
from client import RemoteService
from lifecycle import private,write,binding_id
from renew_leaf import Rotation,APPROVAL,POLICY,enc

def uid():return str(uuid4())
def dt(t):return datetime.fromtimestamp(t,timezone.utc)
def pem(cert):return cert.public_bytes(serialization.Encoding.PEM)
def fp(cert):return cert.fingerprint(hashes.SHA256()).hex()

class FirstSameEpoch(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve()
        self.now=1700000000
        self.scope={k:uid() for k in ("owner","project","device")}
        self.scope.update(origin="https://montara.test",environment="h43-physical")
        self.association=uid();self.epoch=uid();self.window=uid()
        for name in ("state","wan-profiles","h43-trust","maintenance","export-"+self.association,
                     "wan-profiles/"+self.association,"maintenance/"+self.epoch,
                     "maintenance/"+self.epoch+"/journal","maintenance/"+self.window,
                     "state/"+binding_id(self.scope)):
            (self.root/name).mkdir(mode=0o700)
        self.state=private(self.root/"state");self.trust=private(self.root/"h43-trust")
        self.profile=private(self.root/"wan-profiles"/self.association)
        self.op=private(self.root/"maintenance"/self.window)
        self.epoch_dir=private(self.root/"maintenance"/self.epoch)
        self.epoch_journal=private(self.epoch_dir.path/"journal")
        dest=private(self.root/("export-"+self.association))
        assoc=private(self.state.path/binding_id(self.scope))
        write(assoc,"scope.json",self.scope)
        write(assoc,"destination.json",{"root":str(dest.path),"identity":list(dest.identity)})
        anchors={}
        for name in ("server-ca.pem","client-ca.pem"):
            key=ec.generate_private_key(ec.SECP256R1())
            subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)])
            cert=(x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
                  .serial_number(x509.random_serial_number()).not_valid_before(dt(self.now-86400*3))
                  .not_valid_after(dt(self.now+86400*150))
                  .add_extension(x509.BasicConstraints(ca=True,path_length=None),critical=True)
                  .sign(key,hashes.SHA256()))
            put(self.trust,name,pem(cert))
            anchors[name]={"pem_sha256":sha(pem(cert)),"der_sha256":fp(cert)}
            if name=="client-ca.pem":self.issuer,self.issuer_key=cert,key
        self.service=RemoteService("montara.test")
        old=CredentialProfile(self.profile.path,self.state.path,self.trust.path/"server-ca.pem",
                              self.trust.path/"client-ca.pem",self.service,clock=lambda:self.now)
        initial=self.invite("a")
        packet=old.prepare(initial);bundle=self.issue(packet,86400)
        old.install(bundle)
        with patch("credentials.PairingClient") as pair,patch.object(CredentialProfile,"hello"):
            pair.return_value._exchange.return_value={"scope":self.scope}
            old.confirm(initial,"127.0.0.1",443,consent=True)
        self.predecessor=bundle["certificate_sha256"]
        self.now+=86401 # predecessor expired, CA and identity remain valid
        cfg={"schema":2,"mode":"existing","association_id":self.association,"device_id":self.scope["device"],
             "platform":"win32",**{k:self.scope[k] for k in ("owner","project","origin","environment")},
             "host":"127.0.0.1","port":443,"service_name":"montara.test","service_port":443,
             "close_at":self.now-100,"anchors":anchors,"sources":[]}
        put(self.trust,"accepted.json",enc(cfg))
        put(self.epoch_dir,"plan.json",enc({"epoch_id":self.epoch,"scope":self.scope,
                                           "association_id":self.association,"new_anchors":anchors}))
        put(self.epoch_journal,"complete.json",enc({"certificate_sha256":self.predecessor,"expires_at":bundle["expires_at"]}))
        self.plan={"schema":1,"status":APPROVAL,"policy":POLICY,"epoch_id":self.epoch,"window_id":self.window,
                   "scope":self.scope,"association_id":self.association,"predecessor":self.predecessor,
                   "old_config_name":"accepted.json","old_config_sha256":sha(enc(cfg)),"new_anchors":anchors,
                   "state_identity":list(self.state.identity),"destination_identity":list(dest.identity),"cutoff":self.now+3000}
        self.slot={"manifest_sha256":"a"*64,"seal_sha256":"b"*64}
        self.historical={p:p.read_bytes() for d in (self.epoch_dir.path,self.trust.path,self.state.path,self.profile.path)
                         for p in d.rglob("*") if p.is_file()}
    def invite(self,char):return {"invitation":char*43,"scope":self.scope,"expires_at":self.now+240}
    def issue(self,packet,seconds):
        csr=x509.load_pem_x509_csr(packet["csr"].encode("ascii"))
        cert=(x509.CertificateBuilder().subject_name(csr.subject).issuer_name(self.issuer.subject)
              .public_key(csr.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(dt(self.now)).not_valid_after(dt(self.now+seconds))
              .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
              .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=False,
                                           data_encipherment=False,key_agreement=False,key_cert_sign=False,
                                           crl_sign=False,encipher_only=False,decipher_only=False),critical=True)
              .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),critical=False)
              .sign(self.issuer_key,hashes.SHA256()))
        return {"certificate":pem(cert).decode("ascii"),"certificate_sha256":fp(cert),
                "expires_at":self.now+seconds,"scope":self.scope}
    def rotation(self):
        return Rotation(self.root,self.op.path,self.plan,sha(enc(self.plan)),self.slot,clock=lambda:self.now)
    def inputs(self,r):
        common={"schema":1,**r.binding}
        invite=self.invite("b");envelope={**common,"invitation":invite}
        put(self.op,"invitation.json",enc(envelope))
        r.stage();r.prepare(envelope,sha(enc(envelope)))
        packet=json.loads((self.op.path/"csr-packet.json").read_bytes())
        return common,sha(invite["invitation"].encode("ascii")),packet
    def status(self,common,inv,bundle):
        status={"schema":1,"epoch_id":self.epoch,"window_id":self.window,"scope":self.scope,
                "association_id":self.association,"previous_fingerprint":self.predecessor,
                "certificate_sha256":bundle["certificate_sha256"],"expires_at":bundle["expires_at"],
                "state":"confirmed","hello_verified":True}
        return {**common,"status":status,"closed":True,"no_work":True,"invitation_sha256":inv}
    def assert_history(self):
        for p,raw in self.historical.items():self.assertEqual(p.read_bytes(),raw,p.name)
        self.assertEqual(sorted(p.name for p in self.profile.path.iterdir()),["g00000001","g00000002","profile.json"])
    def test_expired_predecessor_24h_denied_then_7d_confirmed_and_closed(self):
        r=self.rotation();common,inv,packet=self.inputs(r)
        short={**common,"invitation_sha256":inv,"bundle":self.issue(packet,86400)}
        with self.assertRaisesRegex(Exception,"seven-day"):r.complete(short,sha(enc(short)))
        self.assertFalse((self.profile.path/"g00000002"/"device.crt").exists())
        bundle=self.issue(packet,604800);approved={**common,"invitation_sha256":inv,"bundle":bundle}
        with patch("credentials.PairingClient") as pair,patch.object(CredentialProfile,"hello") as hello:
            pair.return_value._exchange.return_value={"scope":self.scope}
            r.complete(approved,sha(enc(approved)))
            pair.return_value._exchange.assert_called_once();hello.assert_called_once()
        readback=self.status(common,inv,bundle)
        with self.assertRaisesRegex(Exception,"closure"):
            r.finalize({**readback,"closed":False},"c"*64)
        self.assertFalse((self.op.path/"journal"/"complete.json").exists())
        self.assertEqual(len(r.finalize(readback,sha(enc(readback)))),64)
        self.assert_history()
    def test_uncertain_confirmation_recovers_only_exact_hello_no_replay(self):
        r=self.rotation();common,inv,packet=self.inputs(r)
        bundle=self.issue(packet,604860);approval={**common,"invitation_sha256":inv,"bundle":bundle}
        with patch("credentials.PairingClient") as pair,patch.object(CredentialProfile,"hello") as hello:
            pair.return_value._exchange.side_effect=RuntimeError("lost confirmation ACK")
            with self.assertRaisesRegex(RuntimeError,"lost confirmation"):r.complete(approval,sha(enc(approval)))
            pair.return_value._exchange.assert_called_once();hello.assert_not_called()
        proof={**common,"invitation_sha256":inv,"certificate_sha256":bundle["certificate_sha256"],
               "state":"confirmed","allow_hello":True}
        with patch("credentials.PairingClient") as pair,patch.object(CredentialProfile,"hello") as hello:
            with self.assertRaisesRegex(Exception,"readback"):r.recover({**proof,"certificate_sha256":"f"*64})
            hello.assert_not_called()
            self.rotation().recover(proof)
            pair.assert_not_called();hello.assert_called_once()
        r.finalize(self.status(common,inv,bundle),"d"*64)
        self.assert_history()

if __name__=="__main__":unittest.main()
