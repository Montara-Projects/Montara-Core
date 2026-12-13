"""Gate diferencial: módulos donantes exactos, custodia nativa y TLS loopback.
El servidor fixture modela ledger/admisión, no es Core ni prueba WAN.
No ejecuta bootstrap físico, no crea slot ni reconstruye Companion.
"""
from pathlib import Path
import hashlib
import os
import sys
import time
import unittest
from unittest.mock import patch
from uuid import uuid4
from datetime import datetime,timezone

DONOR=Path(os.environ["TRUST_EPOCH_DONOR"]).resolve()
PINS={
    "companion_h3_2/local.py":"56ce8a298ecd1d5053934b649089ea193fb46fec",
    "companion_h3_2/native_fs.py":"15ffb37c5ece9b886a6d933379ca2170961cd3bf",
    "companion_h3_3/client.py":"09a7afb26b860c5af246cdb1861eb7993dcca430",
    "companion_h3_3/pairing.py":"353d3f499fe84c8215ed7d0fadec952894d97175",
    "companion_h3_3/lifecycle.py":"775a08c50a3d4d53a795c569cfdea056781bc321",
    "companion_h3_3/credentials.py":"a6700608c7bae1b3a11d3f26c0c5574244659237",
    "companion_h3_3/test_credentials.py":"0a87a52f914bb03a2960c11f911f24de4b4bb286",
}
for rel,pin in PINS.items():
    raw=(DONOR/"experiments"/rel).read_bytes()
    # Windows checkout explicitly uses LF.
    assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==pin,rel
sys.path[:0]=[str(DONOR/"experiments/companion_h3_3"),str(DONOR/"experiments/companion_h3_2"),str(DONOR/"src")]
import test_credentials as fixture
import trust_epoch as epoch
from lifecycle import private,installation_lock,binding_id,write
from credentials import CredentialProfile
from client import ChannelError
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

def ca_at(now,label,days):
    key=ec.generate_private_key(ec.SECP256R1())
    name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,label)])
    cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
          .serial_number(x509.random_serial_number())
          .not_valid_before(datetime.fromtimestamp(now-60,timezone.utc))
          .not_valid_after(datetime.fromtimestamp(now+days*86400,timezone.utc))
          .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
          .sign(key,hashes.SHA256()))
    return key,cert

def pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)

def pins(cas):
    return {name:{"pem_sha256":epoch.sha(pem(c[1])),
                  "der_sha256":c[1].fingerprint(hashes.SHA256()).hex()} for name,c in zip(epoch.NAMES,cas)}

class Transition(unittest.TestCase):
    def setUp(self):
        self.h=fixture.CredentialTests()
        self.h.setUp()
        self.addCleanup(self.h.doCleanups)
        self.root=self.h.root
        self.state=self.h.state
        self.now=int(time.time())
        self.h.now=self.now
        self.scope={**self.h.scope,"environment":"h43-physical"}
        self.h.scope=self.scope
        self.association=str(uuid4());self.epoch=str(uuid4());self.window=str(uuid4())
        self.trust=fixture.directory(self.root,"h43-trust")
        self.profiles=fixture.directory(self.root,"wan-profiles")
        self.active=fixture.directory(self.profiles,self.association)
        self.dest=fixture.directory(self.root,"export-"+self.association)
        parent=fixture.directory(self.root,"maintenance")
        self.folder=fixture.directory(parent,self.epoch)
        self.new_ca=fixture.directory(self.folder,"new-ca")
        self.old_time=self.now-8*86400
        self.old_cas=[ca_at(self.old_time,"old-server",7),ca_at(self.old_time,"old-client",7)]
        self.new_cas=[ca_at(self.now,"new-server",180),ca_at(self.now,"new-client",180)]
        for i,n in enumerate(epoch.NAMES):
            epoch.put(self.trust/n,pem(self.old_cas[i][1]))
            epoch.put(self.new_ca/n,pem(self.new_cas[i][1]))
        self.h.client_ca=(*self.new_cas[1],self.new_ca/epoch.NAMES[1])
        self.h.server_ca=(*self.new_cas[0],self.new_ca/epoch.NAMES[0])
        key=ec.generate_private_key(ec.SECP256R1())
        cert=self.h.certificate(self.h.server_ca,key.public_key(),server=True)
        self.h.server_cert.write_bytes(pem(cert))
        self.h.server_key.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        # Historical expired state is fixture setup only. Actual transition
        # below uses genuine new CSR/cert/TLS; no fabricated active marker there.
        self.h.now=self.old_time
        current=self.h.client_ca
        self.h.client_ca=(*self.old_cas[1],self.trust/epoch.NAMES[1])
        with installation_lock(private(self.state)):
            assoc=fixture.directory(self.state,binding_id(self.scope))
            write(private(assoc),"scope.json",self.scope)
            write(private(assoc),"destination.json",{"root":str(self.dest),"identity":list(private(self.dest).identity)})
            old=CredentialProfile(self.active,self.state,self.trust/epoch.NAMES[0],
                                  self.trust/epoch.NAMES[1],fixture.SERVICE,clock=lambda:self.old_time)
            inv=self.h.invitation()
            packet=old.prepare(inv)
            bundle=self.h.approve(packet,inv)
            old.install(bundle)
            with patch("credentials.PairingClient") as pair,patch.object(old,"hello"):
                pair.return_value._exchange.return_value={"scope":self.scope}
                old.confirm(inv,"127.0.0.1",443,consent=True)
        self.predecessor=bundle["certificate_sha256"]
        self.old_snapshot=epoch.snapshot(self.active)
        self.h.client_ca=current
        self.h.now=self.now
        self.h.authority["active"]=self.predecessor
        self.assertLess(self.old_cas[0][1].not_valid_after_utc.timestamp(),self.now)
        self.assertLess(bundle["expires_at"],self.now)
        self.plan=None
    def setup_plan(self,port):
        self.config={"schema":2,"mode":"existing","association_id":self.association,
                     "device_id":self.scope["device"],"platform":"win32",
                     **{k:self.scope[k] for k in ("owner","project","origin","environment")},
                     "host":"127.0.0.1","port":port,"service_name":fixture.SERVICE.name,"service_port":443,
                     "close_at":self.old_time+3600,"anchors":pins(self.old_cas),"sources":[]}
        # Synthetic source list is intentionally not an AV config; actual
        # source rows are copied unchanged from independently pinned config08.
        raw=epoch.enc(self.config)
        epoch.put(self.trust/"old-config.json",raw)
        self.plan={"schema":1,"status":epoch.APPROVAL,"policy":epoch.POLICY,"epoch_id":self.epoch,
                   "window_id":self.window,"scope":self.scope,"association_id":self.association,
                   "predecessor":self.predecessor,"old_config_name":"old-config.json",
                   "old_config_sha256":epoch.sha(raw),"new_anchors":pins(self.new_cas),
                   "state_identity":list(private(self.state).identity),"destination_identity":list(private(self.dest).identity),
                   "cutoff":self.now+1800}
        self.plan_sha=epoch.sha(epoch.enc(self.plan))
    def engine(self):
        return epoch.Epoch(self.root,self.folder,self.plan,self.plan_sha)
    def envelope(self,**extra):
        return {"schema":1,**{k:self.plan[k] for k in ("epoch_id","window_id","scope","association_id","predecessor")},**extra}
    def test_expired_epoch_ack_loss_and_all_six_rename_interruptions(self):
        with self.h.server() as port:
            self.setup_plan(port)
            with installation_lock(private(self.state)):
                e=self.engine()
                e.stage()
                e.stage()
                inv=self.h.invitation()
                bad=self.envelope(invitation={**inv,"scope":{**self.scope,"device":str(uuid4())}})
                with self.assertRaises((epoch.Stop,ChannelError)):
                    e.prepare(bad,epoch.sha(epoch.enc(bad)))
                good=self.envelope(invitation=inv)
                raw=epoch.enc(good)
                epoch.put(self.folder/"invitation.json",raw)
                e.prepare(good,epoch.sha(raw))
                e.prepare(good,epoch.sha(raw))
                packet=epoch.decode(epoch.read_bytes(self.folder/"csr-packet.json"))
                invsha=epoch.sha(inv["invitation"].encode("ascii"))
                bundle=self.h.approve(packet,inv)
                approval=self.envelope(invitation_sha256=invsha,bundle=bundle)
                approved_sha=epoch.sha(epoch.enc(approval))
                with self.assertRaises(epoch.Stop):
                    e.complete(self.envelope(invitation_sha256="0"*64,bundle=bundle),approved_sha)
                self.h.authorize(packet,bundle)
                self.h.authority["drop"]=True
                with self.assertRaises(ChannelError):
                    e.complete(approval,approved_sha)
                self.assertEqual(self.h.authority["confirm_calls"],1)
                with self.assertRaises((epoch.Stop,ChannelError)):
                    self.engine().complete(approval,approved_sha)
                recovery=self.envelope(invitation_sha256=invsha,certificate_sha256=bundle["certificate_sha256"],
                                       state="confirmed",allow_hello=True)
                with self.assertRaises(epoch.Stop):
                    self.engine().recover({**recovery,"allow_hello":False})
                self.engine().recover(recovery)
                self.assertEqual(self.h.authority["confirm_calls"],1)
                self.assertEqual(self.h.authority["active"],bundle["certificate_sha256"])
                self.assertEqual(epoch.snapshot(self.active),self.old_snapshot)
                self.assertFalse((self.folder/"journal/promotion.json").exists())
        # Synthetic Core response and separate operator closure projection.
        status={"schema":1,"window_id":self.window,"epoch_id":self.epoch,"scope":self.scope,
                "association_id":self.association,"previous_fingerprint":self.predecessor,
                "certificate_sha256":bundle["certificate_sha256"],"expires_at":bundle["expires_at"],
                "state":"confirmed","hello_verified":True}
        proof=self.envelope(status=status,closed=True,no_work=True,invitation_sha256=invsha)
        proofsha=epoch.sha(epoch.enc(proof))
        original=epoch.move_exclusive
        for bad in ({**proof,"closed":False},{**proof,"status":{**status,"previous_fingerprint":"0"*64}},
                    {**proof,"status":{**status,"hello_verified":False}}):
            with installation_lock(private(self.state)),self.assertRaises(epoch.Stop):
                self.engine().finalize(bad,epoch.sha(epoch.enc(bad)))
        # Every interruption is after a real move and before its marker.
        # Subsequent fresh Epoch/lock instances reconcile identity rather
        # than redo a remote operation or overwrite either directory.
        for _ in range(6):
            def interrupt(src,dst,row):
                moving=os.path.lexists(src)
                original(src,dst,row)
                if moving:
                    raise epoch.Stop("FIXTURE_INTERRUPTION")
            with installation_lock(private(self.state)),patch.object(epoch,"move_exclusive",side_effect=interrupt):
                with self.assertRaisesRegex(epoch.Stop,"FIXTURE_INTERRUPTION"):
                    self.engine().finalize(proof,proofsha)
                with self.assertRaises(epoch.Stop):
                    self.engine().session_config(self.now+1200)
        with installation_lock(private(self.state)):
            self.engine().finalize(proof,proofsha)
            self.engine().finalize(proof,proofsha)
            self.assertEqual(epoch.snapshot(self.folder/"archive/old-profile"),self.old_snapshot)
            for name in epoch.NAMES:
                self.assertEqual(epoch.read_bytes(self.trust/name),pem(self.new_cas[epoch.NAMES.index(name)][1]))
                self.assertEqual(epoch.read_bytes(self.folder/"archive"/name),pem(self.old_cas[epoch.NAMES.index(name)][1]))
            self.assertEqual(epoch.decode(epoch.read_bytes(self.trust/"old-config.json")),self.config)
            close=self.now+1200
            d=self.engine().session_config(close)
            path=self.trust/("session-renewal-"+self.epoch+"-"+str(close)+".json")
            self.assertEqual(epoch.sha(epoch.read_bytes(path)),d)
            self.assertEqual(epoch.decode(epoch.read_bytes(path)),{**self.config,"anchors":pins(self.new_cas),"close_at":close})
        self.assertEqual(self.h.authority["confirm_calls"],1)
        self.assertEqual(list(private(self.state).identity),self.plan["state_identity"])
        self.assertEqual(list(private(self.dest).identity),self.plan["destination_identity"])
        print("TRUST_EPOCH_DELTA=PASS REAL_TLS EXACT_DONOR SAME_UUID OLD_EXPIRED ACK_LOSS_NO_REPLAY SIX_INTERRUPTED_MOVES OLD_ARCHIVE CONFIG_LAST AV=0 CORE_MODEL=1",flush=True)
    def test_no_overwrite_and_unchanged_source(self):
        src=fixture.directory(self.folder,"source")
        dst=fixture.directory(self.folder,"occupied")
        epoch.put(src/"file",b"old")
        epoch.put(dst/"file",b"other")
        before=epoch.snapshot(src)
        with self.assertRaises(epoch.Stop):
            epoch.move_exclusive(src,dst,before)
        self.assertEqual(epoch.snapshot(src),before)
        self.assertEqual(epoch.read_bytes(dst/"file"),b"other")
        print("TRUST_EPOCH_NO_OVERWRITE=PASS",flush=True)
    def test_attended_vocabulary(self):
        pin="a"*64
        self.assertEqual(epoch.parse_attended("stage"),("stage",None,None))
        self.assertEqual(epoch.parse_attended("prepare "+pin),("prepare",pin,None))
        self.assertEqual(epoch.parse_attended("recover "+pin),("recover",pin,None))
        self.assertEqual(epoch.parse_attended("session-config 1234567890"),("session-config",None,1234567890))
        self.assertEqual(epoch.parse_attended("exit"),("exit",None,None))
        for bad in ("","prepare","stage x","finalize "+pin+" x","shell","recover ../a","session-config -1","session-config 01","exit x"):
            with self.assertRaises(epoch.Stop):
                epoch.parse_attended(bad)
        print("TRUST_EPOCH_ATTENDED_VOCABULARY=PASS",flush=True)
    def test_plan_and_anchor_negative(self):
        self.setup_plan(443)
        with installation_lock(private(self.state)):
            self.plan["destination_identity"]=[0,0]
            with self.assertRaises(epoch.Stop):
                self.engine()
            self.plan["destination_identity"]=list(private(self.dest).identity)
            self.plan["new_anchors"][epoch.NAMES[0]]["pem_sha256"]="0"*64
            self.plan_sha=epoch.sha(epoch.enc(self.plan))
            with self.assertRaises(epoch.Stop):
                self.engine().stage()
        self.assertEqual(epoch.snapshot(self.active),self.old_snapshot)
        print("TRUST_EPOCH_WRONG_DESTINATION_AND_ANCHOR=DENIED",flush=True)

if __name__=="__main__":
    unittest.main(verbosity=2)
