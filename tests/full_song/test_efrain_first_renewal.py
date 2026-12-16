"""Only the newly authorized same-epoch composition; no old suites, host or listeners."""
import copy
from pathlib import Path
import sys
import unittest
from unittest.mock import patch, Mock
from types import SimpleNamespace
from uuid import uuid4
ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/"src"),str(ROOT/"experiments/remote_h39_pilot")]
import core_start_h43 as L
from montara_core.application.ports import StorageError
from montara_core.domain.channel import ChannelDenied
def uid():return str(uuid4())
class Delta(unittest.TestCase):
    def fixture(self):
        p={k:None for k in L.KEYS}
        p.update(environment="h43-physical",allowed_subjects=["fixture-a","fixture-b"],db_identity=[1,2],close_at=103000,
            authority_mode=L.BETA_MODE,trust_epoch={"schema":1,"epoch_id":uid(),"policy":L.EPOCH_POLICY,
            "server_ca":"/fixture/server.pem","server_ca_sha256":"a"*64},
            service_mode=L.RENEWAL_MODE,session_seconds=28800,leaf_policy=L.LEAF_BETA_POLICY,song_original_bytes=8*1024**3)
        p.update(authority_dir="/fixture/ca",client_ca="/fixture/client.pem",server_cert="/fixture/service.pem",server_key="/fixture/service.key",ca_sha256="b"*64)
        q={"owner":uid(),"project":uid(),"device_id":uid(),"association_id":uid(),"mode":"renewal","epoch_id":p["trust_epoch"]["epoch_id"],"predecessor":"c"*64}
        p["song_scopes"]=[{"owner":q["owner"],"project":q["project"],"device":q["device_id"],"historical_bytes":123}]
        p["admission"]={"schema":1,"window_id":uid(),"ingress":"exclusive-vpc-v1","plans":[q]}
        return p,q
    def test_exact_finite_scope_and_negative_modes(self):
        p,q=self.fixture()
        self.assertEqual(L.authority_subjects(p),(True,("fixture-a","fixture-b")))
        for key,value in (("epoch_id",uid()),("device_id",uid()),("predecessor",None),("mode","existing")):
            z=copy.deepcopy(p);z["admission"]["plans"][0][key]=value
            with self.assertRaises((StorageError,ChannelDenied)):L.authority_subjects(z)
        for z in ({**p,"close_at":None},{**p,"close_at":0},{**p,"service_until":200000},{**p,"leaf_policy":L.LEAF_LAB_POLICY},{**p,"service_mode":L.PERSISTENT_MODE}):
            with self.assertRaises((StorageError,ChannelDenied)):L.authority_subjects(z)
    def test_composition_selects_week_and_existing_identity(self):
        p,q=self.fixture()
        config=SimpleNamespace(oidc=SimpleNamespace(issuer="https://accounts.google.com",client_secret_file=Path("/fixture/secret")),sqlite_path=Path("/fixture/db"))
        issuer=SimpleNamespace(ca_expires_at=900000,ca_pem="fixture")
        core=Mock();core.identity.renewal_identity.return_value=(config.oidc.issuer,"fixture-a")
        cert=Mock();cert.not_valid_before_utc=L.datetime.fromtimestamp(99000,L.timezone.utc);cert.not_valid_after_utc=L.datetime.fromtimestamp(800000,L.timezone.utc)
        with patch.object(L.time,"time",return_value=100000),patch.object(L.PersistentIssuer,"load",return_value=issuer) as load,patch.object(Path,"read_bytes",return_value=b"fixture"),patch.object(L,"private_file",side_effect=lambda x:Path(x)),patch.object(L.x509,"load_pem_x509_certificate",return_value=cert),patch.object(L,"verify_epoch_service"),patch.object(L,"read_client_secret"),patch.object(L,"OIDCProvider"),patch.object(L,"build_core",return_value=core) as build,patch.object(L,"AuthenticationService") as auth,patch.dict(sys.modules,{"montara_core.application.pairing":SimpleNamespace(SONG_CREDENTIAL_TTL=604800)}):
            L.compose(config,p)
            self.assertEqual(load.call_args.kwargs["leaf_policy"],"leaf-7d-v1")
            self.assertEqual(build.call_args.kwargs["credential_ttl"],604800)
            self.assertEqual(build.call_args.kwargs["reopen_identity"],(1,2))
            self.assertEqual(auth.call_args.kwargs["admitted"],frozenset({(config.oidc.issuer,"fixture-a")}))
            core.identity.renewal_identity.assert_called_once_with(q["owner"],q["project"],q["device_id"],q["predecessor"])
            with self.assertRaises(StorageError):L.compose(config,{**p,"close_at":103601})
            issuer.ca_expires_at=103000+604799
            with self.assertRaises(StorageError):L.compose(config,p)
if __name__=="__main__":unittest.main(verbosity=2)
