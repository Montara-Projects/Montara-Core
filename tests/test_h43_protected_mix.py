"""H4.3a protected schema12 reopen, no audiovisual or transport replay.

Real installed Core, SQLite, POSIX non-root identity, persistent CA and
issued credential ledger. OIDC and authenticated TLS input are represented
at the trusted application boundary. Metadata-only publications.
"""
from contextlib import closing
from dataclasses import asdict, replace
from hashlib import sha256
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

SOURCE=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(SOURCE/"experiments"/p) for p in ("remote_h39_pilot","remote_h39_credentials")]
from persistent_issuer import PersistentIssuer
import test_h42_mix_authority as mix_fixture
from montara_core.application.identity import OIDCSettings, Session
from montara_core.application.ports import StorageError
from montara_core.bootstrap.config import Config
from montara_core.bootstrap.core import build_core
from montara_core.domain.channel import ChannelDenied
from montara_core.domain.companion import envelope_digest
from montara_core.domain.execution import canonical_json
import montara_core

ENV="h43-physical"
ORIGIN="https://owner.test"
ISSUER="https://issuer.test"
BOTH=mix_fixture.BOTH


def identity(path):
    info=path.stat()
    return info.st_dev,info.st_ino


class ProtectedMixTests(unittest.TestCase):
    def setUp(self):
        self.assertEqual(os.name,"posix")
        self.assertNotEqual(os.geteuid(),0)
        self.assertNotIn(str(SOURCE/"src"),str(montara_core.__file__))
        old=os.umask(0o077)
        self.addCleanup(os.umask,old)
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        self.path=self.root/"core.db"
        settings=OIDCSettings(ISSUER,ISSUER+"/auth",ISSUER+"/token",ISSUER+"/jwks",
            "synthetic-client",self.root/"unused",ORIGIN)
        self.config=Config(sqlite_path=self.path,oidc=settings)
        self.ca_path=self.root/"authority"
        self.ca=PersistentIssuer.initialize(self.ca_path,now=int(time.time()))
        self.ca_pin=self.ca.ca_sha256

    def build(self,*,path=None,env=ENV,pin=None,mix=True,frame=None,issuer=True):
        cfg=replace(self.config,sqlite_path=path) if path is not None else self.config
        signer=PersistentIssuer.load(self.ca_path,expected_ca_sha256=self.ca_pin,now=int(time.time())) if issuer else None
        return build_core(cfg,enable_companion=True,enable_channel=True,enable_lifecycle=True,
            pairing_environment=env,certificate_issuer=signer,enable_frame_recipes=mix if frame is None else frame,
            enable_mix=mix,reopen_identity=pin)

    def initialize(self,path=None,*,mix=True,issuer=True):
        # Same exclusive initialization seam as H3.10 core_start.compose.
        # This is not a serve/cancel path; Efrain owns the physical launcher.
        path=self.path if path is None else path
        fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
        try:
            st=os.fstat(fd)
            pin=(st.st_dev,st.st_ino)
        finally:
            os.close(fd)
        self.build(path=path,mix=mix,issuer=issuer)
        self.assertEqual(identity(path),pin)
        self.assertEqual(path.stat().st_mode&0o777,0o600)
        return pin

    def refuse(self,path=None,*,pin=None,**kwargs):
        path=self.path if path is None else path
        if pin is None:
            pin=identity(path)
        # Compare actual file bytes, not just version. A failed reopen must
        # not change the supplied database or create a missing replacement.
        before=path.read_bytes() if path.is_file() else None
        with self.assertRaises((StorageError,ValueError)):
            self.build(path=path,pin=pin,**kwargs)
        if before is None:
            self.assertFalse(path.exists())
        else:
            self.assertEqual(path.read_bytes(),before)

    def owner(self,core):
        account=core.identity.resolve_identity(ISSUER,"owner-a")
        return Session(account,time.monotonic()+3600,secrets.token_urlsafe(32))

    def post(self,core,session,op,body):
        return core.pairing.browser_request(session,op,body)

    def link(self,core,session,project):
        invite=self.post(core,session,"invite",{"project_id":project,"rotate_device_id":None,"consent":True})
        key=ec.generate_private_key(ec.SECP256R1())
        csr=x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).sign(
            key,hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode("ascii")
        confirm=secrets.token_urlsafe(32)
        approved=self.post(core,session,"invite-approve",{"invitation":invite["invitation"],"csr":csr,
            "csr_sha256":sha256(csr.encode("ascii")).hexdigest(),
            "confirmation_sha256":sha256(confirm.encode("ascii")).hexdigest(),"consent":True})
        cert=approved["certificate_sha256"]
        result=core.channel.dispatch(cert,"pair-confirm",{"nonce":str(uuid4()),"code":invite["invitation"],"confirmation":confirm})
        self.assertEqual(result["scope"],invite["scope"])
        return cert,invite["scope"],approved

    def device(self,core,cert,op,**body):
        if op=="hello":
            proto={"protocol_min":1,"protocol_max":1}
        else:
            proto={"protocol":1}
        return core.channel.dispatch(cert,op,{**proto,"capabilities":BOTH,"issued_at":int(time.time()),"nonce":str(uuid4()),**body})

    def publish(self,core,session,project,scope,cert,revision,key,manifest,*,mix):
        post=lambda op,body:self.post(core,session,op,body)
        self.device(core,cert,"hello")
        job=post("create-mix-job" if mix else "create-job",
            {"project_id":project,"key":key,("mix_revision_id" if mix else "recipe_id"):revision["id"],"consent":True})
        ref=post("claim",{"job_id":job["id"],"consent":True})
        post("assign",{"device_id":scope["device"],"ref":ref,"request_id":key,"consent":True})
        grant=self.device(core,cert,"issue-execution",ref=ref,request_id=key)
        env=grant["envelope"]
        self.device(core,cert,"authorize-execution",ref=ref,grant=grant["grant"],envelope_sha256=envelope_digest(env))
        receipt=self.device(core,cert,"commit",ref=ref,grant=grant["grant"],envelope_sha256=envelope_digest(env),
            candidate_manifest=manifest(ref,env),location_id=str(uuid4()))
        read=self.device(core,cert,"issue-receipt",ref=ref,request_id=key)["grant"]
        return ref,receipt,read

    def test_exact_reopen_preserves_authority_and_derived_receipts(self):
        pin=self.initialize()
        initial=self.path.read_bytes()
        with self.assertRaises(FileExistsError):
            self.initialize()
        self.assertEqual(self.path.read_bytes(),initial)
        core=self.build(pin=pin)
        session=self.owner(core)
        project=core.projects.create_project(session.account,"synthetic").id
        cert,scope,issued=self.link(core,session,project)
        retired,retired_scope,_=self.link(core,session,project)
        rows=[self.device(core,cert,"register-original",selection_id=str(uuid4()),kind=k,
            role="original",sha256=sha256(str(i).encode()).hexdigest(),size_bytes=128,consent=True)
            for i,k in enumerate(("video","video","audio","audio"))]
        post=lambda op,body:self.post(core,session,op,body)
        mix=post("save-mix-recipe",{"project_id":project,"expected_revision":None,"device_id":scope["device"],
            "song_start_sample":0,"sample_count":288000,"tracks":[{"representation_id":row["representation_id"],
            "offset_samples":0,"role":"bass" if i==0 else "keys","fader_db":0,"mute":False}
            for i,row in enumerate(rows[2:])],"consent":True})
        ref1,receipt1,read1=self.publish(core,session,project,scope,cert,mix,"mix-state",
            lambda ref,env:mix_fixture.MixAuthorityTests.manifest(self,mix),mix=True)
        binding=receipt1["binding"]
        def save_frame(parent,cut):
            return post("save-frame-recipe",{"project_id":project,"expected_revision":parent,"master":binding["representation_id"],
                "shots":[{"representation_id":rows[0]["representation_id"],"song_start_frame":0,"source_start_frame":0,"frame_count":cut},
                         {"representation_id":rows[1]["representation_id"],"song_start_frame":cut,"source_start_frame":cut,"frame_count":180-cut}],
                "consent":True})
        recipe1=save_frame(None,60)
        recipe2=save_frame(recipe1["id"],61)
        preview=self.device(core,cert,"read-preview",recipe_revision_id=recipe2["id"])
        def export_manifest(ref,env):
            sem=env["snapshot"]["stage_semantics"]
            return {"schema":2,"job_id":ref["job_id"],"task_id":ref["task_id"],"attempt_id":ref["id"],
                "generation":ref["generation"],"recipe_revision_id":recipe2["id"],"snapshot_sha256":env["snapshot_sha256"],
                "stage_semantics":sem,"candidate":{"sha256":"a"*64,"size_bytes":128,
                    "engine_version":sem["engine_version"],"engine_revision":sem["engine_revision"]}}
        ref2,receipt2,read2=self.publish(core,session,project,scope,cert,recipe2,"export-state",export_manifest,mix=False)
        post("revoke",{"device_id":retired_scope["device"],"consent":True})
        before=self.path.read_bytes()
        ca_before=(self.ca_path/"authority.json").read_bytes()
        del core
        reopened=self.build(pin=pin)
        self.assertEqual(self.path.read_bytes(),before)
        self.assertEqual((self.ca_path/"authority.json").read_bytes(),ca_before)
        self.assertEqual(self.owner(reopened).account,session.account)
        self.assertEqual(reopened.projects.get_project(session.account,project).id,project)
        for recipe in (recipe1,recipe2):
            self.assertEqual(canonical_json(asdict(reopened.media.get_recipe(session.account,recipe["id"]))),canonical_json(recipe))
        view=self.post(reopened,session,"get-mix-recipe",{"project_id":project,"mix_revision_id":mix["id"],"consent":True})
        self.assertEqual(view["plan"],mix["plan"])
        self.assertEqual(view["binding"],binding)
        self.assertEqual(self.device(reopened,cert,"read-mix-binding",mix_revision_id=mix["id"])["binding"],binding)
        self.assertEqual(self.device(reopened,cert,"read-preview",recipe_revision_id=recipe2["id"]),preview)
        self.assertEqual(self.device(reopened,cert,"read-receipt",ref=ref1,grant=read1),receipt1)
        self.assertEqual(self.device(reopened,cert,"read-receipt",ref=ref2,grant=read2),receipt2)
        with self.assertRaises(ChannelDenied):
            self.device(reopened,retired,"hello")
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(),(12,))
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(),[])
            self.assertEqual(db.execute("SELECT count(*) FROM attempts WHERE state='succeeded'").fetchone(),(2,))
            self.assertEqual(db.execute("SELECT count(*) FROM companion_deliveries WHERE receipt IS NOT NULL").fetchone(),(2,))
            self.assertEqual(db.execute("SELECT count(*) FROM remote_issued_keys").fetchone(),(2,))
            self.assertEqual(db.execute("SELECT certificate FROM remote_invitations WHERE certificate_sha256=? AND confirmed=1",(cert,)).fetchone(),(issued["certificate"],))
            self.assertEqual(db.execute("SELECT revoked FROM channel_credentials WHERE fingerprint=?",(retired,)).fetchone(),(1,))
            self.assertEqual(db.execute("SELECT count(*) FROM media_locations").fetchone(),(0,))
        print("H43_REOPEN_SCHEMA12_AUTHORITY=PASS REVISIONS_BINDING_RECEIPTS=UNCHANGED CA_LEDGER_REVOKE=PASS AV=0",flush=True)

    def test_file_guard_before_and_during_operation(self):
        pin=self.initialize()
        core=self.build(pin=pin)
        saved=self.root/"saved.db"
        self.path.rename(saved)
        self.refuse(pin=pin)
        with self.assertRaises(StorageError):
            core.projects.list_projects(str(uuid4()))
        self.assertFalse(self.path.exists())
        shutil.copyfile(saved,self.path)
        self.path.chmod(0o600)
        self.refuse(pin=pin)
        with self.assertRaises(StorageError):
            core.projects.list_projects(str(uuid4()))
        self.path.unlink()
        self.path.symlink_to(saved)
        self.refuse(pin=pin)
        self.path.unlink()
        saved.rename(self.path)
        link=self.root/"hard.db"
        os.link(self.path,link)
        self.refuse(pin=pin)
        link.unlink()
        self.path.chmod(0o644)
        self.refuse(pin=pin)
        self.path.chmod(0o600)
        self.root.chmod(0o755)
        try:
            self.refuse(pin=pin)
        finally:
            self.root.chmod(0o700)
        # The actual mode=rw open must refuse disappearance AFTER the first
        # guard, not just the easy case where lstat already sees absence.
        original=core.identity._verify_reopen_file
        def disappear():
            original()
            self.path.rename(saved)
        with patch.object(core.identity,"_verify_reopen_file",side_effect=disappear):
            with self.assertRaises(StorageError):
                core.projects.list_projects(str(uuid4()))
        self.assertFalse(self.path.exists())
        saved.rename(self.path)
        self.assertEqual(identity(self.path),pin)
        self.build(pin=pin)
        print("H43_FILE_GUARDS=PASS NO_CREATE_AT_START_OR_OPERATION_OR_OPEN_RACE=PASS",flush=True)

    def test_exact_schema_scope_and_legacy_profiles(self):
        pin=self.initialize()
        self.refuse(pin=pin,env="wrong-scope")
        self.refuse(pin=pin,mix=False)
        self.refuse(pin=pin,issuer=False)
        self.refuse(pin=pin,frame=False)
        for value in ([],(True,1),(-1,1),(1,),("1",1)):
            self.refuse(pin=value)
        zero=self.root/"zero.db"
        with closing(sqlite3.connect(zero)) as db:
            db.execute("VACUUM")
        zero.chmod(0o600)
        self.assertGreater(zero.stat().st_size,0)
        self.refuse(zero)
        empty=self.root/"empty.db"
        empty.touch(mode=0o600)
        self.refuse(empty)
        corrupt=self.root/"corrupt.db"
        corrupt.write_bytes(b"not a database"*400)
        self.refuse(corrupt)
        for kind in ("ddl","foreign"):
            target=self.root/(kind+".db")
            shutil.copyfile(self.path,target)
            with closing(sqlite3.connect(target)) as db:
                if kind=="ddl":
                    db.execute("CREATE TABLE unexpected(id TEXT)")
                else:
                    db.execute("INSERT INTO projects VALUES (?,?,?)",(str(uuid4()),str(uuid4()),"broken"))
                db.commit()
            self.refuse(target)
        legacy=self.root/"legacy.db"
        legacy_pin=self.initialize(legacy,mix=False)
        self.refuse(legacy,pin=legacy_pin)
        old=self.build(path=legacy,mix=False,pin=legacy_pin)
        actor=old.identity.resolve_identity(ISSUER,"legacy")
        self.assertEqual(self.build(path=legacy,mix=False,pin=legacy_pin).identity.resolve_identity(ISSUER,"legacy"),actor)
        with closing(sqlite3.connect(legacy)) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(),(10,))
        lab=self.root/"lab.db"
        lab_pin=self.initialize(lab,issuer=False)
        self.refuse(lab,pin=lab_pin)
        self.build(path=lab,issuer=False)
        self.build(path=self.path)
        with closing(sqlite3.connect(lab)) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(),(11,))
        print("H43_SCHEMA0_10_11_WRONG_SCOPE_DDL_FK_CORRUPT=DENIED LEGACY10_AND_LAB11_12=PASS",flush=True)


if __name__=="__main__":
    unittest.main(verbosity=2)
