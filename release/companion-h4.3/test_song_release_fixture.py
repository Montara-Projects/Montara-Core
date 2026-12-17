"""Differential synthetic provenance/RECORD fixture; no product wheels/build/install."""
import base64
import csv
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
import zipfile
import song_release as s
import protected_release as historical
import mac_wheel_plan as mac

def sha(b):return hashlib.sha256(b).hexdigest()

class ProtectedSong(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.src=self.root/"src"
        (self.src/"montara_core").mkdir(parents=True)
        (self.src/"montara_core/__init__.py").write_bytes(b"# synthetic\n")
        self.wheel=self.root/s.WHEEL
        self.manifest=self.root/s.PROVENANCE

    def zip_fixture(self,*,broken_record=False,wrong_source=False,wrong_tag=False):
        d="montara_core-0.1.0.dist-info/"
        files={"montara_core/__init__.py":b"# wrong\n" if wrong_source else b"# synthetic\n",
               d+"METADATA":b'Name: montara-core\nVersion: 0.1.0\nRequires-Dist: PyJWT[crypto]==2.15.1; extra == "oidc"\n',
               d+"WHEEL":b"Root-Is-Purelib: true\nTag: "+(b"cp312-none-win_amd64" if wrong_tag else b"py3-none-any")+b"\n"}
        f=io.StringIO();w=csv.writer(f,lineterminator="\n")
        for name,value in files.items():
            w.writerow([name,"sha256="+base64.urlsafe_b64encode(hashlib.sha256(value).digest()).decode().rstrip("="),
                        str(len(value)+(1 if broken_record else 0))])
        w.writerow([d+"RECORD","",""]);files[d+"RECORD"]=f.getvalue().encode()
        with zipfile.ZipFile(self.wheel,"w") as z:
            for n,b in files.items():z.writestr(n,b)
        return self.write_manifest()

    def write_manifest(self,**changes):
        m={"format":1,"scope":"h43-physical-synthetic-attended","python":"3.12.12","core_commit":"a"*40,"core_tree":"b"*40,
           "files":{"wheels/"+s.WHEEL:{"size":self.wheel.stat().st_size,"sha256":historical.sha(self.wheel)}}}
        m.update(changes)
        self.manifest.write_bytes(json.dumps(m).encode())
        return historical.sha(self.manifest)

    def test_exact_common_wheel_and_mac_closure(self):
        pin=s.source_manifest(self.manifest,self.zip_fixture())
        s.verify_wheel(self.wheel,pin,self.src)
        plan,old=mac.load_closure()
        _,new=mac.load_closure(core_row=pin["wheel"])
        self.assertEqual(len(old),len(new))
        self.assertEqual({k:v for k,v in old.items() if k!="montara-core"},
                         {k:v for k,v in new.items() if k!="montara-core"})
        self.assertEqual(old["montara-core"]["sha256"],historical.WHEEL_SHA256)
        self.assertEqual(new["montara-core"]["sha256"],pin["wheel"]["sha256"])

    def test_external_digest_and_old_donor_refused(self):
        self.zip_fixture()
        with self.assertRaises(RuntimeError):s.source_manifest(self.manifest,"0"*64)
        digest=self.write_manifest(core_commit=historical.CORE)
        with self.assertRaises(RuntimeError):s.source_manifest(self.manifest,digest)
        digest=self.write_manifest(files={"wheels/"+s.WHEEL:{"size":historical.WHEEL_BYTES,"sha256":historical.WHEEL_SHA256}})
        with self.assertRaises(RuntimeError):s.source_manifest(self.manifest,digest)

    def test_record_source_and_platform_independent(self):
        for kw in ({"broken_record":True},{"wrong_source":True},{"wrong_tag":True}):
            with self.subTest(case=kw):
                pin=s.source_manifest(self.manifest,self.zip_fixture(**kw))
                with self.assertRaises(RuntimeError):s.verify_wheel(self.wheel,pin,self.src)

    def test_candidate_cannot_claim_legacy_caps_or_provenance(self):
        pin=s.source_manifest(self.manifest,self.zip_fixture())
        r=pin["wheel"]
        m={**s.pins(pin),"wheels":{"montara-core":r},
            "files":{"wheels/"+s.WHEEL:{k:r[k] for k in ("bytes","sha256")},
                     "app/h43/"+s.PROVENANCE:{"sha256":pin["core_manifest_sha256"]}},
            "compatibility":{"capabilities":["lifecycle.v1","mix.pcm.v1","export.stage-frame-v1","song.full.v1"]}}
        s.verify_slot_manifest(m,pin)
        m["compatibility"]["capabilities"].pop()
        with self.assertRaises(RuntimeError):s.verify_slot_manifest(m,pin)

if __name__=="__main__":unittest.main()
