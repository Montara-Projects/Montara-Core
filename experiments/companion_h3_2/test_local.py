from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import hashlib
import unittest
from unittest.mock import patch
import os
import sys
import subprocess
from local import link_at


def fixture_write(path, data):
    path.write_bytes(data)
    if os.name == "nt":
        from native_fs import own_new
        own_new(path)


def private_dir(path):
    if os.name == "nt":
        from native_fs import make_private
        make_private(path)
    else:
        path.mkdir(mode=0o700)
from montara_core.domain.execution import OutputProfile, Shot, snapshot_document, snapshot_digest
from local import Registry, Publication, LocalError, validate_envelope, verify_portable_receipt


class LocalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.originals = self.root / "originals"
        self.work = self.root / "work"
        self.exports = self.root / "exports"
        for d in (self.originals, self.work, self.exports):
            private_dir(d)
        self.data = b"A" * 65536 + b"middle" + b"Z" * 65536
        self.source_path = self.originals / "camera.mp4"
        fixture_write(self.source_path,self.data)
        self.source = {"representation_id": "rep", "revision": 1, "role": "original",
                       "sha256": hashlib.sha256(self.data).hexdigest(), "size_bytes": len(self.data)}
        self.context = ("v2", "owner", "project", "device")
        self.scope = {"environment":"v2","owner":"owner","project":"project",
                      "job":"job","task":"task","attempt":"attempt","generation":1,
                      "device":"device","origin":"https://test.invalid","operation":"export"}
        self.snapshot = snapshot_document("recipe", "rep", (Shot("rep",0,100),), OutputProfile(),
                                          [{k:self.source[k] for k in ("representation_id","sha256","size_bytes")}])
        self.registry = Registry()
        self.registry.register(self.context, self.source, self.originals, "camera.mp4")

    def stage(self, sources=None, scope=None, snapshot=None, sha=None):
        snap = snapshot or self.snapshot
        return self.registry.stage(self.context, sources or [self.source], snap,
                                   sha or snapshot_digest(snap), scope or self.scope, self.work)

    def test_staging_verified_once_and_exclusive(self):
        spec, metrics = self.stage()
        self.assertEqual(spec.inputs[0].path.read_bytes(), self.data)
        self.assertEqual(metrics["staged_bytes"], len(self.data))
        self.assertNotEqual(spec.inputs[0].path.stat().st_ino, self.source_path.stat().st_ino)
        with self.assertRaises(FileExistsError):
            self.stage()
        self.assertEqual(self.source_path.read_bytes(), self.data)

    def test_changed_middle(self):
        self.source_path.write_bytes(b"A"*65536 + b"change" + b"Z"*65536)
        with self.assertRaisesRegex(LocalError, "changed"):
            self.stage()

    def test_symlink_replacement(self):
        other = self.originals / "other.mp4"
        fixture_write(other,self.data)
        self.source_path.unlink()
        if os.name == "nt":
            # A junction needs no symlink privilege; reject a reparse root.
            self.source_path.write_bytes(self.data)
            self.originals.rename(self.root/"moved")
            subprocess.run(["cmd","/c","mklink","/J",str(self.originals),str(self.root/"moved")],
                           check=True,capture_output=True)
            try:
                with self.assertRaises((OSError,LocalError)):
                    self.stage()
            finally:
                os.rmdir(self.originals)
        else:
            self.source_path.symlink_to(other)
            with self.assertRaises(OSError):
                self.stage()

    def test_root_replaced(self):
        self.originals.rename(self.root/"old")
        private_dir(self.originals)
        self.source_path.write_bytes(self.data)
        with self.assertRaisesRegex(LocalError, "root changed"):
            self.stage()

    def test_scope_role_snapshot_pin_and_bounds(self):
        for source, scope, sha in [
            ({**self.source,"role":"proxy"}, self.scope, snapshot_digest(self.snapshot)),
            (self.source, {**self.scope,"owner":"other"}, snapshot_digest(self.snapshot)),
            (self.source, self.scope, "0"*64),
        ]:
            with self.assertRaises(LocalError):
                self.stage([source], scope, sha=sha)
        changed = {**self.snapshot,"stage_semantics":{**self.snapshot["stage_semantics"],"engine_revision":"bad"}}
        with self.assertRaisesRegex(LocalError, "pin"):
            self.stage(snapshot=changed)
        self.registry.max_total = 1
        with self.assertRaisesRegex(LocalError, "limit"):
            self.stage()
        self.assertFalse(list(self.work.iterdir()))

    def candidate(self):
        spec, _ = self.stage()
        root = spec.workspace/"engine"
        private_dir(root)
        path = root/"candidate.mp4"
        fixture_write(path,b"NOT MP4 fixture")
        manifest = {"attempt_id":"attempt","job_id":"job","task_id":"task","generation":1,
                    "candidate":{"sha256":hashlib.sha256(path.read_bytes()).hexdigest(),
                                 "size_bytes":path.stat().st_size}}
        pub=Publication(self.exports)
        pub.prepare(scope=self.scope,envelope_sha256="e"*64,request_id="request",
                    manifest=manifest,workspace=spec.workspace,location_id="location")
        return pub,spec.workspace,path,manifest

    @staticmethod
    def verify(record, receipt):
        return receipt == {"location_id":record["location_id"],"candidate":record["manifest"]["candidate"]}

    def test_receipt_recovery_no_candidate_read_after_publish(self):
        pub,workspace,path,manifest=self.candidate()
        receipt={"location_id":"location","candidate":manifest["candidate"]}
        # first publication after simulated lost ACK / new local instance
        pub=Publication(self.exports)
        output=pub.reconcile(attempt="attempt",workspace=workspace,receipt=receipt,verify_receipt=self.verify)
        self.assertEqual(output.read_bytes(),path.read_bytes())
        path.unlink()
        self.assertEqual(pub.reconcile(attempt="attempt",workspace=workspace,receipt=receipt,
                                      verify_receipt=self.verify),output)
        output.unlink()
        with self.assertRaisesRegex(LocalError,"missing"):
            pub.reconcile(attempt="attempt",workspace=workspace,receipt=receipt,verify_receipt=self.verify)

    def test_wrong_receipt_and_collision(self):
        pub,workspace,path,manifest=self.candidate()
        receipt={"location_id":"location","candidate":manifest["candidate"]}
        with self.assertRaisesRegex(LocalError,"receipt"):
            pub.reconcile(attempt="attempt",workspace=workspace,receipt={},verify_receipt=self.verify)
        target=self.exports/"location.mp4"
        fixture_write(target,b"other")
        with self.assertRaisesRegex(LocalError,"collision"):
            pub.reconcile(attempt="attempt",workspace=workspace,receipt=receipt,verify_receipt=self.verify)
        self.assertEqual(target.read_bytes(),b"other")
        self.assertEqual(path.read_bytes(),b"NOT MP4 fixture")

    def test_altered_candidate_after_intent(self):
        pub,workspace,path,manifest=self.candidate()
        receipt={"location_id":"location","candidate":manifest["candidate"]}
        path.write_bytes(b"changed")
        with self.assertRaisesRegex(LocalError,"altered"):
            pub.reconcile(attempt="attempt",workspace=workspace,receipt=receipt,verify_receipt=self.verify)
        self.assertFalse((self.exports/"location.mp4").exists())

    def test_recover_after_pending_before_link(self):
        pub,workspace,path,manifest=self.candidate()
        receipt={"location_id":"location","candidate":manifest["candidate"]}
        real_link=link_at
        def interrupt(src,source,dst,target):
            if source=="candidate.mp4":
                raise InterruptedError("simulated crash before link")
            return real_link(src,source,dst,target)
        with patch("local.link_at",side_effect=interrupt), self.assertRaises(InterruptedError):
            pub.reconcile(attempt="attempt",workspace=workspace,receipt=receipt,verify_receipt=self.verify)
        output=Publication(self.exports).reconcile(attempt="attempt",workspace=workspace,
                        receipt=receipt,verify_receipt=self.verify)
        self.assertEqual(output.read_bytes(),path.read_bytes())

    def test_recover_after_link_before_confirm(self):
        pub,workspace,path,manifest=self.candidate()
        receipt={"location_id":"location","candidate":manifest["candidate"]}
        write=pub._write_marker
        def interrupt(fd,marker,record):
            if marker.endswith(".confirmed"):
                raise InterruptedError("simulated crash before confirmation")
            return write(fd,marker,record)
        with patch.object(pub,"_write_marker",side_effect=interrupt), self.assertRaises(InterruptedError):
            pub.reconcile(attempt="attempt",workspace=workspace,receipt=receipt,verify_receipt=self.verify)
        output=Publication(self.exports).reconcile(attempt="attempt",workspace=workspace,
                        receipt=receipt,verify_receipt=self.verify)
        self.assertEqual(output.read_bytes(),path.read_bytes())

    def test_envelope_checks_before_io(self):
        from montara_core.domain.execution import canonical_json
        envelope={"schema":1,"protocol":1,"capability":"export.stage-engineering-v0",
                  "profile":"stage-engineering-v0","scope":self.scope,"request_id":"request",
                  "snapshot":self.snapshot,"snapshot_sha256":snapshot_digest(self.snapshot),
                  "sources":[self.source],"max_candidate_bytes":100}
        def digest(value):
            return hashlib.sha256(canonical_json(value).encode()).hexdigest()
        self.assertEqual(validate_envelope(envelope,digest(envelope),self.scope,"request"),envelope)
        for key,value in (("protocol",2),("profile","other"),("capability","other")):
            altered={**envelope,key:value}
            with self.assertRaises(LocalError):
                validate_envelope(altered,digest(altered),self.scope,"request")
        with self.assertRaises(LocalError):
            validate_envelope(envelope,"0"*64,self.scope,"request")
        with self.assertRaises(LocalError):
            validate_envelope(envelope,digest(envelope),{**self.scope,"device":"other"},"request")
        self.assertFalse(list(self.work.iterdir()))

    def test_exact_portable_receipt(self):
        record={"scope":self.scope,"request_id":"delivery","envelope_sha256":"e"*64,
                "location_id":"loc","manifest":{"recipe_revision_id":"recipe",
                "snapshot_sha256":"s"*64,"stage_semantics":{"id":"stage-engineering-v0"},
                "candidate":{"sha256":"c"*64,"size_bytes":12}}}
        receipt={"schema":1,"receipt_id":"attempt","job_id":"job","task_id":"task",
                 "attempt_id":"attempt","generation":1,"recipe_revision_id":"recipe",
                 "snapshot_sha256":"s"*64,"envelope_sha256":"e"*64,"request_id":"delivery",
                 "sha256":"c"*64,"size_bytes":12,"stage_semantics":{"id":"stage-engineering-v0"},
                 "location":{"kind":"local","id":"loc","device":"device"},
                 "availability":"unverified_local"}
        self.assertTrue(verify_portable_receipt(record,receipt))
        for key,value in (("receipt_id","other"),("sha256","bad"),("availability","verified"),
                          ("location",{"kind":"local","id":"loc","device":"other"})):
            self.assertFalse(verify_portable_receipt(record,{**receipt,key:value}))

    @unittest.skipUnless(os.name == "nt", "Windows DACL test")
    def test_acl_other_principal_denied(self):
        import win32security
        from native_fs import current_sid, verify_private
        acl=win32security.ACL()
        acl.AddAccessAllowedAce(win32security.ACL_REVISION,0x1F01FF,current_sid())
        acl.AddAccessAllowedAce(win32security.ACL_REVISION,0x120089,
                                  win32security.ConvertStringSidToSid("S-1-1-0"))
        win32security.SetNamedSecurityInfo(str(self.source_path),win32security.SE_FILE_OBJECT,
            win32security.DACL_SECURITY_INFORMATION|win32security.PROTECTED_DACL_SECURITY_INFORMATION,
            None,None,acl,None)
        with self.assertRaises(OSError):
            verify_private(self.source_path)
        with self.assertRaises(OSError):
            self.stage()

if __name__=="__main__":
    unittest.main()
