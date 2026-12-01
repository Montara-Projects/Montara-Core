"""Focal logic only. No host/profile/fixture/AV/installed gate."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys
import zipfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import provision
import selector as sel
pkg=sel.pkg

class IncrementalPlanTests(unittest.TestCase):
    def test_budget_counts_existing_wheels_without_copy_and_refuses_low_space(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);slot=root/"old";slot.mkdir()
            (slot/"installed.json").write_text(json.dumps({"files":{"venv/a":{"bytes":80000},"app/a":{"bytes":90000}}}))
            (root/"companion-local.zip").write_bytes(b"z"*100)
            wheel=root/"w.whl"
            with zipfile.ZipFile(wheel,"w",compression=zipfile.ZIP_DEFLATED) as z:
                z.writestr("a",b"X"*50000)
            before=wheel.read_bytes()
            with patch.object(provision.shutil,"disk_usage",return_value=type("D",(),{"free":8*1024**3})()):
                result=provision.budget(root,slot,[wheel],[])
            self.assertEqual(result["old_venv_logical_bytes"],80000)
            self.assertEqual(result["wheel_expanded_bytes"],50000)
            self.assertGreater(result["peak_budget_bytes"],result["persistent_budget_bytes"])
            self.assertTrue(result["admissible"])
            with patch.object(provision.shutil,"disk_usage",return_value=type("D",(),{"free":result["peak_budget_bytes"]+provision.FLOOR-1})()):
                self.assertFalse(provision.budget(root,slot,[wheel],[])["admissible"])
            self.assertEqual(wheel.read_bytes(),before)
            self.assertEqual(set(p.name for p in root.iterdir()),{"old","companion-local.zip","w.whl"})

    def test_old_candidate_and_old_manifest_refused_before_execution(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            with self.assertRaises(pkg.PackageRefused):
                sel.verify_installed_candidate(root,sel.OLD)
            archive=root/"old.zip"
            with zipfile.ZipFile(archive,"w") as z:
                z.writestr("manifest.json",json.dumps({"format":2}))
            with patch.object(pkg,"target",side_effect=AssertionError("must not execute runtime")):
                with self.assertRaises(pkg.PackageRefused):
                    pkg.verify(archive,pkg.sha(archive))

    def test_selector_requires_retirement_and_refuses_consumed_handoff(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);state=root/"state";state.mkdir()
            marker=state/"continuation-v1.json";new="a"*64
            with patch.object(sel,"verify_installed_candidate",return_value=("synthetic",)) as verify, \
                 patch.object(sel,"fixture",side_effect=pkg.PackageRefused("not retired")) as fixture:
                with self.assertRaises(pkg.PackageRefused): sel.admit(root,new)
                verify.assert_called_once_with(root,new);fixture.assert_called_once_with(root,"verify")
            with patch.object(sel,"verify_installed_candidate",return_value=("synthetic",)), \
                 patch.object(sel,"fixture",return_value=sel.PASS):
                self.assertEqual(sel.admit(root,new),("synthetic",))
            marker.write_text("{}")
            with patch.object(sel,"verify_installed_candidate",side_effect=AssertionError("must not proceed")):
                with self.assertRaises(pkg.PackageRefused): sel.admit(root,new)
            marker.unlink()
            def consume(*args): marker.write_text("{}");return sel.PASS
            with patch.object(sel,"verify_installed_candidate",return_value=("synthetic",)),patch.object(sel,"fixture",side_effect=consume):
                with self.assertRaises(pkg.PackageRefused): sel.admit(root,new)

if __name__=="__main__":
    unittest.main(verbosity=2)
