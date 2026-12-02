"""Focal installed interfaces only: no Core, network, AV or physical machine."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import selector as sel
pkg=sel.pkg

def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value)
    return value

def installed(slot):
    launch=slot/"app/launch.py"
    py=pkg.python_at(slot)
    # Both real CLI help paths must import from the installed payload.
    for entry,marker in (("credentials","recovery-request"),("lifecycle","--credential-profile")):
        out=pkg.command([py,"-I","-B",launch,entry,"--help"],cwd=slot.parent)
        assert marker in out
    code=("import sys;from pathlib import Path;sys.path[:0]=[sys.argv[1],sys.argv[2]];"
          "import credentials,client,lifecycle,local,native_fs,cryptography,win32api,montara_core;"
          "assert Path(credentials.__file__).resolve()==Path(sys.argv[1])/'credentials.py';"
          "assert Path(montara_core.__file__).resolve().is_relative_to(Path(sys.prefix));"
          "assert Path(cryptography.__file__).resolve().is_relative_to(Path(sys.prefix));"
          "assert Path(win32api.__file__).resolve().is_relative_to(Path(sys.prefix));"
          "assert lifecycle.SHORT_LAYOUT=='short-v1';print('MANAGED_INSTALLED_IMPORTS=PASS')")
    assert "MANAGED_INSTALLED_IMPORTS=PASS" in pkg.command([py,"-I","-B","-c",code,
           slot/"app/companion_h3_3",slot/"app/companion_h3_2"],cwd=slot.parent)
    m=module("installed_launch",launch)
    root=slot.parent.parent
    state=root/"state";profile=root/"wan-profiles/pilot-a"
    args=["--state",str(state),"--credential-profile",str(profile),"--ca",str(root/"server.pem"),
          "--issuer-ca",str(root/"client.pem"),"--service-name","pilot.invalid","--host","127.0.0.1","--port","443"]
    script,opts=m.invocation(["lifecycle",*args,"discover"])
    assert script.name=="lifecycle.py" and "--short-workspace" in opts and "--credential-dir" not in opts
    script,opts=m.invocation(["credentials",*args,"recovery-request"])
    assert script.name=="credentials.py" and opts[-1]=="recovery-request"
    for bad in (["pairing","--help"],["lifecycle",*args,"retire-local"],
                ["lifecycle",*args,"discover","--credential-dir","old"],
                ["credentials",*args,"prepare","--pilot-endpoint","8.8.8.8:443"],
                ["lifecycle",*args,"run-once","--renderer","wrong","--engine","wrong"]):
        try:m.invocation(bad)
        except SystemExit:pass
        else:raise AssertionError("unsafe managed invocation accepted")
    print("MANAGED_INSTALLED_ENTRYPOINTS=PASS; SHORT_LAYOUT=PASS; NO_LEGACY=PASS; PUBLIC_DIALS=0; AV_RENDERS=0",flush=True)

class Closure(unittest.TestCase):
    def test_incomplete_predecessor_refused(self):
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            (root/"state").mkdir()
            (root/"state/continuation-v1.json").write_text(json.dumps({"new_candidate":sel.OLD,"new_recipe":sel.OLD_RECIPE,"new_run":"a"*32}))
            with self.assertRaises((OSError,pkg.PackageRefused)):
                sel.recovery(root)
    def test_missing_historical_lock_is_not_created(self):
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            (root/"state").mkdir()
            lock=root/"state/companion.lock"
            with patch.object(sel,"recovery",side_effect=AssertionError("must stop before closure")):
                with self.assertRaises((OSError,pkg.PackageRefused)):
                    sel.completed_predecessor(root)
            self.assertFalse(lock.exists())
            lock.write_bytes(b"")
            with patch.object(sel,"recovery",side_effect=AssertionError("must stop before closure")):
                with self.assertRaises(pkg.PackageRefused):
                    sel.completed_predecessor(root)
            self.assertEqual(lock.read_bytes(),b"")
    def test_old_digest_refused_before_profile(self):
        with patch.object(sel,"shared",side_effect=AssertionError("must not reach profile")):
            with self.assertRaises(pkg.PackageRefused):
                sel.verify_installed_candidate(Path("."),sel.OLD)

if __name__=="__main__":
    if len(sys.argv)==3 and sys.argv[1]=="installed":
        installed(Path(sys.argv[2]))
    else:unittest.main(verbosity=2)
