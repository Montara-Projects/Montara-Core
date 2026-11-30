"""OS boundary tests, no audiovisual execution."""
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from montara_core.adapters.native_engine_process import native_env, plain_path, run_native
from montara_core.adapters.zucker_engine import ZuckerEngineAdapter, EngineExecutionError


class NativeBoundaryTests(unittest.TestCase):
    def test_guard_requires_native_preflight(self):
        adapter = ZuckerEngineAdapter(Path("unused"), Path("unused"))
        with patch("montara_core.adapters.zucker_engine.sys.platform", "darwin"), \
             patch("montara_core.adapters.zucker_engine._tool", return_value="/unused"):
            with self.assertRaisesRegex(EngineExecutionError, "preflight"):
                adapter.execute(None)

    @unittest.skipUnless(sys.platform in ("win32", "darwin"), "native OS only")
    def test_native_process_success_and_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            home, temp = root / "home", root / "tmp"
            home.mkdir(); temp.mkdir()
            env = native_env(home, temp)
            self.assertTrue(plain_path(root))
            with (root / "ok.log").open("xb") as log:
                self.assertEqual(run_native([sys.executable, "-I", "-c", "print('native-ok')"],
                                            cwd=root, env=env, log=log, timeout=30), 0)
            self.assertIn(b"native-ok", (root / "ok.log").read_bytes())
            marker = root / "late"
            started = root / "started"
            child = "import pathlib,sys,time; time.sleep(5); pathlib.Path(sys.argv[1]).write_text('late')"
            parent = ("import subprocess,sys,time,pathlib; "
                      "subprocess.Popen([sys.executable,'-I','-c',sys.argv[1],sys.argv[2]]); "
                      "pathlib.Path(sys.argv[3]).write_text('started'); time.sleep(30)")
            with (root / "timeout.log").open("xb") as log:
                with self.assertRaises(subprocess.TimeoutExpired):
                    run_native([sys.executable, "-I", "-c", parent, child, str(marker), str(started)],
                               cwd=root, env=env, log=log, timeout=3)
            self.assertTrue(started.exists(), "child launch not demonstrated")
            time.sleep(3)
            self.assertFalse(marker.exists(), "child escaped supervision")
