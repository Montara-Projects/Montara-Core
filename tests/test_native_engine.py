"""OS boundary tests, no audiovisual execution."""
from pathlib import Path, PureWindowsPath
import errno
import os
from types import SimpleNamespace
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from montara_core.adapters.native_engine_process import (
    NativeStopped, NativeStopUnconfirmed, NativeTimeoutDrained, native_env, plain_path, run_native,
)
from montara_core.adapters.zucker_engine import (
    ZuckerEngineAdapter, EngineExecutionError, EngineStopped, EngineStopUnconfirmed,
    EngineTimeoutDrained, EngineFailedDrained, EnginePathBudgetError,
    check_windows_path_budget, check_workspace_path_budget, _check_workspace_path_budget,
    _media_capture, _run_renderer_supervised, _stop_scope,
)


class WindowsPathBudgetTests(unittest.TestCase):
    def test_exact_pinned_workspace_boundary_and_utf16(self):
        # C:\ + 104 ASCII units = 107; longest known derived suffix = 133.
        allowed = PureWindowsPath("C:/" + "a" * 104)
        _check_workspace_path_budget(allowed)
        for root in (PureWindowsPath("C:/" + "a" * 105),
                     PureWindowsPath("C:/" + "a" * 103 + "\U0001f3b5"),
                     PureWindowsPath("C:/" + "a" * 151)):
            with self.assertRaises(EnginePathBudgetError) as rejected:
                _check_workspace_path_budget(root)
            self.assertNotIsInstance(rejected.exception, EngineStopped)
            self.assertNotIn(str(root), str(rejected.exception))
        # One component shorter in code points but equal in UTF-16 units.
        _check_workspace_path_budget(PureWindowsPath("C:/" + "a" * 102 + "\U0001f3b5"))

    def test_concrete_path_budget_and_no_io(self):
        with patch("montara_core.adapters.zucker_engine.sys.platform", "win32"):
            check_windows_path_budget(PureWindowsPath("C:/" + "a" * 237))
            for path in (PureWindowsPath("C:/" + "a" * 238),
                         PureWindowsPath("C:/" + "a" * 236 + "\U0001f3b5"),
                         PureWindowsPath("relative/path"),
                         PureWindowsPath("//?/C:/short"),
                         PureWindowsPath("//server/share/path"),
                         PureWindowsPath("C:/some/../other")):
                with self.assertRaises(EnginePathBudgetError):
                    check_windows_path_budget(path)
            check_workspace_path_budget(PureWindowsPath("C:/" + "a" * 83))
        with patch("montara_core.adapters.zucker_engine.sys.platform", "linux"):
            check_workspace_path_budget(Path("/" + "a" * 250))

    def test_adapter_rejects_before_plan_checkout_or_launch(self):
        adapter = ZuckerEngineAdapter(PureWindowsPath("C:/renderer"), PureWindowsPath("C:/engine"))
        adapter._native_ready = ("win32", ("C:/tool.exe", "C:/tool.exe"))
        spec = SimpleNamespace(workspace=PureWindowsPath("C:/" + "a" * 151))
        with patch("montara_core.adapters.zucker_engine.sys.platform", "win32"), \
             patch("montara_core.adapters.zucker_engine._tool", return_value="C:/tool.exe"), \
             patch("montara_core.adapters.zucker_engine._plan") as plan, \
             patch("montara_core.adapters.zucker_engine._checked_checkout") as checkout, \
             patch("montara_core.adapters.zucker_engine.run_native") as run:
            with self.assertRaises(EnginePathBudgetError):
                adapter.execute(spec)
            plan.assert_not_called()
            checkout.assert_not_called()
            run.assert_not_called()


class NativeBoundaryTests(unittest.TestCase):
    def test_guard_requires_native_preflight(self):
        adapter = ZuckerEngineAdapter(Path("unused"), Path("unused"))
        with patch("montara_core.adapters.zucker_engine.sys.platform", "darwin"), \
             patch("montara_core.adapters.zucker_engine._tool", return_value="/unused"):
            with self.assertRaisesRegex(EngineExecutionError, "preflight"):
                adapter.execute(None)

    @unittest.skipUnless(sys.platform in ("win32", "darwin", "linux"), "supported OS only")
    def test_native_process_success_and_renderer_timeout_drained(self):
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
            child = ("import pathlib,sys,time; pathlib.Path(sys.argv[2]).write_text('started'); "
                     "time.sleep(5); pathlib.Path(sys.argv[1]).write_text('late')")
            parent = ("import subprocess,sys,time; "
                      "subprocess.Popen([sys.executable,'-I','-c',sys.argv[1],sys.argv[2],sys.argv[3]]); "
                      "time.sleep(30)")
            adapter = ZuckerEngineAdapter(root, root)
            spec = SimpleNamespace(workspace=root)
            with (root / "timeout.log").open("xb") as log:
                def render(_spec):
                    return _run_renderer_supervised(
                        [sys.executable, "-I", "-c", parent, child, str(marker), str(started)],
                        cwd=root, env=env, log=log, timeout=3, stop_requested=lambda: False)
                with patch.object(adapter, "_render_checked", side_effect=render):
                    with self.assertRaises(EngineTimeoutDrained) as stopped:
                        adapter.execute(spec, stop_requested=lambda: False)
            self.assertIsInstance(stopped.exception, EngineStopped)
            self.assertIsInstance(stopped.exception.__cause__, NativeTimeoutDrained)
            self.assertIsInstance(stopped.exception.__cause__, subprocess.TimeoutExpired)
            self.assertEqual(stopped.exception.__cause__.timeout, 3)
            self.assertEqual(stopped.exception.__cause__.cmd, "supervised command")
            self.assertIsNone(_stop_scope.get())
            self.assertTrue(started.exists(), "descendant launch not demonstrated")
            time.sleep(3)
            self.assertFalse(marker.exists(), "child escaped supervision")

    def test_adapter_stop_contract_and_scope_restored(self):
        from types import SimpleNamespace
        adapter = ZuckerEngineAdapter(Path("unused"), Path("unused"))
        spec = SimpleNamespace(workspace=Path("unused"))
        with patch.object(adapter, "_render") as render:
            with self.assertRaises(EngineStopped):
                adapter.execute(spec, stop_requested=lambda: True)
            render.assert_not_called()
        for native_error, public_error in ((NativeStopped, EngineStopped),
                                           (NativeStopUnconfirmed, EngineStopUnconfirmed)):
            with patch.object(adapter, "_render", side_effect=native_error("test")):
                with self.assertRaises(public_error):
                    adapter.execute(spec, stop_requested=lambda: False)
            self.assertIsNone(_stop_scope.get())

    def test_completed_candidate_survives_late_stop(self):
        from types import SimpleNamespace
        event = threading.Event()
        spec = SimpleNamespace(workspace=Path("unused"))
        adapter = ZuckerEngineAdapter(Path("unused"), Path("unused"))
        result = dict(path=Path("sealed.mp4"), sha256="a"*64, size_bytes=1,
                      engine_version="2.6.20", engine_revision="b"*40)
        def sealed(spec):
            event.set()
            return result
        with patch.object(adapter, "_render", side_effect=sealed):
            self.assertEqual(adapter.execute(spec, stop_requested=event.is_set).path, result["path"])
        self.assertTrue(event.is_set())
        self.assertIsNone(_stop_scope.get())

    @unittest.skipUnless(sys.platform in ("win32", "darwin", "linux"), "supported OS only")
    def test_explicit_stop_child_tree_and_separate_streams(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            home, temp = root / "home", root / "tmp"
            home.mkdir(); temp.mkdir()
            env = native_env(home, temp)
            event = threading.Event()
            ready, late = root / "ready", root / "late"
            child = ("import pathlib,sys,time; pathlib.Path(sys.argv[1]).write_text('ready'); "
                     "time.sleep(3); pathlib.Path(sys.argv[2]).write_text('late')")
            parent = ("import subprocess,sys,time; "
                      "subprocess.Popen([sys.executable,'-I','-c',sys.argv[1],sys.argv[2],sys.argv[3]]); "
                      "time.sleep(30)")
            observed = []
            def controller():
                deadline = time.monotonic() + 10
                while not ready.exists() and time.monotonic() < deadline:
                    time.sleep(.02)
                observed.append(ready.exists())
                event.set()
            watcher = threading.Thread(target=controller)
            watcher.start()
            try:
                with (root / "stop.log").open("xb") as log:
                    with self.assertRaises(NativeStopped):
                        run_native([sys.executable, "-I", "-c", parent, child, str(ready), str(late)],
                                   cwd=root, env=env, log=log, timeout=20,
                                   stop_requested=event.is_set)
            finally:
                watcher.join(timeout=12)
            self.assertEqual(observed, [True], "descendant was not running at stop")
            time.sleep(3.2)
            self.assertFalse(late.exists(), "descendant continued writing after confirmed stop")
            # A stop before launch creates no process and no side effects.
            with (root / "prestop.log").open("xb") as log:
                with self.assertRaises(NativeStopped):
                    run_native([sys.executable, "-I", "-c", "raise SystemExit(99)"],
                               cwd=root, env=env, log=log, timeout=10,
                               stop_requested=event.is_set)
            (root / "engine").mkdir()
            scope = _stop_scope.set((lambda: False, root))
            try:
                got = _media_capture([sys.executable, "-I", "-c",
                                      "import sys; print('out'); print('err',file=sys.stderr)"],
                                     timeout=20, text=True)
                self.assertEqual(got.stdout.strip(), "out")
                self.assertEqual(got.stderr.strip(), "err")
            finally:
                _stop_scope.reset(scope)

    @unittest.skipUnless(sys.platform in ("darwin", "linux"), "POSIX only")
    def test_unconfirmed_is_not_reported_as_stopped(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            adapter = ZuckerEngineAdapter(root, root)
            spec = SimpleNamespace(workspace=root)
            from montara_core.adapters import native_engine_process as native
            original_wait = native._wait_group
            def lose_proof(pgid, seconds):
                self.assertTrue(original_wait(pgid, seconds), "fixture group failed to drain")
                return False
            with (root / "test.log").open("xb") as log:
                def render(_spec):
                    return _run_renderer_supervised(
                        [sys.executable, "-I", "-c", "import time; time.sleep(30)"],
                        cwd=root, env=dict(__import__("os").environ), log=log, timeout=.2)
                with patch.object(native, "_wait_group", side_effect=lose_proof), \
                     patch.object(adapter, "_render_checked", side_effect=render):
                    with self.assertRaises(EngineStopUnconfirmed) as uncertain:
                        adapter.execute(spec, stop_requested=lambda: False)
            self.assertIsInstance(uncertain.exception.__cause__, NativeStopUnconfirmed)
            self.assertNotIsInstance(uncertain.exception, EngineStopped)
            self.assertIsNone(_stop_scope.get())

    def test_non_renderer_or_unproven_timeout_does_not_confirm_stop(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "engine").mkdir()
            adapter = ZuckerEngineAdapter(root, root)
            spec = SimpleNamespace(workspace=root)
            with (root / "test.log").open("xb") as log:
                def render(_spec):
                    return _run_renderer_supervised(
                        [sys.executable], cwd=root, env={}, log=log, timeout=3)
                with patch("montara_core.adapters.zucker_engine.run_native",
                           side_effect=subprocess.TimeoutExpired("unproven", 3)), \
                     patch.object(adapter, "_render_checked", side_effect=render):
                    with self.assertRaises(EngineExecutionError) as generic:
                        adapter.execute(spec, stop_requested=lambda: False)
                self.assertNotIsInstance(generic.exception, EngineStopped)
            def probe(_spec):
                return _media_capture([sys.executable], timeout=3)
            with patch("montara_core.adapters.zucker_engine.run_native",
                       side_effect=NativeTimeoutDrained("supervised command", 3)), \
                 patch.object(adapter, "_render_checked", side_effect=probe):
                with self.assertRaises(EngineExecutionError) as generic:
                    adapter.execute(spec, stop_requested=lambda: False)
            self.assertNotIsInstance(generic.exception, EngineStopped)
            self.assertIsNone(_stop_scope.get())

    @unittest.skipUnless(sys.platform in ("win32", "darwin", "linux"), "supported OS only")
    def test_real_renderer_nonzero_drained(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            home, temp = root / "home", root / "tmp"
            home.mkdir(); temp.mkdir()
            env = native_env(home, temp)
            ready = root / "child-completed"
            child = "import pathlib,sys; pathlib.Path(sys.argv[1]).write_text('done')"
            parent = ("import subprocess,sys; "
                      "subprocess.run([sys.executable,'-I','-c',sys.argv[1],sys.argv[2]],check=True); "
                      "raise SystemExit(7)")
            adapter = ZuckerEngineAdapter(root, root)
            spec = SimpleNamespace(workspace=root)
            with (root / "failed.log").open("xb") as log:
                def render(_spec):
                    return _run_renderer_supervised(
                        [sys.executable, "-I", "-c", parent, child, str(ready)],
                        cwd=root, env=env, log=log, timeout=10)
                with patch.object(adapter, "_render_checked", side_effect=render):
                    with self.assertRaises(EngineFailedDrained) as failed:
                        adapter.execute(spec, stop_requested=lambda: False)
            self.assertEqual(failed.exception.returncode, 7)
            self.assertIsInstance(failed.exception, EngineStopped)
            self.assertNotIn(str(root), str(failed.exception))
            self.assertEqual(ready.read_text(), "done")
            self.assertIsNone(_stop_scope.get())

    def test_nonzero_without_renderer_drain_proof_is_not_failed_drained(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "engine").mkdir()
            adapter = ZuckerEngineAdapter(root, root)
            spec = SimpleNamespace(workspace=root)
            with (root / "test.log").open("xb") as log:
                def render(_spec):
                    return _run_renderer_supervised(
                        [sys.executable], cwd=root, env={}, log=log, timeout=3)
                for error, expected in ((OSError("generic"), EngineExecutionError),
                                        (NativeStopUnconfirmed("uncertain"), EngineStopUnconfirmed)):
                    with patch("montara_core.adapters.zucker_engine.run_native", side_effect=error), \
                         patch.object(adapter, "_render_checked", side_effect=render):
                        with self.assertRaises(expected) as failed:
                            adapter.execute(spec, stop_requested=lambda: False)
                    self.assertNotIsInstance(failed.exception, EngineStopped)
                with patch("montara_core.adapters.zucker_engine.run_native", return_value=0):
                    self.assertEqual(render(spec), 0)
            def probe(_spec):
                return _media_capture([sys.executable], timeout=3)
            with patch("montara_core.adapters.zucker_engine.run_native", return_value=7), \
                 patch.object(adapter, "_render_checked", side_effect=probe):
                with self.assertRaises(EngineExecutionError) as failed:
                    adapter.execute(spec, stop_requested=lambda: False)
            self.assertNotIsInstance(failed.exception, EngineStopped)
            with patch.object(adapter, "_render_checked",
                              side_effect=EngineExecutionError("candidate verification failed")):
                with self.assertRaises(EngineExecutionError) as failed:
                    adapter.execute(spec, stop_requested=lambda: False)
            self.assertNotIsInstance(failed.exception, EngineStopped)
            self.assertIsNone(_stop_scope.get())


@unittest.skipUnless(os.name == "posix", "POSIX process-group primitives; Windows uses Job Objects")
class DarwinGroupConfirmationTests(unittest.TestCase):
    def test_eperm_requires_positive_zombie_only_inventory_or_esrch(self):
        from montara_core.adapters import native_engine_process as native
        denied = PermissionError(errno.EPERM, "not permitted")
        with patch.object(native.sys, "platform", "darwin"), \
             patch.object(native.os, "killpg", side_effect=denied) as kill, \
             patch.object(native.subprocess, "check_output") as ps:
            for rows, live in (("9 S\n42 Z\n42 Z+\n", False),
                               ("42 Z\n42 S\n", True),
                               ("42 R\n", True),
                               ("9 S\n", True),
                               ("", True)):
                ps.return_value = rows
                self.assertIs(native._group_live(42), live)
                ps.assert_called_with(["/bin/ps", "-axo", "pgid=,stat="],
                                      text=True, timeout=2)
            ps.return_value = "42 Z\ninvalid row extra\n"
            with self.assertRaises(ValueError):
                native._group_live(42)
            ps.side_effect = subprocess.TimeoutExpired("ps", 2)
            with self.assertRaises(subprocess.TimeoutExpired):
                native._group_live(42)
            ps.side_effect = subprocess.CalledProcessError(1, "ps")
            with self.assertRaises(subprocess.CalledProcessError):
                native._group_live(42)
            kill.assert_called_with(42, 0)
        with patch.object(native.sys, "platform", "darwin"), \
             patch.object(native.os, "killpg", side_effect=ProcessLookupError), \
             patch.object(native.subprocess, "check_output") as ps:
            self.assertFalse(native._group_live(42))
            ps.assert_not_called()
        with patch.object(native.sys, "platform", "linux"), \
             patch.object(native.os, "killpg", side_effect=denied), \
             patch.object(native.subprocess, "check_output") as ps:
            with self.assertRaises(PermissionError):
                native._group_live(42)
            ps.assert_not_called()

    def test_eperm_empty_inventory_is_bounded_and_not_drained(self):
        from montara_core.adapters import native_engine_process as native
        with patch.object(native.sys, "platform", "darwin"), \
             patch.object(native.os, "killpg", side_effect=PermissionError(errno.EPERM, "denied")), \
             patch.object(native.subprocess, "check_output", return_value="9 S\n"), \
             patch.object(native.time, "monotonic", side_effect=[0, 0, 1]), \
             patch.object(native.time, "sleep"):
            self.assertFalse(native._wait_group(42, 1))

    def test_sigkill_eperm_remains_unconfirmed(self):
        from montara_core.adapters import native_engine_process as native
        proc = SimpleNamespace(pid=42, wait=lambda **kw: 0)
        with patch.object(native.sys, "platform", "darwin"), \
             patch.object(native.subprocess, "Popen", return_value=proc), \
             patch.object(native.time, "monotonic", side_effect=[0, 1]), \
             patch.object(native.os, "killpg", side_effect=PermissionError(errno.EPERM, "denied")) as kill, \
             patch.object(native, "_wait_group") as confirm:
            with self.assertRaises(NativeStopUnconfirmed):
                native.run_native(["unused"], cwd=None, env={}, log=None, timeout=.1)
            kill.assert_called_once_with(42, native.signal.SIGKILL)
            confirm.assert_not_called()

    @unittest.skipUnless(sys.platform == "darwin", "Darwin kernel behavior")
    def test_real_darwin_zombie_group(self):
        from montara_core.adapters import native_engine_process as native
        # Deliberately retain a direct child in its own group as a zombie
        # until the read-only confirmation is complete. Always reap it.
        proc = subprocess.Popen([sys.executable, "-I", "-c", "raise SystemExit(0)"],
                                start_new_session=True)
        try:
            deadline = time.monotonic() + 5
            while True:
                rows = subprocess.check_output(
                    ["/bin/ps", "-axo", "pid=,pgid=,stat="], text=True, timeout=2).splitlines()
                states = [state for pid, group, state in (row.split() for row in rows)
                          if int(pid) == proc.pid and int(group) == proc.pid]
                if states and all(state.startswith("Z") for state in states):
                    break
                self.assertLess(time.monotonic(), deadline, "zombie group not observed")
                time.sleep(.025)
            try:
                os.killpg(proc.pid, 0)
            except PermissionError as exc:
                self.assertEqual(exc.errno, errno.EPERM)
                result = "EPERM"
            else:
                result = "SUCCESS"
            self.assertFalse(native._group_live(proc.pid), "zombie-only group must be drained")
            print(f"DARWIN_ZOMBIE_GROUP=PASS; KILLPG_ZERO={result}", flush=True)
        finally:
            proc.wait(timeout=10)
        self.assertFalse(native._group_live(proc.pid))
