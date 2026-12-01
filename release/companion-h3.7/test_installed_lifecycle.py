"""H3.7 installed Windows successor: one focal WORK-004 + recovery gate.

Reuse H3.6 launcher/authority/disconnect/ACK/teardown and WORK-004 A/B.
Only frozen test fixtures are loaded from source, never Core or client.
Two cheap renderer deadlines and one cheap candidate, no AV. Negative
injection denies a Job Object accounting result after real zero members.
"""
import argparse
import ctypes
import tempfile
from contextlib import closing
import hashlib
import importlib
import json
import os
from pathlib import Path
import queue
import runpy
import shutil
import socket
import sqlite3
import subprocess
import sys
import sysconfig
import threading
import time
import unittest
from unittest.mock import patch

PAYLOAD = b"installed H3.7 transition marker; NOT an audiovisual export"


def check(ok, message):
    if not ok:
        raise AssertionError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def installed(slot):
    check(sys.flags.isolated and sys.flags.dont_write_bytecode, "isolated interpreter required")
    check(Path(sys.prefix).resolve() == (slot / "venv").resolve(), "wrong interpreter")
    app = slot / "app"
    dirs = [app / "companion_h3_3", app / "companion_h3_2"]
    sys.path[:0] = [str(d) for d in dirs]
    for name, directory in (("client", dirs[0]), ("pairing", dirs[0]),
                            ("lifecycle", dirs[0]), ("local", dirs[1]),
                            *([("native_fs", dirs[1])] if os.name == "nt" else [])):
        module = importlib.import_module(name)
        check(Path(module.__file__).resolve() == directory / (name + ".py"), "client import outside slot")
    import montara_core
    from montara_core.adapters import zucker_engine, native_engine_process
    site = Path(sysconfig.get_path("purelib")).resolve()
    check(site.is_relative_to(slot / "venv"), "site-packages outside slot")
    for module in (montara_core, zucker_engine, native_engine_process):
        check(Path(module.__file__).resolve().is_relative_to(site), "Core imported outside wheel")
    check((app / "launch.py").is_file(), "installed launcher missing")
    return app / "launch.py"


def private_dir(path):
    if os.name == "nt":
        from native_fs import make_private
        make_private(path)
    else:
        path.mkdir(mode=0o700)
    return path


def private_bytes(path, data):
    with path.open("xb") as stream:
        stream.write(data)
    if os.name == "nt":
        from native_fs import own_new
        own_new(path)
    else:
        path.chmod(0o600)
    return path


CORE = "8acd735d5699cdbfa1917437bb158bbec8bae2f5"
TREE = "b529cf5e5b6e3b630fff3f7104250a0cb0e4b516"
PYTHON = "4d6f5f81a4bca11191c4c7c6b43632694d0a4ce74e068619d8fdc161d469859a"
AV = {"ffmpeg": "ed8f66cb877087a96f5bbb40a2944f0e764f2ad8870d5cb647360d912e62bc07",
      "ffprobe": "df0199f606faa88e9ad192732a7c3987acfb647663534c297772e17730611a08"}


def profile(slot, *, full=False):
    check(sys.platform == "win32" and sys.version_info[:3] == (3, 12, 10), "private Windows/Python")
    check(ctypes.sizeof(ctypes.c_void_p) == 8, "wrong ABI")
    check(Path(sys.executable).resolve() == slot / "venv" / "Scripts" / "python.exe", "wrong interpreter")
    root = slot.parent.parent
    base = Path(sys._base_executable).resolve()
    check(slot.parent.name == "slots" and base == root / "runtime" / "python.exe", "wrong shared base")
    check(digest(base) == PYTHON, "wrong base Python bytes")
    from native_fs import verify_private
    verify_private(root / "runtime")
    verify_private(root / "media")
    for name, expected in AV.items():
        tool = root / "media" / (name + ".exe")
        check(Path(shutil.which(name) or "").resolve() == tool, "wrong private AV resolution")
        verify_private(tool)
        if full:
            check(digest(tool) == expected, "wrong AV bytes")
    if full:
        import numpy, scipy, cv2, PIL, cryptography, jwt, win32api, win32security, win32file, win32job
        site = Path(sysconfig.get_path("purelib")).resolve()
        for module in (numpy, scipy, cv2, PIL, cryptography, jwt, win32api, win32security, win32file, win32job):
            check(Path(module.__file__).resolve().is_relative_to(site), "native dependency outside slot")
        print("PRIVATE_PROFILE_INSTALLED=PASS; SLOT_ABI=PASS; PRIVATE_AV=PASS", flush=True)


def cheap_adapter(mode, spec, *, stop_requested):
    from montara_core.adapters.native_engine_process import run_native
    from montara_core.domain.execution import canonical_json, stage_semantics
    check(mode == "disconnect", "unexpected repeat execution")
    engine = private_dir(spec.workspace / "engine")
    with (engine / "child.log").open("xb") as log:
        rc = run_native([sys.executable, "-I", "-B", "-c",
                         "from pathlib import Path; Path('candidate.mp4').write_bytes(" + repr(PAYLOAD) + ")"],
                        cwd=engine, env=dict(os.environ), log=log, timeout=15,
                        stop_requested=stop_requested)
    check(rc == 0, "cheap supervised child failed")
    print("CHEAP_EXECUTION=1", flush=True)
    sem = stage_semantics()
    candidate = {"sha256": hashlib.sha256(PAYLOAD).hexdigest(), "size_bytes": len(PAYLOAD),
                 "engine_version": sem["engine_version"], "engine_revision": sem["engine_revision"]}
    manifest = {"schema": 2, "job_id": spec.job_id, "task_id": spec.task_id,
                "attempt_id": spec.attempt_id, "generation": spec.generation,
                "recipe_revision_id": spec.recipe_revision_id, "snapshot_sha256": spec.snapshot_sha256,
                "stage_semantics": sem, "candidate": candidate}
    private_bytes(engine / "candidate-manifest.json", canonical_json(manifest).encode("utf-8"))
    return type("Candidate", (), candidate)()


def timeout_adapter(adapter, original_execute, spec, *, stop_requested, uncertain):
    from montara_core.adapters import native_engine_process as native
    from montara_core.adapters import zucker_engine as engine
    work = private_dir(spec.workspace / "engine")
    private_bytes(work / "candidate.partial", b"unverified scratch retained if outcome unknown")
    child = ("from pathlib import Path; import time; "
             "Path('descendant-ready').write_bytes(b'ready'); time.sleep(20); "
             "Path('late-write').write_bytes(b'late')")
    parent = ("import subprocess,sys,time; subprocess.Popen([sys.executable,'-I','-B','-c',"
              + repr(child) + "]); time.sleep(25)")
    injected = []
    real_windll = ctypes.WinDLL

    class Query:
        def __init__(self, raw):
            self.raw = raw

        def __call__(self, *args):
            self.raw.restype, self.raw.argtypes = self.restype, self.argtypes
            ok = self.raw(*args)
            # Do not fake successful termination: inspect the real kernel
            # result, then deny proof only when zero members are reported.
            if ok and args[1] == 1 and not args[2]._obj.ActiveProcesses:
                check(not injected, "repeated proof injection")
                injected.append(True)
                ctypes.set_last_error(5)
                return 0
            return ok

    class Kernel:
        def __init__(self, dll):
            self.dll = dll

        def __getattr__(self, name):
            raw = getattr(self.dll, name)
            return Query(raw) if name == "QueryInformationJobObject" else raw

    def windll(name, *args, **kwargs):
        dll = real_windll(name, *args, **kwargs)
        return Kernel(dll) if str(name).lower() == "kernel32" and kwargs.get("use_last_error") else dll

    def render(_spec):
        with (work / "child.log").open("xb") as log:
            engine._run_renderer_supervised(
                [sys.executable, "-I", "-B", "-c", parent], cwd=work, env=dict(os.environ),
                log=log, timeout=3, stop_requested=stop_requested)
        raise AssertionError("renderer deadline did not propagate")

    try:
        with patch.object(adapter, "_render", side_effect=render):
            if uncertain:
                with patch.object(ctypes, "WinDLL", side_effect=windll):
                    return original_execute(adapter, spec, stop_requested=stop_requested)
            return original_execute(adapter, spec, stop_requested=stop_requested)
    except engine.EngineTimeoutDrained as exc:
        check(not uncertain and isinstance(exc.__cause__, native.NativeTimeoutDrained)
              and exc.__cause__.timeout == 3, "wrong drained timeout cause")
        check((work / "descendant-ready").read_bytes() == b"ready"
              and not (work / "late-write").exists(), "drain evidence missing")
        print("TIMEOUT_DRAINED=PASS", flush=True)
        raise
    except engine.EngineStopUnconfirmed as exc:
        check(uncertain and injected == [True] and isinstance(exc.__cause__, native.NativeStopUnconfirmed),
              "wrong unconfirmed timeout cause")
        check((work / "descendant-ready").read_bytes() == b"ready"
              and not (work / "late-write").exists(), "uncertain fixture not drained")
        print("UNCERTAIN_PROOF_INJECTED_AFTER_ZERO=PASS", flush=True)
        raise


def child_main(slot, mode, cli):
    launch = installed(slot)
    profile(slot)
    from client import LifecycleClient, ChannelError, ResponseLost
    from montara_core.adapters.zucker_engine import ZuckerEngineAdapter, EngineStopped
    original_commit = LifecycleClient.commit
    original_execute = ZuckerEngineAdapter.execute

    def commit(client, *args, **kwargs):
        if mode == "disconnect":
            print("BEFORE_COMMIT=READY", flush=True)
            check(sys.stdin.readline().strip() == "continue", "fixture synchronization")
            try:
                return original_commit(client, *args, **kwargs)
            except ChannelError:
                print("DISCONNECTED=PASS", flush=True)
                raise
        if mode == "ack":
            try:
                return original_commit(client, *args, **kwargs, discard_response=True)
            except ResponseLost:
                print("ACK_LOST=PASS", flush=True)
                raise
        return original_commit(client, *args, **kwargs)

    def execute(adapter, spec, *, stop_requested=None):
        if mode in {"timeout", "uncertain"}:
            return timeout_adapter(adapter, original_execute, spec, stop_requested=stop_requested,
                                   uncertain=mode == "uncertain")
        return cheap_adapter(mode, spec, stop_requested=stop_requested)

    sys.argv = [str(launch), "lifecycle", *cli]
    try:
        # Consent is explicit for the disposable originals/destination only.
        # No production TTY check or authorization is changed on disk.
        if mode == "consent":
            with patch.object(sys.stdin, "isatty", return_value=True), patch("builtins.input", return_value="s"):
                runpy.run_path(str(launch), run_name="__main__")
        else:
            with patch.object(ZuckerEngineAdapter, "execute", execute), patch.object(LifecycleClient, "commit", commit):
                runpy.run_path(str(launch), run_name="__main__")
    except EngineStopped:
        raise AssertionError("unhandled stop outside installed CLI") from None


def line(proc):
    result = queue.Queue(maxsize=1)
    threading.Thread(target=lambda: result.put(proc.stdout.readline()), daemon=True).start()
    try:
        value = result.get(timeout=100).strip()
    except queue.Empty:
        raise AssertionError("child marker timeout") from None
    check(bool(value), "child exited before marker")
    return value


# Only avoid reverse DNS for loopback in the existing HTTPS fixture.
# Real TLS verification, address, Host and OIDC messages remain unchanged.
_getfqdn = socket.getfqdn


def loopback_fqdn(name=""):
    return "localhost" if name in ("127.0.0.1", "localhost") else _getfqdn(name)


def serve_loopback(*args):
    from test_companion_lifecycle import serve
    with patch.object(socket, "getfqdn", loopback_fqdn):
        serve(*args)


def ensure_openssl():
    if shutil.which("openssl"):
        return
    if os.name == "nt":
        git = shutil.which("git")
        if git:
            for parent in Path(git).resolve().parents:
                exe = parent / "usr" / "bin" / "openssl.exe"
                if exe.is_file():
                    os.environ["PATH"] = str(exe.parent) + os.pathsep + os.environ["PATH"]
                    break
    check(shutil.which("openssl"), "fixture openssl prerequisite missing")


def gate(slot, source, renderer, engine):
    installed(slot)
    profile(slot, full=True)
    check(not Path.cwd().resolve().is_relative_to(slot), "state cwd in code slot")
    check(not Path.cwd().resolve().is_relative_to(source), "state cwd in checkout")
    check(not Path.cwd().resolve().is_relative_to(slot.parent.parent / "runtime"), "state cwd in runtime")
    git = shutil.which("git")
    check(git is not None, "Git prerequisite")
    for command, expected in ((["rev-parse", "HEAD"], CORE), (["rev-parse", "HEAD^{tree}"], TREE)):
        check(subprocess.check_output([git, "-C", str(source), *command], text=True, timeout=15).strip() == expected,
              "wrong authority fixture revision/tree")
    print("INSTALLED_IMPORTS=PASS; SLOT_VENV=PASS; LAUNCHER=PASS", flush=True)
    sys.path.append(str(source / "tests"))
    import test_companion_lifecycle as authority
    check(Path(authority.__file__).resolve() == source / "tests" / "test_companion_lifecycle.py",
          "wrong authority fixture")
    from client import LifecycleClient, ChannelRejected
    from pairing import PairingClient, persist_scope
    from lifecycle import State, read, reserve, retire_local, installation_lock, parked
    from local import LocalError
    from native_fs import verify_private
    verify_private(Path.cwd().resolve())
    work = private_dir(Path.cwd().resolve() / "h37-installed-gate")
    authority.serve = serve_loopback

    class Gate(authority.LifecycleTests):
        @classmethod
        def setUpClass(cls):
            # Git OpenSSL solely for synthetic CA; restore admitted runtime PATH.
            with patch.dict(os.environ):
                ensure_openssl()
                super().setUpClass()

        def runTest(self):
            self.flow()

        def flow(self):
            root = self.root.resolve()
            base = private_dir(root / "installation")
            hashes = {}
            check(not list(base.iterdir()), "seeded installation state")

            def pair(cert, project, cookie, context, label):
                cred = private_dir(root / ("credential-" + label))
                for src, name in zip(cert[:2], ("device.crt", "device.key")):
                    private_bytes(cred / name, src.read_bytes())
                client = PairingClient("127.0.0.1", self.channel_port, self.ca,
                                       cred / "device.crt", cred / "device.key")
                challenge = client.start()
                kw = dict(cookie=cookie, context=context)
                preview = self.preview(challenge, **kw)
                check(preview["fingerprint"] == challenge["fingerprint"], "owner fingerprint mismatch")
                approval = self.approve(challenge, project=project, **kw)
                scope = client.confirm(approval, expected_project=project,
                                       expected_origin=self.settings.public_origin, expected_environment="isolated")
                persist_scope(cred, scope, client.fingerprint)
                return cred, scope

            ca, a = pair(self.a, self.project_a, self.cookie_a, self.context_a, "a")
            cb, b = pair(self.b, self.project_b, self.cookie_b, self.context_b, "b")
            check(all(a[k] != b[k] for k in ("owner", "project", "device")), "independent links required")

            def peer(cred, scope):
                p = LifecycleClient("127.0.0.1", self.channel_port, self.ca,
                                    cred / "device.crt", cred / "device.key", scope)
                p.hello()
                return p

            def command(mode, credential, *args):
                return [sys.executable, "-I", "-B", "-X", "utf8", str(Path(__file__).resolve()),
                        "--child", str(slot), mode, "--state", str(base),
                        "--credential-dir", str(credential), "--ca", str(self.ca.resolve()),
                        "--host", "127.0.0.1", "--port", str(self.channel_port), *map(str, args)]

            def call(mode, credential, *args, expected=0):
                p = subprocess.run(command(mode, credential, *args), cwd=root,
                                   capture_output=True, text=True, encoding="utf-8", timeout=150)
                check(p.returncode == expected, "installed CLI failed: " + mode)
                return p.stdout.strip()

            def runargs():
                return ("run-once", "--renderer", renderer, "--engine", engine)

            def setup_link(cred, label):
                check(call("cli", cred, "discover") == "", "unexpected initial assignment")
                sources = private_dir(root / ("originals-" + label))
                export = private_dir(root / ("export-" + label))
                ids = []
                for name, kind in (("camera.mp4", "video"), ("master.wav", "audio")):
                    p = private_bytes(sources / name, (label + name).encode())
                    hashes[p] = digest(p)
                    selection = call("consent", cred, "select", p, kind)
                    result = json.loads(call("cli", cred, "register", selection))
                    check(result["sha256"] == hashes[p], "registered digest mismatch")
                    ids.append(result["representation_id"])
                call("consent", cred, "destination", export)
                return ids, export

            ia, ea = setup_link(ca, "a")
            ib, eb = setup_link(cb, "b")
            old = private_bytes(ea / "previous.mp4", b"unrelated previous result")
            sa, sb = State(base, a), State(base, b)
            check(sa.root.path != sb.root.path and sa.install.path == sb.install.path, "link state layout")
            b_before = {p.relative_to(sb.root.path): digest(p)
                        for p in sb.root.path.rglob("*") if p.is_file()}
            recipes = {}

            def assign(scope, ids, cookie, context, label):
                def post(op, body):
                    return self.browser_post(op, body, cookie=cookie, context=context)
                project = scope["project"]
                if project not in recipes:
                    recipes[project] = post("save-recipe", {"project_id": project, "expected_revision": None,
                        "master": ids[1], "shots": [{"representation_id": ids[0], "start_ms": 0, "end_ms": 1000}],
                        "consent": True})["id"]
                job = post("create-job", {"project_id": project, "key": label,
                    "recipe_id": recipes[project], "consent": True})
                ref = post("claim", {"job_id": job["id"], "consent": True})
                post("assign", {"device_id": scope["device"], "ref": ref,
                    "request_id": label, "consent": True})
                return ref

            def deny_cross(cred, scope, ref):
                with self.assertRaises(ChannelRejected) as denied:
                    peer(cred, scope).status(ref)
                check(denied.exception.status == 403, "cross-link status not denied")

            ra = assign(a, ia, self.cookie_a, self.context_a, "installed-h37-a")
            ref = ra["id"]
            check(call("cli", cb, "discover") == "", "B discovered A assignment")
            deny_cross(cb, b, ra)
            check(call("timeout", ca, *runargs(), expected=1) == "TIMEOUT_DRAINED=PASS", "drained deadline")
            sa = State(base, a)
            check(read(sa.attempts, ref + ".stopped") == {"reason": "engine-timeout-drained"}, "stop journal")
            check(not (sa.reservations.path / (ref + ".released")).exists(), "release before Core terminal")
            check(not (sa.attempts.path / (ref + ".verified")).exists(), "unexpected candidate verification")
            check(call("settle", ca, *runargs(), expected=1) == "", "running attempt reconciled")
            check((sa.work.path / ref / "engine" / "candidate.partial").is_file(), "workspace lost before terminal")
            check(b_before == {p.relative_to(sb.root.path): digest(p)
                               for p in sb.root.path.rglob("*") if p.is_file()}, "B state changed during A timeout")
            self.core.jobs.cancel(self.owner_a, ra["job_id"], ra["generation"], ref)
            rb = assign(b, ib, self.cookie_b, self.context_b, "installed-h37-b")
            rec_b = sb.attempt(peer(cb, b).discover()[0])
            check(rec_b["ref"] == rb, "B assignment mismatch")
            deny_cross(ca, a, rb)
            with installation_lock(sb.install), self.assertRaises(LocalError):
                reserve(sb, rec_b, 1)
            check("Sin trabajo asignado." in call("settle", ca, *runargs()), "terminal reconciliation failed")
            check(read(sa.reservations, ref + ".released") == {"reason": "stopped"}, "A reservation held")
            check(not (sa.work.path / ref).exists() and not parked(sa, ref), "A cleanup/retirement")
            check(list(ea.glob("*.mp4")) == [old], "late A publication")
            print("TIMEOUT_DRAINED_RECONCILED=PASS; CORE_TERMINAL_REQUIRED=PASS", flush=True)

            attempt = rb["id"]
            proc = subprocess.Popen(command("disconnect", cb, *runargs()), cwd=root,
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, text=True, encoding="utf-8")
            try:
                check(line(proc) == "CHEAP_EXECUTION=1", "B did not execute")
                check(line(proc) == "BEFORE_COMMIT=READY", "commit marker missing")
                self.stop_channel()
                proc.stdin.write("continue\n")
                proc.stdin.flush()
                out, _ = proc.communicate(timeout=35)
                check(proc.returncode == 1 and out.strip() == "DISCONNECTED=PASS", "real disconnect failed")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=10)
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream is not None:
                        stream.close()
            sb = State(base, b)
            verified = read(sb.attempts, attempt + ".verified")
            candidate = sb.work.path / attempt / "engine" / "candidate.mp4"
            check(verified["manifest"]["attempt_id"] == attempt and candidate.read_bytes() == PAYLOAD, "candidate identity")
            check(not list(eb.glob("*.mp4")), "offline publication")
            check(not (sb.reservations.path / (attempt + ".released")).exists(), "B released before receipt")
            with closing(sqlite3.connect(self.config.sqlite_path)) as db, db:
                changed = db.execute("UPDATE companion_grants SET expires=? WHERE attempt_id=? AND operation='execute'",
                                     (int(time.time()) - 1, attempt)).rowcount
                check(changed > 0, "missing execution grant")
            self.start_channel()
            check(call("ack", cb, *runargs(), expected=1) == "ACK_LOST=PASS", "ACK loss not observed")
            check(not list(eb.glob("*.mp4")), "publication before receipt")
            check(read(sb.attempts, attempt + ".verified") == verified and candidate.read_bytes() == PAYLOAD,
                  "candidate changed after ACK loss")
            check("Resultado local reconciliado." in call("recover", cb, *runargs()), "restart did not reconcile")
            finals = list(eb.glob("*.mp4"))
            check(len(finals) == 1 and finals[0].read_bytes() == PAYLOAD, "publication count/content")
            check(not (sb.work.path / attempt).exists(), "recovered workspace held")
            check(read(sb.reservations, attempt + ".released") == {"reason": "published"}, "B reservation held")
            check(peer(cb, b).status(rb)["state"] == "succeeded", "wrong B terminal state")
            with closing(sqlite3.connect(self.config.sqlite_path)) as db, db:
                receipts = db.execute("SELECT receipt FROM companion_deliveries WHERE receipt IS NOT NULL").fetchall()
                check(len(receipts) == 1, "wrong receipt count")
            preserved = {p: digest(p) for folder in (sb.root.path, eb)
                         for p in folder.rglob("*") if p.is_file()}
            print("B_PROGRESS_AFTER_A_RECONCILIATION=PASS; DISCONNECT_EXPIRY_ACK_RESTART=PASS; SAME_ATTEMPT=PASS", flush=True)

            ru = assign(a, ia, self.cookie_a, self.context_a, "installed-h37-uncertain")
            uid = ru["id"]
            check(call("uncertain", ca, *runargs(), expected=1) == "UNCERTAIN_PROOF_INJECTED_AFTER_ZERO=PASS",
                  "uncertain timeout proof")
            sa = State(base, a)
            check(not (sa.attempts.path / (uid + ".stopped")).exists(), "uncertain stop certified")
            self.core.jobs.cancel(self.owner_a, ru["job_id"], ru["generation"], uid)
            rb2 = assign(b, ib, self.cookie_b, self.context_b, "installed-h37-b-blocked")
            rec_b2 = sb.attempt(peer(cb, b).discover()[0])
            check(rec_b2["ref"] == rb2, "B second assignment mismatch")
            check(call("settle", ca, *runargs(), expected=1) == "", "uncertain reconciliation accepted")
            with installation_lock(sa.install):
                with self.assertRaises(LocalError):
                    retire_local(sa, uid, consent=True)
                with self.assertRaises(LocalError):
                    reserve(sb, rec_b2, 1)
            check(not (sa.reservations.path / (uid + ".released")).exists() and not parked(sa, uid), "uncertain released")
            check((sa.work.path / uid / "engine" / "candidate.partial").read_bytes() ==
                  b"unverified scratch retained if outcome unknown", "uncertain bytes lost")
            check(not (sa.work.path / uid / "engine" / "late-write").exists(), "late descendant write")
            check(all(digest(p) == h for p, h in preserved.items()), "previous B state/receipt/output changed")
            check(old.read_bytes() == b"unrelated previous result" and list(ea.glob("*.mp4")) == [old],
                  "A prior output changed")
            check(list(eb.glob("*.mp4")) == finals and all(digest(p) == h for p, h in hashes.items()),
                  "original or final changed")
            check(not list(base.rglob("settings.json")), "seeded settings")
            with closing(sqlite3.connect(self.config.sqlite_path)) as db, db:
                check(db.execute("SELECT receipt FROM companion_deliveries WHERE receipt IS NOT NULL").fetchall() == receipts,
                      "prior receipt changed")
                for sql, count in (("SELECT count(*) FROM lifecycle_originals", 4),
                                   ("SELECT count(*) FROM media_locations", 0),
                                   ("SELECT count(*) FROM artifact_publications", 0)):
                    check(db.execute(sql).fetchone() == (count,), "Core metadata count mismatch")
            print("UNCERTAIN_DRAIN_BLOCKS=PASS; PROOF_FAILURE_INJECTED=1; ORIGINALS_CANDIDATE_RECEIPTS=PASS; "
                  "TWO_LINKS=PASS; CHEAP_TIMEOUTS=2; CHEAP_SUCCESS=1; RECEIPTS=1; AV_RENDERS=0; REEXECUTIONS=0",
                  flush=True)

    test_case = Gate("runTest")
    with patch.object(socket, "getfqdn", loopback_fqdn), patch.object(tempfile, "tempdir", str(work)):
        result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([test_case]))
    if not result.wasSuccessful():
        raise SystemExit(1)
    check(not test_case.browser_thread.is_alive() and test_case.process.exitcode == 0,
          "fixture servers not stopped")
    check(not test_case.root.exists() and not test_case.config.sqlite_path.exists()
          and not test_case.ca.parent.exists(), "temporary Core/CA fixture not removed")
    work.rmdir()
    print("INSTALLED_H37=PASS; INSTALLED_FIXTURE_TEARDOWN=PASS; SQLITE_CONNECTIONS_CLOSED=PASS", flush=True)


def test(release, py, renderer, engine, scratch, *, source):
    """Efrain calls once after installed slot integrity/preflight."""
    release, py, renderer, engine, scratch, source = map(lambda p: Path(p).resolve(),
                                                         (release, py, renderer, engine, scratch, source))
    check(py == release / "venv" / "Scripts" / "python.exe", "wrong slot interpreter")
    check(scratch.is_dir() and not scratch.is_relative_to(release) and not scratch.is_relative_to(source),
          "scratch must be outside slot/checkout")
    subprocess.run([str(py), "-I", "-B", "-X", "utf8", str(Path(__file__).resolve()),
                    "--release", str(release), "--source", str(source), "--renderer", str(renderer),
                    "--engine", str(engine)], cwd=scratch, check=True, timeout=600)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--child":
        try:
            child_main(Path(sys.argv[2]).resolve(), sys.argv[3], sys.argv[4:])
        except Exception as exc:
            print("INSTALLED_CHILD_FAILED=" + type(exc).__name__, file=sys.stderr, flush=True)
            raise SystemExit(2) from None
    else:
        parser = argparse.ArgumentParser()
        for arg in ("release", "source", "renderer", "engine"):
            parser.add_argument("--" + arg, required=True, type=Path)
        a = parser.parse_args()
        gate(*(getattr(a, k).resolve() for k in ("release", "source", "renderer", "engine")))
