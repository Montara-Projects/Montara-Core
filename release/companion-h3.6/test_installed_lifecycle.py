"""Installed H3.6 gate: one native slot, real private Core, no AV.

Reuse the frozen authority fixture and installed native supervisor. Only the
AV adapter's execute method is substituted by a deterministic cheap child.
The installed launcher/CLI, grants, journal, filesystem and receipt are real.
Synthetic selection consent is injected only in the isolated test process.
"""
import argparse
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

PAYLOAD = b"installed lifecycle transition marker; NOT an audiovisual export"


def check(ok, message):
    if not ok:
        raise AssertionError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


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


def cheap_adapter(mode, spec, *, stop_requested):
    from montara_core.adapters.native_engine_process import run_native, NativeStopped
    from montara_core.adapters.zucker_engine import EngineStopped
    from montara_core.domain.execution import canonical_json, stage_semantics
    check(mode in {"disconnect", "cancel"}, "unexpected repeat execution")
    engine = private_dir(spec.workspace / "engine")
    if mode == "cancel":
        ready = engine / "descendant-ready"

        def observe():
            limit = time.monotonic() + 20
            while time.monotonic() < limit:
                if ready.exists():
                    print("CHILD_TREE=READY", flush=True)
                    return
                time.sleep(.025)

        threading.Thread(target=observe, daemon=True).start()
        # Real lifecycle heartbeat (30s); no accelerated authorization clock.
        child = ("from pathlib import Path; import time; "
                 "Path('descendant-ready').write_bytes(b'ready'); time.sleep(95); "
                 "Path('late-write').write_bytes(b'late')")
        parent = ("import subprocess,sys,time; subprocess.Popen([sys.executable,'-I','-B','-c',"
                  + repr(child) + "]); time.sleep(100)")
        try:
            with (engine / "child.log").open("xb") as log:
                run_native([sys.executable, "-I", "-B", "-c", parent], cwd=engine,
                           env=dict(os.environ), log=log, timeout=110,
                           stop_requested=stop_requested)
        except NativeStopped:
            check(ready.exists() and not (engine / "late-write").exists(), "drain evidence missing")
            raise EngineStopped("synthetic tree drained") from None
        raise AssertionError("cancelled tree returned normally")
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


def child_main(slot, mode, cli):
    launch = installed(slot)
    from client import LifecycleClient, ChannelError, ResponseLost
    from montara_core.adapters.zucker_engine import ZuckerEngineAdapter, EngineStopped
    original_commit = LifecycleClient.commit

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
        check(mode == "cancel", "unexpected native stop")
        print("STOP_CONFIRMED=PASS", flush=True)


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
    launch = installed(slot)
    check(not Path.cwd().resolve().is_relative_to(slot), "state cwd in code slot")
    check(not Path.cwd().resolve().is_relative_to(source), "state cwd in checkout")
    print("INSTALLED_IMPORTS=PASS; SLOT_VENV=PASS; LAUNCHER=PASS", flush=True)
    # Only the frozen test harness is added; never source src/ or experiments/.
    sys.path.append(str(source / "tests"))
    import test_companion_lifecycle as authority
    check(Path(authority.__file__).resolve() == source / "tests" / "test_companion_lifecycle.py",
          "wrong authority fixture")
    from client import LifecycleClient, ChannelRejected
    from pairing import PairingClient, persist_scope
    from lifecycle import State, binding_id, read
    ensure_openssl()
    authority.serve = serve_loopback

    class Gate(authority.LifecycleTests):
        def runTest(self):
            self.flow()

        def flow(self):
            root = self.root.resolve()
            base = private_dir(root / "installation")
            source_dir = private_dir(root / "originals")
            export = private_dir(root / "export")
            old = private_bytes(export / "previous.marker", b"unrelated previous result")
            originals = [
                (private_bytes(source_dir / "camera.mp4", b"synthetic camera"), "video"),
                (private_bytes(source_dir / "master.wav", b"synthetic master"), "audio"),
            ]
            hashes = {p: digest(p) for p, _ in originals}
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

            check(call("cli", ca, "discover") == "", "unexpected initial assignment")
            check(call("cli", cb, "discover") == "", "unexpected B assignment")
            ids = []
            for p, kind in originals:
                selection = call("consent", ca, "select", p, kind)
                result = json.loads(call("cli", ca, "register", selection))
                check(result["sha256"] == hashes[p], "registered digest mismatch")
                ids.append(result["representation_id"])
            call("consent", ca, "destination", export)
            print("PAIRING_TWO_LINKS=PASS; EXPLICIT_ORIGINALS=2; DESTINATION=PASS", flush=True)
            bstate = State(base, b)
            b_before = {p.relative_to(bstate.root.path).as_posix(): digest(p)
                        for p in bstate.root.path.rglob("*") if p.is_file()}
            recipe = self.browser_post("save-recipe", {"project_id": self.project_a, "expected_revision": None,
                "master": ids[1], "shots": [{"representation_id": ids[0], "start_ms": 0, "end_ms": 1000}],
                "consent": True})

            def assign(label):
                job = self.browser_post("create-job", {"project_id": self.project_a, "key": label,
                    "recipe_id": recipe["id"], "consent": True})
                ref = self.browser_post("claim", {"job_id": job["id"], "consent": True})
                self.browser_post("assign", {"device_id": a["device"], "ref": ref,
                    "request_id": label, "consent": True})
                return ref

            ref = assign("installed-recovery")
            check(call("cli", cb, "discover") == "", "B discovered A assignment")
            peer_b = LifecycleClient("127.0.0.1", self.channel_port, self.ca,
                                     cb / "device.crt", cb / "device.key", b)
            peer_b.hello()
            with self.assertRaises(ChannelRejected) as denied:
                peer_b.status(ref)
            check(denied.exception.status == 403, "cross-link status not denied")
            print("CROSS_LINK_DISCOVERY_AND_STATUS=PASS", flush=True)

            proc = subprocess.Popen(command("disconnect", ca, *runargs()), cwd=root,
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, text=True, encoding="utf-8")
            try:
                check(line(proc) == "CHEAP_EXECUTION=1", "execution marker missing")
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
            state = State(base, a)
            attempt = ref["id"]
            verified = read(state.attempts, attempt + ".verified")
            check(verified["manifest"]["attempt_id"] == attempt, "verified attempt changed")
            check(not list(export.glob("*.mp4")), "offline publication")
            # Expire only disposable fixture grants; never extend authorization.
            with closing(sqlite3.connect(self.config.sqlite_path)) as db, db:
                changed = db.execute("UPDATE companion_grants SET expires=? WHERE attempt_id=? AND operation='execute'",
                                     (int(time.time()) - 1, attempt)).rowcount
                check(changed > 0, "missing execution grant")
            self.start_channel()
            check(call("ack", ca, *runargs(), expected=1) == "ACK_LOST=PASS", "ACK loss not observed")
            check(not list(export.glob("*.mp4")), "publication before receipt")
            check(read(state.attempts, attempt + ".verified") == verified, "candidate identity changed")
            result = call("recover", ca, *runargs())
            check("Resultado local reconciliado." in result, "restart did not reconcile")
            finals = list(export.glob("*.mp4"))
            check(len(finals) == 1 and finals[0].read_bytes() == PAYLOAD, "publication count/content")
            check(not list(state.work.path.iterdir()), "recovered workspace not released")
            check((state.reservations.path / (attempt + ".released")).exists(), "recovered reservation held")
            check(self.op("status", ref=ref)["state"] == "succeeded", "Core did not complete same attempt")
            final_hash = digest(finals[0])
            print("DISCONNECT_EXPIRY_ACK_RESTART=PASS; SAME_ATTEMPT=PASS; REEXECUTIONS=0", flush=True)

            stopref = assign("installed-stop")
            proc = subprocess.Popen(command("cancel", ca, *runargs()), cwd=root,
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, text=True, encoding="utf-8")
            try:
                check(line(proc) == "CHILD_TREE=READY", "native tree not started")
                self.core.jobs.cancel(self.owner_a, stopref["job_id"], stopref["generation"], stopref["id"])
                out, _ = proc.communicate(timeout=100)
                check(proc.returncode == 0 and out.strip() == "STOP_CONFIRMED=PASS", "native stop failed")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=10)
            stopped = stopref["id"]
            check(read(state.attempts, stopped + ".stopped") == {"reason": "engine-drained"},
                  "stop not durably recorded")
            check(not (state.work.path / stopped / "engine" / "late-write").exists(), "late descendant write")
            check("Sin trabajo asignado." in call("settle", ca, *runargs()), "stop reconciliation failed")
            check(not list(state.work.path.iterdir()), "terminal workspace retained")
            check((state.reservations.path / (stopped + ".released")).exists(), "terminal reservation held")
            check(len(list(export.glob("*.mp4"))) == 1 and digest(finals[0]) == final_hash, "result changed")
            check(old.read_bytes() == b"unrelated previous result", "prior output changed")
            check(all(digest(p) == h for p, h in hashes.items()), "original changed")
            check(b_before == {p.relative_to(bstate.root.path).as_posix(): digest(p)
                               for p in bstate.root.path.rglob("*") if p.is_file()}, "other link state changed")
            check(not list(base.rglob("settings.json")), "seeded settings")
            with closing(sqlite3.connect(self.config.sqlite_path)) as db, db:
                for sql, count in (("SELECT count(*) FROM companion_deliveries WHERE receipt IS NOT NULL", 1),
                                   ("SELECT count(*) FROM lifecycle_originals", 2),
                                   ("SELECT count(*) FROM media_locations", 0),
                                   ("SELECT count(*) FROM artifact_publications", 0)):
                    check(db.execute(sql).fetchone() == (count,), "Core metadata/receipt count mismatch")
            print("INSTALLED_H36=PASS; REAL_LINKS=2; CHEAP_EXECUTIONS=1; STOPPED_CHEAP_TREES=1; "
                  "REEXECUTIONS=0; AV_RENDERS=0; RECEIPTS=1; LOCAL_EXPORTS=1; "
                  "ORIGINALS_AND_OTHER_LINK_UNCHANGED=PASS; RESERVATIONS_RELEASED=PASS; ROOTLESS_CORE=PASS",
                  flush=True)

    # A single new installed gate; do not rerun inherited authority tests.
    test = Gate("runTest")
    with patch.object(socket, "getfqdn", loopback_fqdn):
        result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([test]))
    if not result.wasSuccessful():
        raise SystemExit(1)
    # unittest has completed per-test and class cleanups; do not report
    # teardown success merely because the functional flow passed.
    check(not test.browser_thread.is_alive() and test.process.exitcode == 0,
          "fixture servers not stopped")
    check(not test.root.exists() and not test.config.sqlite_path.exists(),
          "temporary Core fixture not removed")
    print("INSTALLED_FIXTURE_TEARDOWN=PASS; SQLITE_CONNECTIONS_CLOSED=PASS", flush=True)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--child":
        try:
            child_main(Path(sys.argv[2]).resolve(), sys.argv[3], sys.argv[4:])
        except Exception as exc:
            # Do not publish paths, credentials, or raw response bodies.
            print("INSTALLED_CHILD_FAILED=" + type(exc).__name__, file=sys.stderr, flush=True)
            raise SystemExit(2) from None
    else:
        parser = argparse.ArgumentParser()
        for arg in ("release", "source", "renderer", "engine"):
            parser.add_argument("--" + arg, required=True, type=Path)
        a = parser.parse_args()
        gate(*(getattr(a, k).resolve() for k in ("release", "source", "renderer", "engine")))
