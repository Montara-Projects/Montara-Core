"""QA H3.8 joint DELTA gate. Runner-only, no AV, no package, no host.

Two complementary jobs in ONE later authorized workflow:
  win: final Engine + Companion, real guard/native nonzero + two links.
  historical: original Core/client + final recovery tool; bridge to final
              reader in separate interpreter, synthetic boot only.
No inherited suite. Authorized on exact corrected candidate 220ff0f5 only.
"""
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import sysconfig
import unittest
from unittest.mock import patch
from uuid import uuid4

ORIGINAL = "8acd735d5699cdbfa1917437bb158bbec8bae2f5"

def need(ok, message):
    if not ok:
        raise AssertionError(message)

def git(source, *args):
    return subprocess.check_output(["git", "-C", str(source), *args], text=True, timeout=30).strip()

def imports(source, final):
    # Only fixture/helper/client modules from checkouts. Core MUST be installed.
    sys.path[:0] = [str(source / p) for p in (
        "experiments/companion_h3_3", "experiments/companion_h3_2", "tests")]
    sys.path.extend(str(final / p) for p in ("release/companion-h3.8", "release/companion-h3.7"))
    import montara_core, lifecycle
    site = Path(sysconfig.get_path("purelib")).resolve()
    need(Path(montara_core.__file__).resolve().is_relative_to(site), "Core not installed")
    need(Path(lifecycle.__file__).resolve() == source / "experiments/companion_h3_3/lifecycle.py",
         "wrong lifecycle source")

def private_dir(path):
    if os.name == "nt":
        from native_fs import make_private
        make_private(path)
    else:
        path.mkdir(mode=0o700)
    return path

def private_file(path, data):
    from local import Root, exclusive
    with Root(path.parent).open() as fd, exclusive(fd, path.name) as f:
        f.write(data)
    return path

def filehash(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def suite(case):
    result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([case]))
    need(result.wasSuccessful(), "joint focal gate failed")
    need(not case.root.exists(), "fixture directory retained")
    need(not case.browser_thread.is_alive() and case.process.exitcode == 0, "fixture servers not stopped")

def windows(final):
    need(sys.platform == "win32", "real Windows required")
    imports(final, final)
    from client import LifecycleClient, ChannelRejected, ChannelError
    from lifecycle import (State, SHORT_LAYOUT, LAYOUT_FENCE, read, reserve, installation_lock,
                           workspace_path, retire_local, parked)
    from local import LocalError
    from montara_core.adapters import zucker_engine as engine
    from montara_core.adapters import native_engine_process as native
    from montara_core.domain.execution import canonical_json, stage_semantics
    import test_companion_lifecycle as authority
    from test_installed_lifecycle import ensure_openssl, loopback_fqdn, serve_loopback
    authority.serve = serve_loopback

    class Gate(authority.LifecycleTests):
        @classmethod
        def setUpClass(cls):
            with patch.dict(os.environ):
                ensure_openssl()
                super().setUpClass()

        def runTest(self):
            root = self.root.resolve()
            base = private_dir(root / "s")
            calls = []
            hashes = {}
            def pair(cert, project, cookie, context, label):
                from pairing import PairingClient, persist_scope
                cred = private_dir(root / ("k" + label))
                for src, name in zip(cert[:2], ("device.crt", "device.key")):
                    private_file(cred / name, src.read_bytes())
                pairing = PairingClient("127.0.0.1", self.channel_port, self.ca,
                                        cred / "device.crt", cred / "device.key")
                challenge = pairing.start()
                kw = dict(cookie=cookie, context=context)
                need(self.preview(challenge, **kw)["fingerprint"] == challenge["fingerprint"], "fingerprint")
                approval = self.approve(challenge, project=project, **kw)
                scope = pairing.confirm(approval, expected_project=project,
                                        expected_origin=self.settings.public_origin, expected_environment="isolated")
                persist_scope(cred, scope, pairing.fingerprint)
                peer = LifecycleClient("127.0.0.1", self.channel_port, self.ca,
                                       cred / "device.crt", cred / "device.key", scope)
                peer.hello()
                state = State(base, scope, workspace_layout=SHORT_LAYOUT)
                originals = private_dir(root / ("o" + label))
                dest = private_dir(root / ("d" + label))
                ids = []
                with installation_lock(state.install):
                    state.destination(dest, True)
                    for n, kind in (("c.mp4", "video"), ("m.wav", "audio")):
                        p = private_file(originals / n, (label + n).encode())
                        hashes[p] = filehash(p)
                        sel = str(uuid4())
                        state.selection(sel, p, kind, True)
                        ids.append(state.register(peer, sel)["representation_id"])
                return scope, peer, state, dest, ids
            a, ca, sa, ea, ia = pair(self.a, self.project_a, self.cookie_a, self.context_a, "a")
            b, cb, sb, eb, ib = pair(self.b, self.project_b, self.cookie_b, self.context_b, "b")
            need(all(a[k] != b[k] for k in ("owner", "project", "device")), "two independent links")
            previous = private_file(ea / "previous.mp4", b"unrelated old output")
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
            def assign_a(label):
                return assign(a, ia, self.cookie_a, self.context_a, label)
            def assign_b(label):
                return assign(b, ib, self.cookie_b, self.context_b, label)
            def cancel(ref):
                self.core.jobs.cancel(self.owner_a, ref["job_id"], ref["generation"], ref["id"])
            def deny(*args, **kwargs):
                raise AssertionError("unexpected execution")
            from lifecycle import run_once
            ra = assign_a("h38-nonzero")
            ref = ra["id"]
            legacy = State(base, a)
            # Real guard, not a mock nor machine LongPathsEnabled policy.
            with installation_lock(legacy.install), self.assertRaises(engine.EnginePathBudgetError):
                run_once(ca, legacy, deny)
            need(not (sa.reservations.path / (ref + ".json")).exists() and
                 not (sa.attempts.path / (ref + ".engine-started")).exists(), "guard too late")
            proposed = base / "w" / ref
            engine.check_workspace_path_budget(proposed)
            with self.assertRaises(engine.EnginePathBudgetError):
                engine.check_workspace_path_budget(legacy.work.path / ref)
            need(cb.discover() == [], "foreign discovery")
            with self.assertRaises(ChannelRejected) as denied:
                cb.status(ra)
            need(denied.exception.status == 403, "cross-link refusal was not 403")
            b_before = {p.relative_to(sb.root.path): filehash(p)
                        for p in sb.root.path.rglob("*") if p.is_file()}
            def execute_failure(spec, *, stop_requested):
                calls.append("nonzero")
                need(spec.workspace == proposed, "short layout not consumed")
                work = private_dir(spec.workspace / "engine")
                adapter = engine.ZuckerEngineAdapter(root, root)
                parent = ("import subprocess,sys;"
                          "subprocess.run([sys.executable,'-I','-B','-c',"
                          "'from pathlib import Path; Path(\"ready\").write_bytes(b\"ready\")'],check=True);"
                          "sys.exit(7)")
                def render(_spec):
                    with (work / "child.log").open("xb") as log:
                        engine._run_renderer_supervised([sys.executable, "-I", "-B", "-c", parent],
                            cwd=work, env=dict(os.environ), log=log, timeout=15, stop_requested=stop_requested)
                    raise AssertionError("nonzero was not typed")
                with patch.object(adapter, "_render", side_effect=render):
                    return adapter.execute(spec, stop_requested=stop_requested)
            with installation_lock(sa.install), self.assertRaises(engine.EngineFailedDrained) as exc:
                run_once(ca, sa, execute_failure)
            need(exc.exception.returncode == 7, "wrong exit outcome")
            need(workspace_path(sa, ref) == proposed and (proposed / "engine" / "ready").read_bytes() == b"ready",
                 "native child/layout evidence")
            row = read(sa.attempts, ref + ".staged")
            record = read(sa.attempts, ref + ".json")
            need(row["ref"] == ra and row["scope"] == record["envelope"]["scope"] and
                 row["envelope_sha256"] == record["envelope_sha256"] and row["request_id"] == record["request_id"],
                 "short journal identity")
            need(read(sa.install, LAYOUT_FENCE) == {"layout": SHORT_LAYOUT}, "layout fence")
            need(read(sa.attempts, ref + ".stopped") == {"reason": "engine-failed-drained"}, "stop journal")
            need(b_before == {p.relative_to(sb.root.path): filehash(p)
                              for p in sb.root.path.rglob("*") if p.is_file()}, "foreign state changed")
            with installation_lock(sa.install), self.assertRaises(LocalError):
                run_once(ca, sa, deny)
            cancel(ra)
            rb = assign_b("h38-b")
            rec_b = sb.attempt(cb.discover()[0])
            need(rec_b["ref"] == rb, "B assignment")
            with installation_lock(sb.install), self.assertRaises(LocalError):
                reserve(sb, rec_b, 1)
            sa = State(base, a, workspace_layout=SHORT_LAYOUT)
            with installation_lock(sa.install):
                need(run_once(ca, sa, deny) is None, "A not reconciled")
            need(not proposed.exists() and read(sa.reservations, ref + ".released") == {"reason": "stopped"},
                 "cleanup/release")
            print("REAL_GUARD_SHORT_LAYOUT_NONZERO_CORE_TERMINAL=PASS", flush=True)

            payload = b"QA synthetic candidate; NOT audiovisual"
            def execute_b(spec, *, stop_requested):
                calls.append("B")
                need(not stop_requested() and spec.workspace == base / "w" / rb["id"], "B admission/layout")
                work = private_dir(spec.workspace / "engine")
                private_file(work / "candidate.mp4", payload)
                sem = stage_semantics()
                candidate = {"sha256": hashlib.sha256(payload).hexdigest(), "size_bytes": len(payload),
                             "engine_version": sem["engine_version"], "engine_revision": sem["engine_revision"]}
                manifest = {"schema": 2, "job_id": spec.job_id, "task_id": spec.task_id,
                    "attempt_id": spec.attempt_id, "generation": spec.generation,
                    "recipe_revision_id": spec.recipe_revision_id, "snapshot_sha256": spec.snapshot_sha256,
                    "stage_semantics": sem, "candidate": candidate}
                private_file(work / "candidate-manifest.json", canonical_json(manifest).encode())
                return type("Candidate", (), candidate)()
            commit = cb.commit
            with patch.object(cb, "commit", side_effect=lambda *x, **kw: commit(*x, **kw, discard_response=True)):
                with installation_lock(sb.install), self.assertRaises(ChannelError):
                    run_once(cb, sb, execute_b)
            candidate = base / "w" / rb["id"] / "engine" / "candidate.mp4"
            need(candidate.read_bytes() == payload and not list(eb.glob("*.mp4")), "candidate lost/published early")
            sb = State(base, b, workspace_layout=SHORT_LAYOUT)
            with installation_lock(sb.install):
                final_output = run_once(cb, sb, deny)
            need(final_output.read_bytes() == payload and calls == ["nonzero", "B"], "same attempt recovery")
            need(cb.status(rb)["state"] == "succeeded" and
                 read(sb.reservations, rb["id"] + ".released") == {"reason": "published"} and
                 list(eb.glob("*.mp4")) == [final_output], "B terminal/unique output/release")
            from contextlib import closing
            import sqlite3
            with closing(sqlite3.connect(self.config.sqlite_path)) as db, db:
                receipts = db.execute("SELECT receipt FROM companion_deliveries WHERE receipt IS NOT NULL").fetchall()
                need(len(receipts) == 1, "unique receipt")
            preserved = {p: filehash(p) for p in (list(sb.root.path.rglob("*")) + list(eb.iterdir())) if p.is_file()}
            print("SHORT_LAYOUT_ACK_RECOVERY_B_PROGRESS=PASS; REEXECUTIONS=0", flush=True)

            # WORK-004 type propagation on the new layout, not a second native timeout test.
            def inject(spec, *, stop_requested, error):
                work = private_dir(spec.workspace / "engine")
                private_file(work / "candidate.partial", b"retain if uncertain")
                adapter = engine.ZuckerEngineAdapter(root, root)
                def render(_spec):
                    with (work / "child.log").open("xb") as log:
                        return engine._run_renderer_supervised([sys.executable], cwd=work, env={},
                            log=log, timeout=3, stop_requested=stop_requested)
                with patch.object(adapter, "_render", side_effect=render), patch.object(engine, "run_native", side_effect=error):
                    return adapter.execute(spec, stop_requested=stop_requested)
            rt = assign_a("h38-timeout-type")
            with installation_lock(sa.install), self.assertRaises(engine.EngineTimeoutDrained):
                run_once(ca, sa, lambda spec, **kw: inject(spec, **kw,
                    error=native.NativeTimeoutDrained("supervised command", 3)))
            need(read(sa.attempts, rt["id"] + ".stopped") == {"reason": "engine-timeout-drained"}, "timeout regression")
            cancel(rt)
            with installation_lock(sa.install):
                need(run_once(ca, sa, deny) is None, "timeout reconciliation")
            ru = assign_a("h38-uncertain-type")
            with installation_lock(sa.install), self.assertRaises(engine.EngineStopUnconfirmed):
                run_once(ca, sa, lambda spec, **kw: inject(spec, **kw, error=native.NativeStopUnconfirmed("proof lost")))
            cancel(ru)
            rb2 = assign_b("h38-b-blocked")
            rec_b2 = sb.attempt(cb.discover()[0])
            need(rec_b2["ref"] == rb2, "B second assignment")
            uid = ru["id"]
            with installation_lock(sa.install):
                with self.assertRaises(LocalError):
                    run_once(ca, sa, deny)
                with self.assertRaises(LocalError):
                    retire_local(sa, uid, consent=True)
                with self.assertRaises(LocalError):
                    reserve(sb, rec_b2, 1)
            need(not any((sa.attempts.path / (uid + suffix)).exists() for suffix in (".stopped", ".parked", ".verified"))
                 and not (sa.reservations.path / (uid + ".released")).exists() and not parked(sa, uid),
                 "uncertainty promoted")
            need((workspace_path(sa, uid) / "engine" / "candidate.partial").read_bytes() == b"retain if uncertain",
                 "uncertain partial lost")
            need(all(filehash(p) == h for p, h in hashes.items()) and all(filehash(p) == h for p, h in preserved.items())
                 and previous.read_bytes() == b"unrelated old output", "originals/receipt/outputs changed")
            with closing(sqlite3.connect(self.config.sqlite_path)) as db, db:
                need(db.execute("SELECT receipt FROM companion_deliveries WHERE receipt IS NOT NULL").fetchall() == receipts,
                     "receipt changed")
                need(db.execute("SELECT count(*) FROM media_locations").fetchone() == (0,) and
                     db.execute("SELECT count(*) FROM artifact_publications").fetchone() == (0,), "unexpected Core media")
            print("SHORT_LAYOUT_TIMEOUT_TYPE_AND_UNCERTAIN_TYPE=PASS; INJECTED_TYPES=2; ORIGINALS_AND_RECEIPTS=PASS; AV_RENDERS=0",
                  flush=True)
    with patch.object(socket, "getfqdn", loopback_fqdn):
        suite(Gate("runTest"))

def bridge(final, path, mode):
    need(Path(sys.prefix).name == "h38-new" and sys.prefix != sys.base_prefix, "new venv required")
    imports(final, final)
    from lifecycle import State, SHORT_LAYOUT, workspace_path, within_budget, installation_lock, reserve, run_once, read
    from local import LocalError
    data = json.loads(path.read_bytes())
    base = Path(data["base"])
    a = State(base, data["a"], workspace_layout=SHORT_LAYOUT)
    b = State(base, data["b"], workspace_layout=SHORT_LAYOUT)
    ref = data["ref"]
    need(workspace_path(a, ref) == a.work.path / ref, "legacy resolved by existence")
    need((base / "w" / ref / "foreign").read_bytes() == b"foreign", "foreign short path changed")
    class NoNetwork:
        def __getattr__(self, _):
            raise AssertionError("unexpected remote authority")
    with installation_lock(a.install):
        if mode == "scan":
            # Real existing Linux symlink layout, owned bytes below budget.
            # Destination files exceed remaining budget, so a traversal fails.
            from lifecycle import FREE_FLOOR
            need(within_budget(a, ref, FREE_FLOOR + 32), "Linux legitimate links denied or followed")
            print("LINUX_LEGACY_BUDGET_NOFOLLOW=PASS", flush=True)
        elif mode == "pending":
            with unittest.TestCase().assertRaises(LocalError):
                run_once(NoNetwork(), a, lambda *x, **kw: None)
            with unittest.TestCase().assertRaises(LocalError):
                reserve(b, data["b_record"], 1)
            need(not (a.reservations.path / (ref + ".released")).exists(), "release bypassed")
            print("NEW_READER_LEGACY_PARTIAL_PARK_BLOCKS=PASS", flush=True)
        else:
            need(read(a.reservations, ref + ".released") == {"reason": "parked"}, "legacy release absent")
            reserve(b, data["b_record"], 1)
            print("NEW_READER_LEGACY_RESOLVED_B_RESERVATION=PASS; LOCAL_ADMISSION_ONLY", flush=True)

def historical(original, final, new_python):
    need(sys.platform == "linux" and git(original, "rev-parse", "HEAD") == ORIGINAL, "original Linux runtime required")
    imports(original, final)
    import recover_fixture as recovery
    from test_recover_fixture import FixtureGate, observation
    import lifecycle
    from lifecycle import State, write, read, private, reserve, installation_lock
    class Gate(FixtureGate):
        def runTest(self):
            a, b, assignment, certs = self.fixture()
            self.offline()
            root = self.root.resolve()
            base = private_dir(root / "s")
            run = private(private_dir(root / "retirement"))
            sa, sb = State(base, a), State(base, b)
            record = sa.attempt(assignment)
            ref = record["ref"]["id"]
            work = private_dir(sa.work.path / ref)
            scratch = private_file(work / "evidence", b"retained")
            write(sa.attempts, ref + ".pre-engine", {"attempt": ref})
            write(sa.attempts, ref + ".started", {"ref": record["ref"], "location_id": str(uuid4())})
            write(sa.attempts, ref + ".staged", {"identity": list(private(work).identity)})
            write(sa.attempts, ref + ".engine-started", {"attempt": ref})
            foreign = private_dir(private_dir(base / "w") / ref)
            private_file(foreign / "foreign", b"foreign")
            runner = private_dir(private_dir(work / "engine") / "runner")
            for name in ("engine", "brand"):
                target = private_dir(root / ("external-" + name))
                private_file(target / "outside", b"x" * 64)
                (runner / name).symlink_to(target, target_is_directory=True)
            data = {"base": str(base), "a": a, "b": b, "ref": ref,
                    "b_record": {"ref": {**record["ref"], "id": str(uuid4())}}}
            path = root / "bridge.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            def new(mode):
                subprocess.run([str(new_python), "-I", "-B", str(Path(__file__).resolve()),
                    "bridge", str(final), str(path), mode], cwd=Path.cwd(), check=True, timeout=45)
            new("scan")
            # This is a synthetic internal maintenance seam, NOT inspect/prepare
            # of the physical FER fixture nor proof of a real Windows boot.
            evidence = {"scratch": recovery.file_info(scratch)}
            db = self.config.sqlite_path
            names = ("A", "B")
            view = recovery.ro_database(db, a, b, record, certs, names=names)
            plan = {"boot": observation(10,100,150), "last_evidence_utc": 120,
                "initial_status": "running", "evidence_sha256": recovery.digest(evidence),
                "db_identity": view["physical"]["identity"], "db_sha256": view["physical"]["sha256"],
                "db_logical_sha256": view["logical_sha256"]}
            args = (sa, run, db, a, b, record, certs, plan, observation(20,200,230), evidence)
            recheck = lambda: {"scratch": recovery.file_info(scratch)}
            with installation_lock(sa.install):
                reserve(sa, record, 1)
                with patch.object(lifecycle, "release", side_effect=RuntimeError("crash before release")):
                    with self.assertRaisesRegex(RuntimeError, "crash before release"):
                        recovery.settle(*args, recheck=recheck, names=names)
                with self.assertRaises((RuntimeError, FileNotFoundError)):
                    recovery.verify_complete(sa, run, db, a, b, record, certs, plan, evidence, names=names)
            new("pending")
            with installation_lock(sa.install):
                done = recovery.settle(*args, recheck=recheck, names=names)
                need(recovery.verify_complete(sa, run, db, a, b, record, certs, plan, evidence, names=names) == done,
                     "exact maintenance verification")
            new("complete")
            need(recovery.file_info(scratch) == evidence["scratch"] and not (sa.attempts.path / (ref + ".stopped")).exists(),
                 "historic evidence changed/fake stop")
            print("ORIGINAL_RUNTIME_CANCEL_PARK_RELEASE_TO_NEW_READER=PASS; BOOT_SIMULATED=1; AV_RENDERS=0", flush=True)
    suite(Gate("runTest"))

if __name__ == "__main__":
    need(os.environ.get("GITHUB_ACTIONS") == "true", "authorized runner only")
    need(sys.flags.isolated and sys.flags.dont_write_bytecode, "isolated interpreter required")
    mode = sys.argv[1]
    if mode == "windows":
        windows(Path(sys.argv[2]).resolve())
    elif mode == "historical":
        historical(Path(sys.argv[2]).resolve(), Path(sys.argv[3]).resolve(), Path(sys.argv[4]).absolute())
    elif mode == "bridge":
        bridge(Path(sys.argv[2]).resolve(), Path(sys.argv[3]).resolve(), sys.argv[4])
    else:
        raise SystemExit("unknown QA mode")
