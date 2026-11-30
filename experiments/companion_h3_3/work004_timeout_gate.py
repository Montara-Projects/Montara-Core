"""WORK-004 joint focal gate: actual Engine timeout -> Companion journal.

Use the frozen OIDC/mTLS rootless Core fixture; two links, no AV. Only the
AV render body is replaced by a trusted cheap descendant. The uncertain case
injects loss of drain proof after actual process cleanup, not a live escape.
Run only with the coordinated Engine donor (see BRAIN #57/#58).
"""
from contextlib import closing
import hashlib
import os
from pathlib import Path
import sqlite3
import sys
import unittest
from unittest.mock import patch
from uuid import uuid4

from client import LifecycleClient
from lifecycle import (State, installation_lock, run_once, reserve, read,
                       retire_local, parked)
from local import LocalError, Root, exclusive, require
from montara_core.adapters import native_engine_process as native
from montara_core.adapters import zucker_engine as engine
from montara_core.domain.execution import canonical_json, stage_semantics

PAYLOAD = b"WORK-004 transition marker; not an audiovisual export"


def private_dir(path):
    if os.name == "nt":
        from native_fs import make_private
        make_private(path)
    else:
        path.mkdir(mode=0o700)
    return path


def private_bytes(path, data):
    with Root(path.parent).open() as fd, exclusive(fd, path.name) as stream:
        stream.write(data)
    return path


def gate():
    import test_companion_lifecycle as authority

    class Gate(authority.LifecycleTests):
        def runTest(self):
            self.flow()

        def flow(self):
            root = self.root.resolve()
            install = private_dir(root / "installation")
            original_hashes = {}
            calls = []

            def pair_and_select(cert, project, cookie, context, label):
                scope = self.pair(cert, project=project, cookie=cookie, context=context)
                cred = private_dir(root / ("credential-" + label))
                sources = private_dir(root / ("sources-" + label))
                output = private_dir(root / ("export-" + label))
                for source, name in zip(cert[:2], ("device.crt", "device.key")):
                    private_bytes(cred / name, source.read_bytes())
                client = LifecycleClient("127.0.0.1", self.channel_port, self.ca,
                    cred / "device.crt", cred / "device.key", scope, timeout=3)
                client.hello()
                state = State(install, scope)
                ids = []
                with installation_lock(state.install):
                    state.destination(output, True)
                    for name, kind in (("camera.mp4", "video"), ("master.wav", "audio")):
                        p = private_bytes(sources / name, (label + name).encode())
                        original_hashes[p] = hashlib.sha256(p.read_bytes()).hexdigest()
                        selection = str(uuid4())
                        state.selection(selection, p, kind, True)
                        ids.append(state.register(client, selection)["representation_id"])
                return scope, state, client, ids, output

            a, sa, ca, ia, ea = pair_and_select(self.a, self.project_a, self.cookie_a, self.context_a, "a")
            b, sb, cb, ib, eb = pair_and_select(self.b, self.project_b, self.cookie_b, self.context_b, "b")
            require(all(a[k] != b[k] for k in ("owner", "project", "device")), "independent links")
            previous = private_bytes(ea / "previous.mp4", b"existing unrelated export")

            recipes = {}

            def assign(scope, ids, cookie, context, label):
                def post(op, body):
                    return self.browser_post(op, body, cookie=cookie, context=context)
                project = scope["project"]
                if project not in recipes:
                    # Reuse the same immutable recipe for subsequent attempts.
                    # Never create a second initial revision for an existing project.
                    recipes[project] = post("save-recipe", {"project_id": project, "expected_revision": None,
                        "master": ids[1], "shots": [{"representation_id": ids[0], "start_ms": 0, "end_ms": 1000}],
                        "consent": True})["id"]
                job = post("create-job", {"project_id": project, "key": label,
                    "recipe_id": recipes[project], "consent": True})
                ref = post("claim", {"job_id": job["id"], "consent": True})
                post("assign", {"device_id": scope["device"], "ref": ref,
                    "request_id": label, "consent": True})
                return ref

            def never_execute(*args, **kwargs):
                self.fail("unexpected repeat execution")

            def timeout_execute(label, uncertain=False):
                def execute(spec, *, stop_requested):
                    calls.append(label)
                    work = private_dir(spec.workspace / "engine")
                    child = ("from pathlib import Path; import time; "
                             "Path('descendant-ready').write_bytes(b'ready'); time.sleep(20); "
                             "Path('late-write').write_bytes(b'late')")
                    parent = ("import subprocess,sys,time; subprocess.Popen([sys.executable,'-I','-B','-c',"
                              + repr(child) + "]); time.sleep(25)")
                    adapter = engine.ZuckerEngineAdapter(root, root)
                    def render(_spec):
                        with (work / "child.log").open("xb") as log:
                            engine._run_renderer_supervised(
                                [sys.executable, "-I", "-B", "-c", parent], cwd=work,
                                env=dict(os.environ), log=log, timeout=3,
                                stop_requested=stop_requested)
                        self.fail("renderer timeout did not propagate")
                    with patch.object(adapter, "_render", side_effect=render):
                        if uncertain:
                            # The real group is still drained; inject failure
                            # of proof, rather than escape/leave a live process.
                            original_wait = native._wait_group
                            def lose_proof(pgid, seconds):
                                require(original_wait(pgid, seconds), "fixture group failed to drain")
                                return False
                            with patch.object(native, "_wait_group", side_effect=lose_proof):
                                return adapter.execute(spec, stop_requested=stop_requested)
                        return adapter.execute(spec, stop_requested=stop_requested)
                return execute

            ra = assign(a, ia, self.cookie_a, self.context_a, "work004-a")
            ref = ra["id"]
            self.assertFalse(cb.discover())
            with installation_lock(sa.install), self.assertRaises(engine.EngineTimeoutDrained) as stopped:
                run_once(ca, sa, timeout_execute("A"))
            self.assertIsInstance(stopped.exception, engine.EngineStopped)
            self.assertIsInstance(stopped.exception.__cause__, native.NativeTimeoutDrained)
            self.assertEqual(stopped.exception.__cause__.timeout, 3)
            self.assertEqual(read(sa.attempts, ref + ".stopped"), {"reason": "engine-timeout-drained"})
            work = sa.work.path / ref / "engine"
            self.assertEqual((work / "descendant-ready").read_bytes(), b"ready")
            self.assertFalse((work / "late-write").exists())
            self.assertFalse((sa.attempts.path / (ref + ".verified")).exists())
            self.assertFalse((sa.reservations.path / (ref + ".released")).exists())
            # Reopen state from disk; remote running does not permit cleanup.
            sa = State(install, a)
            with installation_lock(sa.install), self.assertRaises(LocalError):
                run_once(ca, sa, never_execute)
            self.assertTrue(work.exists())
            self.core.jobs.cancel(self.owner_a, ra["job_id"], ra["generation"], ref)
            rb = assign(b, ib, self.cookie_b, self.context_b, "work004-b")
            rec_b = sb.attempt(cb.discover()[0])
            self.assertEqual(rec_b["ref"], rb)
            with installation_lock(sb.install), self.assertRaises(LocalError):
                reserve(sb, rec_b, 1)
            with installation_lock(sa.install):
                self.assertIsNone(run_once(ca, sa, never_execute))
            self.assertEqual(read(sa.reservations, ref + ".released"), {"reason": "stopped"})
            self.assertFalse((sa.work.path / ref).exists())
            self.assertFalse(parked(sa, ref))
            self.assertEqual(list(ea.glob("*.mp4")), [previous])
            print("TIMEOUT_DRAINED_RECONCILED=PASS; CORE_TERMINAL_REQUIRED=PASS", flush=True)

            def execute_b(spec, *, stop_requested):
                calls.append("B")
                work = private_dir(spec.workspace / "engine")
                with (work / "child.log").open("xb") as log:
                    rc = native.run_native([sys.executable, "-I", "-B", "-c",
                        "from pathlib import Path; Path('candidate.mp4').write_bytes(" + repr(PAYLOAD) + ")"],
                        cwd=work, env=dict(os.environ), log=log, timeout=10,
                        stop_requested=stop_requested)
                require(rc == 0, "B cheap child failed")
                sem = stage_semantics()
                candidate = {"sha256": hashlib.sha256(PAYLOAD).hexdigest(),
                    "size_bytes": len(PAYLOAD), "engine_version": sem["engine_version"],
                    "engine_revision": sem["engine_revision"]}
                manifest = {"schema": 2, "job_id": spec.job_id, "task_id": spec.task_id,
                    "attempt_id": spec.attempt_id, "generation": spec.generation,
                    "recipe_revision_id": spec.recipe_revision_id, "snapshot_sha256": spec.snapshot_sha256,
                    "stage_semantics": sem, "candidate": candidate}
                private_bytes(work / "candidate-manifest.json", canonical_json(manifest).encode())
                return type("Candidate", (), candidate)()

            sb = State(install, b)
            with installation_lock(sb.install):
                final = run_once(cb, sb, execute_b)
            self.assertEqual(final.read_bytes(), PAYLOAD)
            self.assertEqual(calls, ["A", "B"])
            self.assertTrue((sb.reservations.path / (rb["id"] + ".released")).exists())
            print("B_PROGRESS_AFTER_A_RECONCILIATION=PASS", flush=True)

            # Actual timeout, actual native cleanup, deliberately unconfirmed
            # drain proof. The resulting typed uncertain outcome must block.
            ru = assign(a, ia, self.cookie_a, self.context_a, "work004-uncertain")
            uid = ru["id"]
            with installation_lock(sa.install), self.assertRaises(engine.EngineStopUnconfirmed):
                run_once(ca, sa, timeout_execute("A-uncertain", uncertain=True))
            self.assertFalse((sa.attempts.path / (uid + ".stopped")).exists())
            self.core.jobs.cancel(self.owner_a, ru["job_id"], ru["generation"], uid)
            rb2 = assign(b, ib, self.cookie_b, self.context_b, "work004-b-blocked")
            rec_b2 = sb.attempt(cb.discover()[0])
            self.assertEqual(rec_b2["ref"], rb2)
            sa = State(install, a)
            with installation_lock(sa.install):
                with self.assertRaises(LocalError):
                    run_once(ca, sa, never_execute)
                with self.assertRaises(LocalError):
                    retire_local(sa, uid, consent=True)
                with self.assertRaises(LocalError):
                    reserve(sb, rec_b2, 1)
            self.assertFalse((sa.reservations.path / (uid + ".released")).exists())
            self.assertTrue((sa.work.path / uid).is_dir())
            self.assertFalse(parked(sa, uid))
            self.assertFalse((sa.work.path / uid / "engine" / "late-write").exists())
            self.assertEqual(calls, ["A", "B", "A-uncertain"])
            self.assertEqual(previous.read_bytes(), b"existing unrelated export")
            self.assertEqual(final.read_bytes(), PAYLOAD)
            self.assertEqual(list(ea.glob("*.mp4")), [previous])
            self.assertEqual(list(eb.glob("*.mp4")), [final])
            self.assertTrue(all(hashlib.sha256(p.read_bytes()).hexdigest() == h for p, h in original_hashes.items()))
            with closing(sqlite3.connect(self.config.sqlite_path)) as db, db:
                for query, count in (("SELECT count(*) FROM companion_deliveries WHERE receipt IS NOT NULL", 1),
                                     ("SELECT count(*) FROM media_locations", 0),
                                     ("SELECT count(*) FROM artifact_publications", 0)):
                    self.assertEqual(db.execute(query).fetchone(), (count,))
            print("UNCERTAIN_DRAIN_BLOCKS=PASS; PROOF_FAILURE_INJECTED=1; ORIGINALS_AND_OUTPUTS_UNCHANGED=PASS; "
                  "CHEAP_TIMEOUTS=2; CHEAP_SUCCESS=1; RECEIPTS=1; AV_RENDERS=0; REEXECUTIONS=0", flush=True)

    result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([Gate("runTest")]))
    if not result.wasSuccessful():
        raise SystemExit(1)


if __name__ == "__main__":
    gate()
