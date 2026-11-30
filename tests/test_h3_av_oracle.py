"""Focalized tests with explicit non-MP4 bytes; no encoder calls."""
from dataclasses import replace
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from montara_core.domain.execution import (
    EngineCandidate, ExecutionSpec, InputFile, OutputProfile, Shot,
    ENGINE_REVISION, ENGINE_VERSION, snapshot_digest, spec_document, stage_semantics,
)
import h3_av_oracle as av


class OracleTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        rows, inputs = [], []
        for ident, name in (("a", "camera-a.mp4"), ("b", "camera-b.mp4"), ("m", "master.wav")):
            p = root / name
            p.write_bytes(name.encode())
            digest = hashlib.sha256(p.read_bytes()).hexdigest()
            inputs.append(InputFile(ident, p, digest, p.stat().st_size))
            rows.append({"path": name, "sha256": digest, "bytes": p.stat().st_size})
        spec = ExecutionSpec("j", "t", "a1", 1, "r", tuple(inputs), "m",
                             (Shot("a", 0, 2000), Shot("b", 2000, 4000), Shot("a", 4000, 6000)),
                             OutputProfile(), root)
        self.spec = replace(spec, snapshot_sha256=snapshot_digest(spec_document(spec)))
        self.media = SimpleNamespace(h3_manifest={"files": rows})
        engine = root / "engine"
        engine.mkdir()
        output = engine / "candidate.mp4"
        output.write_bytes(b"NOT MP4")
        self.candidate = EngineCandidate(output, hashlib.sha256(output.read_bytes()).hexdigest(),
                                         output.stat().st_size, ENGINE_VERSION, ENGINE_REVISION)
        self.manifest = engine / "candidate-manifest.json"
        self.data = {"schema": 2, "job_id": "j", "task_id": "t", "attempt_id": "a1",
                     "generation": 1, "recipe_revision_id": "r",
                     "snapshot_sha256": self.spec.snapshot_sha256, "stage_semantics": stage_semantics(),
                     "candidate": {"sha256": self.candidate.sha256, "size_bytes": self.candidate.size_bytes,
                                   "engine_version": ENGINE_VERSION, "engine_revision": ENGINE_REVISION}}
        self.manifest.write_text(json.dumps(self.data))

    def test_fixture_exact_recipe_and_bytes(self):
        av._fixture_spec(self.media, self.spec)
        for changed in (replace(self.spec, snapshot_sha256="wrong"),
                        replace(self.spec, inputs=(self.spec.inputs[0],)*3)):
            with self.assertRaises(ValueError):
                av._fixture_spec(self.media, changed)
        changed = replace(self.spec, shots=(Shot("a", 0, 6000),))
        changed = replace(changed, snapshot_sha256=snapshot_digest(spec_document(changed)))
        with self.assertRaisesRegex(ValueError, "recipe"):
            av._fixture_spec(self.media, changed)

    def test_manifest_binds_identity_and_pin(self):
        self.assertEqual(av._manifest(self.spec, self.candidate), self.data)
        for key, bad in (("generation", 2), ("snapshot_sha256", "bad"), ("stage_semantics", {})):
            with self.subTest(key=key):
                self.manifest.write_text(json.dumps({**self.data, key: bad}))
                with self.assertRaises(ValueError):
                    av._manifest(self.spec, self.candidate)
        self.manifest.write_text(json.dumps(self.data))
        with self.assertRaises(ValueError):
            av._manifest(self.spec, replace(self.candidate, path=self.spec.workspace / "foreign.mp4"))

    def test_measure_calls_adapter_once_and_restores(self):
        path = self.spec.workspace / "engine/work/edit.zuckervid/artifacts"
        path.mkdir(parents=True)
        (path / "export_manifest.json").write_text(json.dumps({"performance": {
            "wall_sec": 1.0, "total_wall_sec": 2.0, "phases": {"concat": .1},
            "segment_workers": 2, "stream_copy_count": 0}}))
        calls = []
        def execute(spec):
            calls.append(spec)
            av.h2._verify_staged_input(spec.inputs[0])
            av.h2._check_master(None, 6000)
            av.h2._check_camera(None, 6000)
            return self.candidate
        with patch.object(av.h2, "_check_master"), patch.object(av.h2, "_check_camera"):
            original = av.h2._verify_staged_input
            candidate, metrics = av.execute_measured(SimpleNamespace(execute=execute), self.spec)
            self.assertIs(av.h2._verify_staged_input, original)
        self.assertEqual(calls, [self.spec])
        self.assertEqual(candidate, self.candidate)
        self.assertEqual(metrics["staged_verify_calls"], 1)
        self.assertEqual(metrics["media_preflight_calls"], 2)
        self.assertEqual(metrics["segment_render_wall_sec"], 1.0)

    def test_measure_restores_after_failure_without_retry(self):
        original = av.h2._verify_staged_input
        calls = []
        def fail(spec):
            calls.append(spec)
            raise RuntimeError("test")
        with self.assertRaises(RuntimeError):
            av.execute_measured(SimpleNamespace(execute=fail), self.spec)
        self.assertEqual(calls, [self.spec])
        self.assertIs(av.h2._verify_staged_input, original)
