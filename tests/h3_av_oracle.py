"""Serial H3.2 test bridge. Reuse H2 and JM; never publish or upload."""
import array
from contextlib import ExitStack
from dataclasses import asdict
from fractions import Fraction
import importlib.util
import json
from pathlib import Path
try:
    import resource
except ImportError:  # Windows has no resource module
    resource = None
import sys
from time import perf_counter
from unittest.mock import patch

from montara_core.adapters import zucker_engine as h2
from montara_core.domain.execution import (
    ENGINE_REVISION, ENGINE_VERSION, RENDERER_REVISION, EngineCandidate,
    OutputProfile, Shot, snapshot_digest, spec_document, stage_semantics,
)

COLORS = ((1.5, "red"), (2.25, "blue"), (2.8, "blue"), (3.5, "yellow"), (4.5, "green"))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def load_fixture(jm: Path, bank: Path):
    """Generate only the known synthetic inputs, not a montage."""
    jm, bank = jm.resolve(), bank.resolve()
    h2._checked_checkout(jm, RENDERER_REVISION)
    loader = importlib.util.spec_from_file_location("jm_fixture", jm / "tools/core_v2_media_fixture.py")
    media = importlib.util.module_from_spec(loader)
    loader.loader.exec_module(media)
    media.generate(bank)
    media.h3_bank = bank
    media.h3_manifest = media.verify_inputs(bank)
    return media


def _fixture_spec(media, spec):
    require(spec.profile == OutputProfile(), "Unexpected H3 profile")
    require(snapshot_digest(spec_document(spec)) == spec.snapshot_sha256, "Snapshot mismatch")
    rows = {r["path"]: (r["sha256"], r["bytes"]) for r in media.h3_manifest["files"]}
    require(len(spec.inputs) == 3 and len({i.representation_id for i in spec.inputs}) == 3,
            "Expected three distinct fixture inputs")
    ids = []
    for name in ("camera-a.mp4", "camera-b.mp4", "master.wav"):
        matches = [i.representation_id for i in spec.inputs if (i.sha256, i.size_bytes) == rows[name]]
        require(len(matches) == 1, "Fixture identity mismatch")
        ids.append(matches[0])
    a, b, m = ids
    require(spec.master_representation_id == m and spec.shots == (
        Shot(a, 0, 2000), Shot(b, 2000, 4000), Shot(a, 4000, 6000)), "Unexpected H3 recipe")


def _manifest(spec, candidate):
    root = spec.workspace / "engine"
    require(isinstance(candidate, EngineCandidate), "Not an EngineCandidate")
    require(candidate.path == root / "candidate.mp4" and not candidate.path.is_symlink()
            and candidate.path.is_file(), "Candidate outside exact workspace")
    manifest = root / "candidate-manifest.json"
    require(manifest.is_file() and not manifest.is_symlink(), "Missing private manifest")
    data = json.loads(manifest.read_text())
    expected = {"schema": 2, "recipe_revision_id": spec.recipe_revision_id,
                "job_id": spec.job_id, "task_id": spec.task_id,
                "snapshot_sha256": spec.snapshot_sha256, "attempt_id": spec.attempt_id,
                "generation": spec.generation, "stage_semantics": stage_semantics(),
                "candidate": {k: v for k, v in asdict(candidate).items() if k != "path"}}
    require(data == expected, "Candidate manifest mismatch")
    require((candidate.engine_version, candidate.engine_revision) == (ENGINE_VERSION, ENGINE_REVISION),
            "Candidate pin mismatch")
    return data


def execute_measured(adapter, spec):
    """Call adapter exactly once. Scoped timing wrappers delegate unchanged.

    Serial QA only; not thread-safe production telemetry. Segment wall times
    are the pinned Engine's own metrics, not exclusive encoder CPU time.
    """
    timings = {"staged_verify_wall_sec": 0.0, "media_preflight_wall_sec": 0.0}
    counts = {"staged_verify_calls": 0, "media_preflight_calls": 0}

    def wrapper(fn, key, count):
        def measured(*args, **kwargs):
            start = perf_counter()
            counts[count] += 1
            try:
                return fn(*args, **kwargs)
            finally:
                timings[key] += perf_counter() - start
        return measured

    start = perf_counter()
    with ExitStack() as stack:
        for name, key, count in (
            ("_verify_staged_input", "staged_verify_wall_sec", "staged_verify_calls"),
            ("_check_master", "media_preflight_wall_sec", "media_preflight_calls"),
            ("_check_camera", "media_preflight_wall_sec", "media_preflight_calls"),
        ):
            stack.enter_context(patch.object(h2, name, wrapper(getattr(h2, name), key, count)))
        candidate = adapter.execute(spec)
    adapter_wall = perf_counter() - start
    report = json.loads((spec.workspace / "engine/work/edit.zuckervid/artifacts/export_manifest.json").read_text())
    perf = report["performance"]
    metrics = {**timings, **counts, "adapter_wall_sec": adapter_wall,
               "segment_render_wall_sec": perf["wall_sec"],
               "export_total_wall_sec": perf["total_wall_sec"],
               "export_phases_sec": {k: v for k, v in perf["phases"].items() if type(v) in (int, float)},
               "segment_workers": perf["segment_workers"],
               "stream_copy_count": perf["stream_copy_count"],
               "scope": "serial QA gate; RSS high-water, not concurrent aggregate or per-stage peak"}
    if resource is not None:
        divisor = 1024 if sys.platform == "darwin" else 1
        metrics.update(self_maxrss_kib_since_process_start=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / divisor,
                       reaped_child_maxrss_kib_since_process_start=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / divisor,
                       rss_status="MEASURED")
    else:
        metrics.update(self_maxrss_kib_since_process_start=None, reaped_child_maxrss_kib_since_process_start=None,
                       rss_status="NOT MEASURED")
    return candidate, metrics


def verify_candidate(media, spec, candidate):
    """Independent H2 fixture oracle on existing candidate; no encode."""
    _fixture_spec(media, spec)
    _manifest(spec, candidate)
    root = spec.workspace / "engine"
    request = json.loads((root / "request.json").read_text())
    expected = {str(i.path) for i in spec.inputs}
    require(set(request["source_files"].values()) | {request["master"]} == expected
            and not (root / "inputs").exists(), "Duplicate or foreign staged input")
    require(all(i.path.is_file() and not i.path.is_symlink() and
                i.path.stat().st_size == i.size_bytes and media.sha256(i.path) == i.sha256
                for i in spec.inputs), "Staged bytes changed")
    require(media.verify_inputs(media.h3_bank) == media.h3_manifest, "Original fixture changed")
    require(candidate.path.stat().st_size == candidate.size_bytes
            and media.sha256(candidate.path) == candidate.sha256, "Candidate bytes changed")
    _, cameras, recipe, _ = h2._plan(spec)
    by_id = {i.representation_id: i for i in spec.inputs}
    h2._verify_manifest(root, recipe, {str(k): str(by_id[r].path) for r, k in cameras.items()},
                        by_id[spec.master_representation_id].path)
    info = json.loads(media.execute(["ffprobe", "-v", "error", "-count_frames",
                                    "-show_streams", "-show_format", "-of", "json", str(candidate.path)]))
    video = [s for s in info["streams"] if s["codec_type"] == "video"]
    audio = [s for s in info["streams"] if s["codec_type"] == "audio"]
    require(len(video) == len(audio) == 1, "Expected one video and audio stream")
    v, a = video[0], audio[0]
    duration = float(info["format"]["duration"])
    require("mp4" in info["format"]["format_name"].split(",")
            and (v["codec_name"], a["codec_name"], v["width"], v["height"],
                 v["avg_frame_rate"], int(v["nb_read_frames"])) ==
            ("h264", "aac", 1920, 1080, "30/1", 180)
            and abs(Fraction(a["duration_ts"]) * Fraction(a["time_base"]) - 6) <= Fraction(1, 30)
            and abs(duration - 6) <= 1/30, "Candidate audiovisual profile mismatch")
    media.decode(candidate.path)
    frames = []
    for at, color in COLORS:
        actual, rgb = media.frame_color(candidate.path, at)
        require(actual == color, "Wrong fixture camera/time")
        frames.append({"at": at, "color": actual, "rgb": rgb})
    tones = []
    for at in (1, 3, 5):
        raw = media.execute(["ffmpeg", "-v", "error", "-ss", str(at), "-i", str(candidate.path),
                             "-t", "0.25", "-vn", "-ac", "1", "-ar", str(media.RATE), "-f", "s16le", "-"])
        samples = array.array("h", raw)
        if sys.byteorder != "little":
            samples.byteswap()
        require(len(samples) >= media.RATE // 8, "Missing audio checkpoint")
        values = {hz: media.tone_amplitude(samples, hz) for hz in (223, 443, 997)}
        require(values[997] >= 50 and values[997] >= 10 * max(values[223], values[443]),
                "Wrong fixture master")
        tones.append({"at": at, "amplitudes": values})
    require(media.sha256(candidate.path) == candidate.sha256, "Candidate changed during oracle")
    return {"status": "PASS", "scope": "H3 synthetic Stage media only, no publication claim",
            "sha256": candidate.sha256, "size_bytes": candidate.size_bytes, "duration_sec": duration,
            "resolution": "1920x1080", "fps": 30, "frames_decoded": 180,
            "video_codec": "h264", "audio_codec": "aac", "full_decode": "PASS",
            "frames": frames, "tones": tones, "candidate_manifest": "PASS",
            "direct_staged_inputs": "PASS", "fixture_unchanged": True,
            "stage_semantics": stage_semantics()}
