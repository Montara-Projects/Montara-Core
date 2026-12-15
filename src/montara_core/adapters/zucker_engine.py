"""H2 private export adapter. Core retains authorization, fencing and publication."""
from __future__ import annotations

from contextvars import ContextVar
from fractions import Fraction
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import shutil
import signal
import subprocess
import sys
import tempfile
import wave
from montara_core.adapters.native_engine_process import (
    NativeStopped, NativeStopUnconfirmed, NativeTimeoutDrained,
    check_stop, native_env, plain_path, run_native,
)
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from montara_core.domain.execution import ExecutionSpec, EngineCandidate

from montara_core.domain.execution import (
    ENGINE_REVISION, ENGINE_VERSION, RENDERER_REVISION, STAGE_SEMANTICS,
    stage_semantics as _stage_semantics, snapshot_digest, spec_document, shot_schema,
)

class EngineExecutionError(RuntimeError):
    """The attempt did not yield a usable private candidate."""


class EnginePathBudgetError(EngineExecutionError):
    """The local Windows path budget was exceeded before rendering."""


class EngineStopped(EngineExecutionError):
    """Owned audiovisual processes are confirmed stopped."""


class EngineTimeoutDrained(EngineStopped):
    """Renderer deadline expired; owned processes confirmed stopped."""


class EngineFailedDrained(EngineStopped):
    """Supervised renderer returned nonzero with its owned tree drained."""

    def __init__(self, returncode: int):
        self.returncode = returncode
        super().__init__(f"Engine failed (exit {returncode}); renderer drained")


class EngineStopUnconfirmed(EngineExecutionError):
    """Do not release workspace/reservation until termination is established."""


# Windows admission policy, not an NTFS limit or a proof for arbitrary profiles.
# 240 visible UTF-16 units + NUL leaves margin below classic MAX_PATH (260)
# and the classic directory creation limit (248). Each component also fits
# within 255 units. No reliance on LongPathsEnabled or extended-path aliases.
_WINDOWS_PATH_BUDGET = 240

# Exact pinned planar stage profile: local_video.py creates a fixed project
# name, export.py adds the 25-character run ID, atomic_write_json adds 14
# characters, and the per-export segment folder contains concat sidecars.
# Longest known suffix including separator: 133 (1000 shots, 4-digit index).
# Revisit whenever the renderer, engine or accepted profile changes.
_EXPORT_STEM = "Montara original quality-youtube-20000101-000000-000000000"
_EXPORT_DIR = "engine/work/edit.zuckervid/exports/"
_STAGE_WORKSPACE_PATHS = (
    _EXPORT_DIR + _EXPORT_STEM + ".recipe.json",
    _EXPORT_DIR + "." + _EXPORT_STEM + ".recipe.json.aaaaaaaa.tmp",
    _EXPORT_DIR + "." + _EXPORT_STEM + ".partial.mp4",
    _EXPORT_DIR + "." + _EXPORT_STEM + "-segments/segment-1000-concat.mp4.json",
    _EXPORT_DIR + "." + _EXPORT_STEM + "-segments/segment-1000.sendcmd.txt",
    _EXPORT_DIR + "." + _EXPORT_STEM + "-segments/joined-video-cfr.mp4",
    "engine/work/edit.zuckervid/artifacts/.export_link_audit.json.aaaaaaaa.tmp",
    "engine/work/state/Cache/segments/" + "a" * 24 + ".mp4.json.tmp",
    "engine/work/state/Cache/color/" + "a" * 64 + ".json",
    "engine/work/state/Cache/temporary/4294967295/tmpaaaaaaaa",
    "engine/.progress.json.aaaaaaaa.tmp",
    "engine/candidate-manifest.json",
    "engine/runner/brand/montara-watermark.png",
    "engine/home/Local",
    "engine/tmp/tmpaaaaaaaa",
    "00000000-0000-4000-8000-000000000000.mp4",
)


def _check_windows_path_budget(path):
    value = PureWindowsPath(path)
    # This is a lexical admission check for local canonical drive paths.
    # Ownership, reparse, identity, volume and existence remain caller checks.
    if not value.is_absolute() or value.drive.startswith("\\\\") or ".." in value.parts:
        raise EnginePathBudgetError("Engine requires a local absolute Windows path")
    length = len(str(value).encode("utf-16-le", errors="surrogatepass")) // 2
    if length > _WINDOWS_PATH_BUDGET:
        raise EnginePathBudgetError(
            f"Engine Windows path budget exceeded ({length}>{_WINDOWS_PATH_BUDGET} UTF-16 units)")


def check_windows_path_budget(path: Path) -> None:
    """Check a concrete local path on Windows, without touching the filesystem."""
    if sys.platform == "win32":
        _check_windows_path_budget(path)


def _check_workspace_path_budget(workspace):
    root = PureWindowsPath(workspace)
    _check_windows_path_budget(root)
    for relative in _STAGE_WORKSPACE_PATHS:
        _check_windows_path_budget(root / relative)


def check_workspace_path_budget(workspace: Path) -> None:
    """Admit a proposed Windows workspace before staging, for the pinned profile."""
    if sys.platform == "win32":
        _check_workspace_path_budget(workspace)


# Optional local lifecycle observer. Scoped to one synchronous execute, not
# global authorization, not a change to the portable ExecutionSpec.
_stop_scope = ContextVar("engine_stop_scope", default=None)


def _observe_stop():
    scope = _stop_scope.get()
    if scope is not None:
        check_stop(scope[0])


def _run_renderer_supervised(argv, *, cwd, env, log, timeout, stop_requested=None):
    """Translate only confirmed supervised renderer outcomes."""
    try:
        code = run_native(argv, cwd=cwd, env=env, log=log, timeout=timeout,
                          stop_requested=stop_requested)
    except NativeTimeoutDrained as exc:
        raise EngineTimeoutDrained("Engine timeout; renderer drained") from exc
    except subprocess.TimeoutExpired:
        raise EngineExecutionError("Engine timeout") from None
    # Normal run_native return guarantees zero live members of its owned tree.
    # Do not infer this from exceptions, probe status or the legacy Linux wait.
    if code:
        raise EngineFailedDrained(code)
    return code


def _media_capture(argv, *, timeout, text=False, cwd=None, env=None):
    scope = _stop_scope.get()
    if scope is None:
        return subprocess.run(argv, capture_output=True, text=text, timeout=timeout,
                              cwd=cwd, env=env, check=True)
    stop, workspace = scope
    check_stop(stop)
    # Private files avoid pipe deadlock while supervising descendants. No
    # media output is generated here. Keep stdout/stderr separate for probes.
    executable = shutil.which(argv[0])
    if not executable:
        raise EngineExecutionError("Media executable unavailable")
    command = [str(Path(executable).resolve()), *argv[1:]]
    scratch = workspace / "engine"
    with tempfile.TemporaryFile(dir=scratch) as out, tempfile.TemporaryFile(dir=scratch) as err:
        code = run_native(command, cwd=cwd or scratch, env=env or dict(os.environ),
                          log=out, stderr=err, timeout=timeout, stop_requested=stop)
        out.seek(0)
        err.seek(0)
        stdout, stderr = out.read(), err.read()
    check_stop(stop)
    if text:
        stdout, stderr = stdout.decode("utf-8"), stderr.decode("utf-8")
    if code:
        raise subprocess.CalledProcessError(code, command, stdout, stderr)
    return subprocess.CompletedProcess(command, code, stdout, stderr)


def _digest(path):
    with path.open("rb") as stream:
        if _stop_scope.get() is None:
            return hashlib.file_digest(stream, "sha256").hexdigest()
        digest = hashlib.sha256()
        while True:
            _observe_stop()
            block = stream.read(1024 * 1024)
            if not block:
                return digest.hexdigest()
            digest.update(block)


def _checked_checkout(root, expected):
    if not root.is_absolute() or not root.is_dir():
        raise EngineExecutionError("External checkout unavailable")
    try:
        actual = subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", "HEAD"], text=True, timeout=15
        ).strip()
        dirty = subprocess.check_output(
            ["git", "-C", str(root), "status", "--porcelain", "--untracked-files=no"],
            text=True, timeout=15
        ).strip()
    except (OSError, subprocess.SubprocessError) as exc:
        raise EngineExecutionError("Cannot verify external checkout") from exc
    if actual != expected or dirty:
        raise EngineExecutionError("External checkout revision or tracked contents mismatch")


def _plan(spec):
    p = spec.profile
    if (p.width, p.height, p.fps, p.video_codec, p.audio_codec, p.container) != (
        1920, 1080, 30, "h264", "aac", "mp4"
    ):
        raise EngineExecutionError("Unsupported H2 output profile")
    inputs = {item.representation_id: item for item in spec.inputs}
    if len(inputs) != len(spec.inputs) or spec.master_representation_id not in inputs:
        raise EngineExecutionError("Invalid input identities")
    cameras = {}
    segments = []
    elapsed = 0
    schema = shot_schema(spec.shots)
    for shot in spec.shots:
        if (shot.representation_id not in inputs
                or shot.representation_id == spec.master_representation_id):
            raise EngineExecutionError("Unknown camera representation")
        if schema == 2:
            a, count, song = shot.source_start_frame, shot.frame_count, shot.song_start_frame
            if (any(type(x) is not int for x in (a,count,song))
                    or a < 0 or count <= 0 or song != elapsed or a+count > 86400*30):
                raise EngineExecutionError("Invalid exact frame interval")
            b, scale = a+count, 30
        else:
            a, b = shot.start_ms, shot.end_ms
            if (type(a) is not int or type(b) is not int or a < 0 or b <= a
                    or a * 30 % 1000 or b * 30 % 1000):
                raise EngineExecutionError("H2 requires frame-aligned positive intervals")
            scale = 1000
        key = cameras.setdefault(shot.representation_id, len(cameras))
        segments.append({"source": key, "clip_start_sec": a / scale,
                         "duration_sec": (b - a) / scale,
                         "master_start_sec": elapsed / scale,
                         "playback_speed": 1})
        elapsed += b - a
    if (not segments or len(segments) > 1000 or len(cameras) > 200
            or (schema == 2 and elapsed > 21600*30)
            or (schema == 1 and (elapsed > 21_600_000 or any(s.end_ms > 86_400_000 for s in spec.shots)))):
        raise EngineExecutionError("Recipe exceeds initial renderer limits")
    recipe = {"version": 1, "engine": ENGINE_REVISION, "platform": "youtube",
              "sources": [{"key": key} for key in cameras.values()],
              "segments": segments}
    return inputs, cameras, recipe, (Fraction(elapsed*1000,30) if schema == 2 else elapsed)


def _verify_staged_input(item):
    source = item.path
    if (not source.is_absolute() or source.is_symlink() or not source.is_file()
            or (sys.platform in ('win32', 'darwin') and not plain_path(source))
            or source.stat().st_size != item.size_bytes or _digest(source) != item.sha256):
        raise EngineExecutionError("Input identity mismatch")
    return source

def _tool(name):
    if sys.platform == 'linux':
        return name
    path = shutil.which(name)
    if not path or not Path(path).is_absolute():
        raise EngineExecutionError('Native media tool unavailable')
    return str(Path(path).resolve())


def _probe(path, *args, timeout=180):
    result = _media_capture([_tool("ffprobe"), "-v", "error", *args, "-of", "json", str(path)],
                            text=True, timeout=timeout)
    if result.stderr.strip():
        raise EngineExecutionError("Source probe reported decode errors")
    return json.loads(result.stdout)


def _check_master(path, duration_ms):
    """H2 content span requires physical PCM frames, including genuine silence.

    Preserve upstream mux padding for presentation/cadence. This recipe has
    no separate authorized synthetic interval; never use padding to replace
    absent samples inside the requested content span.
    """
    info = _probe(path, "-show_streams", "-show_format")
    streams = info["streams"]
    if (len(streams) != 1 or streams[0]["codec_type"] != "audio"
            or not streams[0]["codec_name"].startswith("pcm_")
            or info["format"]["format_name"] != "wav"):
        raise EngineExecutionError("H2 master requires one PCM WAV audio stream")
    with wave.open(str(path), "rb") as master:
        rate = master.getframerate()
        required = (duration_ms * rate + 999) // 1000
        stride = master.getnchannels() * master.getsampwidth()
        if master.getnframes() < required:
            raise EngineExecutionError("Master does not cover recipe samples")
        remaining = required
        while remaining:
            _observe_stop()
            n = min(remaining, 65536)
            data = master.readframes(n)
            if len(data) != n * stride:
                raise EngineExecutionError("Master PCM is truncated")
            remaining -= n


def _check_camera(path, end_ms, *, exact_end_frame=None, song_timeout=None):
    """H2 flat CFR30: verify decoded PTS coverage, no 150ms allowance."""
    if song_timeout is not None and (type(exact_end_frame) is not int
            or not 1 <= exact_end_frame <= 86400 * 30):
        raise EngineExecutionError("Song source requires exact frames within source endpoint")
    timing = {} if song_timeout is None else {"timeout": song_timeout}
    info = _probe(path, "-show_streams", "-show_format", **timing)
    videos = [s for s in info["streams"] if s["codec_type"] == "video"]
    if len(videos) != 1:
        raise EngineExecutionError("H2 camera requires one video stream")
    stream = videos[0]
    if (stream["codec_name"] != "h264" or stream["avg_frame_rate"] != "30/1"
            or stream["r_frame_rate"] != "30/1"
            or Fraction(stream.get("start_time", "0")) != 0
            or stream["width"] < 320 or stream["height"] < 240
            or not {"mov", "mp4"}.intersection(info["format"]["format_name"].split(","))
            or Fraction(195, 100) <= Fraction(stream["width"], stream["height"]) <= Fraction(205, 100)
            or any(marker in json.dumps(info).lower()
                   for marker in ("equirect", "spherical", "360 video", "insta360"))
            or any(s.get("rotation", 0) or "spherical" in s.get("side_data_type", "").lower()
                   for s in stream.get("side_data_list", []))
            or stream.get("tags", {}).get("rotate", "0") != "0"):
        raise EngineExecutionError("Unsupported H2 camera (flat H264 CFR30 required)")
    if song_timeout is not None and (stream.get("pix_fmt") not in ("yuv420p", "yuvj420p")
            or stream.get("color_transfer") in ("smpte2084", "arib-std-b67")):
        raise EngineExecutionError("Song camera requires compatible SDR 8-bit H264")
    required = end_ms * 30 // 1000 if exact_end_frame is None else exact_end_frame
    timebase = Fraction(stream["time_base"])
    if Fraction(stream["duration_ts"]) * timebase < (Fraction(end_ms, 1000) if exact_end_frame is None else Fraction(required,30)):
        raise EngineExecutionError("Camera does not cover recipe interval")
    # Full-song sources may be recordings much longer than the selected song.
    # Start at the actual beginning (no seek) and request the needed prefix plus
    # decoder margin. The interval is only an IO bound, never a coverage oracle.
    # The unchanged decoded-PTS checks below still prove every required frame.
    interval = () if song_timeout is None else (
        "-read_intervals", f"%+{(required + 29) // 30 + 2}")
    frames = _probe(path, "-select_streams", "v:0", *interval, "-show_frames",
                    "-show_entries", "frame=best_effort_timestamp", **timing)["frames"]
    if len(frames) < required:
        raise EngineExecutionError("Camera decoded frames do not cover recipe interval")
    previous = None
    pts = []
    for index, frame in enumerate(frames[:required if exact_end_frame is None else required+1]):
        if index % 1024 == 0:
            _observe_stop()
        timestamp = Fraction(frame["best_effort_timestamp"]) * timebase
        if ((previous is not None and timestamp <= previous)
                or abs(timestamp - Fraction(index, 30)) > min(timebase / 2, Fraction(1, 120))):
            raise EngineExecutionError("Camera timeline is not contiguous CFR30")
        previous = timestamp
        if exact_end_frame is not None:
            pts.append(int(frame["best_effort_timestamp"]))
    if exact_end_frame is not None:
        if not pts or pts[0] != 0:
            raise EngineExecutionError("Frame source requires normalized PTS0")
        return pts,timebase


def _verify_manifest(root, recipe, sources, master, *, frame_schema=False):
    """Treat inherited omissions/proxy fallback as a failed candidate."""
    project = root / "work" / "edit.zuckervid"
    report = json.loads((project / "artifacts" / "export_manifest.json").read_text())
    effective = Path(report["effective_plan_path"])
    if not effective.resolve().is_relative_to(project.resolve()):
        raise EngineExecutionError("Engine manifest escaped workspace")
    plan = json.loads(effective.read_text())
    actual = plan["segments"]
    if (report.get("optional_omissions") or report["audio_source"] != "master"
            or plan["inputs"]["master"]["path"] != str(master)
            or len(actual) != len(recipe["segments"])):
        raise EngineExecutionError("Engine changed required recipe inputs")
    for wanted, got in zip(recipe["segments"], actual):
        if (got.get("placeholder") or got.get("source_path") != sources[str(wanted["source"])]
                or got.get("clip_path") != sources[str(wanted["source"])]
                or any(abs(float(got.get(key, -1)) - wanted[key]) > 1e-6
                       for key in ("clip_start_sec", "duration_sec", "master_start_sec", "playback_speed"))
                or (frame_schema and got.get("frame_count") != round(wanted["duration_sec"]*30))):
            raise EngineExecutionError("Engine changed required shot")
    stats = report["performance"]["segments"]
    if (len(stats) != len(actual)
            or any(s["rendered_from"] not in (("original",) if frame_schema else ("original","stream_copy")) or s["cached"] for s in stats)
            or any("proxy fallback" in w.lower() for w in report.get("warnings", []))):
        raise EngineExecutionError("Engine used unapproved fallback or cache")


def song_phase_timeout(total_frames):
    """Local watchdog for one heavy phase; independent of the authority lease."""
    if type(total_frames) is not int or not 1 <= total_frames <= 23400:
        raise EngineExecutionError("Song duration outside authorized profile")
    return (4 * total_frames + 29) // 30 + 300


class ZuckerEngineAdapter:
    """Use the pinned renderer on Linux or explicitly preflighted native OS.

    No bundled upstream code; no dependency on V1 runtime or Companion service.
    Paths and interpreter are trusted deployment configuration, not user inputs.
    """
    def __init__(self, renderer_root: Path, engine_root: Path, *, timeout: int = 180, enable_frame_recipes: bool = False):
        self.renderer_root = renderer_root
        self.engine_root = engine_root
        self.timeout = timeout
        self.enable_frame_recipes = enable_frame_recipes is True
        self._native_ready = None

    def _check_runtime_path_budget(self, tools):
        if sys.platform == "win32":
            for path in (sys.executable, *tools,
                         self.renderer_root / "companion" / "local_video.py",
                         self.renderer_root / "companion" / "video_recipe.py",
                         self.renderer_root / "web" / "brand" / "montara-watermark.png",
                         self.engine_root / "core" / "stages" / "export.py",
                         self.engine_root / "core" / "project.py"):
                check_windows_path_budget(path)

    def preflight_native(self):
        """Native QA admission, no media, no export and no product capability claim."""
        self._native_ready = None
        if sys.platform not in ('win32', 'darwin'):
            raise EngineExecutionError('Native preflight requires Windows or macOS')
        try:
            tools = tuple(_tool(name) for name in ('ffmpeg', 'ffprobe'))
            self._check_runtime_path_budget(tools)
            _checked_checkout(self.renderer_root, RENDERER_REVISION)
            _checked_checkout(self.engine_root, ENGINE_REVISION)
            with tempfile.TemporaryDirectory(prefix='montara-native-preflight-') as scratch:
                root = Path(scratch).resolve()
                home, temp = root / 'home', root / 'tmp'
                home.mkdir(); temp.mkdir()
                env = native_env(home, temp)
                log_path = root / 'preflight.log'
                check_windows_path_budget(log_path)
                code = ('import json,sys; sys.path.insert(0,sys.argv[1]); '
                        'from core.ffmpeg import tool_status; from core.stages.export import ExportStage; '
                        'print(json.dumps(tool_status()))')
                with log_path.open('xb') as log:
                    result = run_native([sys.executable, '-I', '-B', '-X', 'utf8', '-c', code,
                                         str(self.engine_root)], cwd=root, env=env, log=log, timeout=60)
                if result:
                    raise EngineExecutionError('Native Engine import or supervision failed')
                actual = json.loads(log_path.read_text(encoding='utf-8').splitlines()[-1])
                if any(Path(actual.get(name + '_path') or '').resolve() != Path(tool)
                       for name, tool in zip(('ffmpeg', 'ffprobe'), tools)):
                    raise EngineExecutionError('Native Engine and adapter media tools differ')
                encoders = subprocess.check_output([tools[0], '-hide_banner', '-encoders'],
                                                   text=True, encoding='utf-8', errors='replace', timeout=20)
                if not all(any(name in line.split() for line in encoders.splitlines()) for name in ('libx264', 'aac')):
                    raise EngineExecutionError('Native H264/AAC encoders unavailable')
                versions = [subprocess.check_output([tool, '-version'], text=True, encoding='utf-8',
                                                     errors='replace', timeout=15).splitlines()[0] for tool in tools]
            self._native_ready = (sys.platform, tools)
            return {'platform': sys.platform, 'engine_revision': ENGINE_REVISION,
                    'renderer_revision': RENDERER_REVISION, 'media_tools': versions,
                    'scope': 'native import/toolchain/process admission; no audiovisual execution'}
        except (OSError, subprocess.SubprocessError, ValueError, KeyError, IndexError) as exc:
            raise EngineExecutionError('Native preflight failed') from exc

    def execute(self, spec: ExecutionSpec, *, stop_requested=None, full_song=False) -> EngineCandidate:
        # The trusted caller selects this only from the sealed song envelope,
        # never from browser data or merely from the duration of a legacy job.
        if type(full_song) is not bool:
            raise EngineExecutionError("Invalid local song profile opt-in")
        # The canonical class is supplied by H2.1; no duplicate domain type.
        from montara_core.domain.execution import EngineCandidate
        token = _stop_scope.set((stop_requested, spec.workspace) if stop_requested is not None else None)
        try:
            _observe_stop()
            # Once verification has finished, return the sealed candidate
            # even if stop arrives at the return boundary. The caller must
            # persist it and revalidate authority before any commit.
            result = self._render(spec, full_song=True) if full_song else self._render(spec)
            return EngineCandidate(**result)
        except NativeStopped as exc:
            raise EngineStopped("Local audiovisual execution stopped") from exc
        except NativeStopUnconfirmed as exc:
            raise EngineStopUnconfirmed("Audiovisual stop not confirmed") from exc
        finally:
            _stop_scope.reset(token)

    def _render(self, spec, *, full_song=False):
        try:
            return self._render_checked(spec, full_song=True) if full_song else self._render_checked(spec)
        except EngineExecutionError:
            raise
        except NativeTimeoutDrained as exc:
            if full_song:
                raise EngineTimeoutDrained("Song media phase timed out; owned process drained") from exc
            raise EngineExecutionError("Engine input, execution or candidate verification failed") from exc
        except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, EOFError, wave.Error) as exc:
            raise EngineExecutionError("Engine input, execution or candidate verification failed") from exc

    def _render_checked(self, spec, *, full_song=False):
        """Execute the canonical staged attempt, without publishing it."""
        native = sys.platform in ('win32', 'darwin')
        if sys.platform != 'linux' and (not native or self._native_ready !=
                (sys.platform, tuple(_tool(name) for name in ('ffmpeg', 'ffprobe')))):
            raise EngineExecutionError('Native execution requires successful preflight on this instance')
        check_workspace_path_budget(spec.workspace)
        schema = shot_schema(spec.shots)
        frame_schema = schema == 2
        if frame_schema and (not self.enable_frame_recipes or _stop_scope.get() is None):
            raise EngineExecutionError("Frame adapter requires explicit opt-in and stop observer")
        inputs, cameras, recipe, duration_ms = _plan(spec)
        if full_song:
            if not frame_schema or len(cameras) > 2:
                raise EngineExecutionError("Song requires the exact flat frame profile")
            phase_timeout = song_phase_timeout(sum(s.frame_count for s in spec.shots))
        else:
            phase_timeout = self.timeout
        for item in inputs.values():
            check_windows_path_budget(item.path)
        if not spec.snapshot_sha256 or snapshot_digest(spec_document(spec)) != spec.snapshot_sha256:
            raise EngineExecutionError("Execution snapshot fingerprint mismatch")
        if native:
            self._check_runtime_path_budget(tuple(_tool(name) for name in ("ffmpeg", "ffprobe")))
        _checked_checkout(self.renderer_root, RENDERER_REVISION)
        _checked_checkout(self.engine_root, ENGINE_REVISION)
        _observe_stop()
        workspace = spec.workspace
        if (not workspace.is_absolute() or workspace.is_symlink()
                or not workspace.is_dir() or workspace.resolve() != workspace
                or (native and not plain_path(workspace))):
            raise EngineExecutionError("Attempt requires a private workspace")
        paths = {item.path for item in inputs.values()}
        if (len(paths) != len(inputs) or set(workspace.iterdir()) != paths
                or any(p.parent != workspace or p.is_symlink() or not p.is_file()
                       or (native and not plain_path(p)) for p in paths)):
            raise EngineExecutionError("Attempt workspace must contain only staged Core inputs")
        # Core provides exclusive workspace; no retry overwrites prior bytes.
        root = workspace / "engine"
        try:
            root.mkdir(mode=0o700)
        except FileExistsError:
            raise EngineExecutionError("Attempt engine workspace already reserved") from None
        layout = root / "runner"
        layout.mkdir(mode=0o700)
        for name in ("local_video.py", "video_recipe.py"):
            shutil.copyfile(self.renderer_root / "companion" / name, layout / name)
        if frame_schema:
            from montara_core.adapters.frame_export import derive_runner
            (layout / "local_video.py").write_text(derive_runner(self.renderer_root),encoding="utf-8")
        if native:
            # The pinned local_video runner only uses sibling engine for import
            # lookup and sibling brand for paths in its private config. Inject
            # the verified checkout in the child; copy just the two assets.
            brand = layout / "brand"
            brand.mkdir()
            for name in ("montara-logo.png", "montara-watermark.png"):
                shutil.copyfile(self.renderer_root / "web" / "brand" / name, brand / name)
        else:
            (layout / "engine").symlink_to(self.engine_root, target_is_directory=True)
            (layout / "brand").symlink_to(self.renderer_root / "web" / "brand", target_is_directory=True)
        # Core already owns one private verified snapshot. The pinned runner
        # reads file_record/ffprobe and passes media as input to ExportStage;
        # all mutable project, cache and output paths belong to engine/.
        # A second full media copy buys no privilege separation in this process.
        for item in inputs.values():
            _verify_staged_input(item)
        sources = {}
        for representation, key in cameras.items():
            item = inputs[representation]
            if item.path.suffix.lower() not in (".mp4", ".mov"):
                raise EngineExecutionError("H2 camera must be MP4 or MOV")
            sources[str(key)] = str(item.path)
        master_input = inputs[spec.master_representation_id]
        if master_input.path.suffix.lower() != ".wav":
            raise EngineExecutionError("H2 master must be PCM WAV")
        master = master_input.path
        adaptation = {}
        if frame_schema:
            from montara_core.adapters.pcm_wav import pcm_master_info
            from montara_core.adapters.frame_export import ADAPTATION, seek_from_verified_pts
            info = pcm_master_info(master,observe=_observe_stop)
            total_frames = sum(s.frame_count for s in spec.shots)
            if info["frames"] < total_frames*1600:
                raise EngineExecutionError("Master does not cover exact frame samples")
            if full_song and (info["frames"] != total_frames * 1600
                    or info["channels"] != 2 or info["codec"] not in ("pcm_s24le", "pcm_f32le")
                    or master.stat().st_size > 320 * 1024**2):
                raise EngineExecutionError("Song requires the complete authorized native PCM master")
            windows=[]
            for representation,key in cameras.items():
                shots=[s for s in spec.shots if s.representation_id == representation]
                required_end=max(s.source_start_frame+s.frame_count for s in shots)
                timing = {"song_timeout": phase_timeout} if full_song else {}
                pts,tb=_check_camera(Path(sources[str(key)]),None,exact_end_frame=required_end,**timing)
                for shot in shots:
                    seek,span=seek_from_verified_pts(pts,tb,shot.source_start_frame,shot.frame_count)
                    windows.append(dict(path=sources[str(key)],song=shot.song_start_frame,
                        source=shot.source_start_frame,count=shot.frame_count,seek=seek,duration=span))
            adaptation={"frame_adaptation":dict(id=ADAPTATION,engine_root=str(self.engine_root),
                                                windows=windows,total_frames=total_frames)}
        else:
            _check_master(master, duration_ms)
            for representation, key in cameras.items():
                required_end = max(s.end_ms for s in spec.shots if s.representation_id == representation)
                _check_camera(Path(sources[str(key)]), required_end)
        output = root / "candidate.mp4"
        home = root / "home"
        home.mkdir(mode=0o700)
        temp = root / "tmp"
        temp.mkdir(mode=0o700)
        manifest = root / "request.json"
        manifest.write_text(json.dumps({"recipe": recipe, "source_files": sources,
            "master": str(master), "work": str(root / "work"),
            "progress": str(root / "progress.json"), "output": str(output),
            "branding": "none", **adaptation}), encoding="utf-8")
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home),
               "XDG_CONFIG_HOME": str(home / ".config"), "XDG_CACHE_HOME": str(home / ".cache"),
               "TMPDIR": str(temp), "PYTHONDONTWRITEBYTECODE": "1",
               "LANG": "C.UTF-8", "OPENBLAS_NUM_THREADS": "1", "OMP_NUM_THREADS": "1"}
        if native:
            env = native_env(home, temp)
        # Refuse probing one toolchain and rendering with another: legacy
        # resolution also searches fixed locations before PATH.
        actual_tools = json.loads(_media_capture(
            [sys.executable, "-I", "-B", "-c",
             "import json,sys; sys.path.insert(0,sys.argv[1]); "
             "from core.ffmpeg import tool_status; print(json.dumps(tool_status()))",
             str(self.engine_root)], cwd=root, env=env, timeout=15).stdout)
        for name in ("ffmpeg", "ffprobe"):
            selected = _tool(name) if native else shutil.which(name, path=env["PATH"])
            if (not selected or not actual_tools.get(name + "_path")
                    or Path(selected).resolve() != Path(actual_tools[name + "_path"]).resolve()):
                raise EngineExecutionError("Engine and adapter media tools differ")
        try:
            with (root / "render.log").open("xb") as log:
                _observe_stop()
                if native:
                    bootstrap = ("import runpy,sys; engine,runner,request=sys.argv[1:]; "
                                 "sys.path[:0]=[engine,str(__import__('pathlib').Path(runner).parent)]; "
                                 "sys.argv=[runner,request]; runpy.run_path(runner,run_name='__main__')")
                    code = _run_renderer_supervised(
                        [sys.executable, '-I', '-B', '-X', 'utf8', '-c', bootstrap,
                         str(self.engine_root), str(layout / 'local_video.py'), str(manifest)],
                        cwd=root, env=env, log=log, timeout=phase_timeout,
                        stop_requested=_stop_scope.get()[0] if _stop_scope.get() else None)
                elif _stop_scope.get() is not None:
                    code = _run_renderer_supervised(
                        [sys.executable, str(layout / "local_video.py"), str(manifest)],
                        cwd=root, env=env, log=log, timeout=phase_timeout,
                        stop_requested=_stop_scope.get()[0])
                else:
                    process = subprocess.Popen([sys.executable, str(layout / "local_video.py"),
                        str(manifest)], cwd=root, env=env, stdout=log, stderr=subprocess.STDOUT,
                        start_new_session=True)
                    try:
                        code = process.wait(timeout=phase_timeout)
                    except subprocess.TimeoutExpired:
                        os.killpg(process.pid, signal.SIGKILL)
                        process.wait()
                        raise EngineExecutionError("Engine timeout")
            if (code or output.is_symlink() or not output.is_file() or not output.stat().st_size
                    or (native and not plain_path(output))):
                raise EngineExecutionError("Engine failed; private diagnostic retained")
            if full_song and output.stat().st_size > 2 * 1024**3:
                raise EngineExecutionError("Song candidate exceeds sealed profile ceiling")
            _observe_stop()
            probe = json.loads(_media_capture(
                [_tool("ffprobe"), "-v", "error", *([] if frame_schema else ["-count_frames"]),
                 "-show_streams", "-show_format", "-of", "json", str(output)],
                timeout=phase_timeout if full_song else 60).stdout)
            video = [s for s in probe["streams"] if s["codec_type"] == "video"]
            audio = [s for s in probe["streams"] if s["codec_type"] == "audio"]
            if (len(video) != 1 or len(audio) != 1 or video[0]["codec_name"] != "h264"
                    or audio[0]["codec_name"] != "aac"
                    or (video[0]["width"], video[0]["height"]) != (1920, 1080)
                    or video[0]["avg_frame_rate"] != "30/1"
                    or (not frame_schema and int(video[0]["nb_read_frames"]) != duration_ms * 30 // 1000)
                    or (frame_schema and (audio[0]["sample_rate"] != "48000"
                        or Fraction(audio[0]["start_time"]) != 0
                        or Fraction(video[0]["start_time"]) != 0
                        or Fraction(video[0]["duration_ts"])*Fraction(video[0]["time_base"]) != Fraction(total_frames,30)
                        or Fraction(audio[0]["duration_ts"])*Fraction(audio[0]["time_base"]) != Fraction(total_frames,30)))
                    or abs(Fraction(audio[0]["duration_ts"]) * Fraction(audio[0]["time_base"])
                           - Fraction(duration_ms, 1000)) > Fraction(1, 30)
                    or abs(float(probe["format"]["duration"]) - duration_ms / 1000) > 1 / 30):
                raise EngineExecutionError("Candidate profile or duration mismatch")
            if frame_schema:
                from montara_core.adapters.frame_export import verify_output_frame_pts
                timing = {"timeout": phase_timeout} if full_song else {}
                frames=_probe(output,"-select_streams","v:0","-show_frames",
                              "-show_entries","frame=best_effort_timestamp",**timing)["frames"]
                verify_output_frame_pts(frames,Fraction(video[0]["time_base"]),total_frames,observe=_observe_stop)
            _verify_manifest(root, recipe, sources, master, frame_schema=frame_schema)
            _media_capture([_tool("ffmpeg"), "-nostdin", "-v", "error", "-xerror", "-i", str(output),
                            "-map", "0:v:0", "-map", "0:a:0", "-f", "null", "-"],
                           timeout=phase_timeout if full_song else 180)
            for item in inputs.values():
                _verify_staged_input(item)
            candidate = {"path": output, "sha256": _digest(output), "size_bytes": output.stat().st_size,
                         "engine_version": ENGINE_VERSION, "engine_revision": ENGINE_REVISION}
            # Record the actual pinned execution semantics beside the private
            # verified candidate. Core owns publication and future snapshot schema.
            # No audiovisual process is live here and all byte checks passed.
            # Seal the candidate for reconciliation, not publication.
            with (root / "candidate-manifest.json").open("x", encoding="utf-8") as stream:
                json.dump({"schema": 2, "recipe_revision_id": spec.recipe_revision_id,
                           "job_id": spec.job_id, "task_id": spec.task_id,
                           "snapshot_sha256": spec.snapshot_sha256,
                           "attempt_id": spec.attempt_id, "generation": spec.generation,
                           "candidate": {k: v for k, v in candidate.items() if k != "path"},
                           "stage_semantics": _stage_semantics(schema)}, stream, sort_keys=True)
            return candidate
        except NativeTimeoutDrained as exc:
            if full_song:
                raise EngineTimeoutDrained("Song media verification timed out; owned process drained") from exc
            raise EngineExecutionError("Engine execution or candidate verification failed") from exc
        except (OSError, subprocess.SubprocessError, ValueError, KeyError) as exc:
            raise EngineExecutionError("Engine execution or candidate verification failed") from exc
