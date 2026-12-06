"""Explicit experimental adaptation of the exact pinned ExportStage.

Only loaded inside the private supervised schema2 renderer process. The
upstream checkout and legacy renderer are never changed. No replacement DSP,
encoder, color pipeline or renderer. Fail closed if a donor precondition moves.
"""
from fractions import Fraction
import hashlib
import importlib
from pathlib import Path
import subprocess
import sys
import types

ADAPTATION = "frame-adapter-v1"
EXPORT_BLOB = "dfa5b85092a2dd1ab63279898a7eb17a09b9389f"
RUNNER_BLOB = "645f6e332b339e77de1f9bcdcbf4cb11eeb2f331"


def blob_bytes(root, path, expected):
    oid = subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD:"+path],
                                  text=True,timeout=15).strip()
    if oid != expected:
        raise ValueError("Frame adapter donor mismatch")
    data = subprocess.check_output(["git","-C",str(root),"cat-file","blob",oid],timeout=15)
    if hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest() != expected:
        raise ValueError("Frame adapter blob mismatch")
    return data


def replace_once(source, before, after):
    if source.count(before) != 1:
        raise ValueError("Frame adapter donor shape mismatch")
    return source.replace(before,after)


def _microseconds(value, *, ceil=False):
    scaled = value * 1000000
    count = -(-scaled.numerator // scaled.denominator) if ceil else scaled.numerator // scaled.denominator
    return count, f"{count // 1000000}.{count % 1000000:06d}"


def seek_from_verified_pts(pts, timebase, start, count):
    """Same floor/ceil rule as #90; caller validates decoded PTS once per source."""
    if start < 0 or count <= 0 or start+count > len(pts):
        raise ValueError("Frame source coverage")
    seek_us, seek = _microseconds(pts[start]*timebase)
    end = pts[start+count]*timebase if start+count < len(pts) else pts[-1]*timebase+Fraction(1,30)
    _, duration = _microseconds(end-Fraction(seek_us,1000000),ceil=True)
    return seek,duration


def exact_concat_lines(paths, segments, quote, total_frames):
    """Concat offsets are cumulative frame boundaries, not container ms."""
    if len(paths) != len(segments) or not paths:
        raise ValueError("Frame concat changed segment layout")
    elapsed = previous_us = 0
    lines = []
    for path, segment in zip(paths,segments):
        count=segment["frame_count"]
        if type(count) is not int or count <= 0:
            raise ValueError("Invalid concat frame count")
        elapsed += count
        boundary_us,_=_microseconds(Fraction(elapsed,30))
        _, duration=_microseconds(Fraction(boundary_us-previous_us,1000000))
        previous_us=boundary_us
        lines.append(quote(path)+f"duration {duration}\n")
    if elapsed != total_frames:
        raise ValueError("Concat changed frame count")
    return "".join(lines)


def verify_output_frame_pts(frames, timebase, expected_count, *, observe=lambda:None):
    """Output timebase must represent every 30fps presentation timestamp."""
    if len(frames) != expected_count or timebase <= 0:
        raise ValueError("Frame output count or timebase mismatch")
    for index, frame in enumerate(frames):
        if index % 1024 == 0:
            observe()
        if Fraction(frame["best_effort_timestamp"])*timebase != Fraction(index,30):
            raise ValueError("Output presentation timestamps are not frame exact")


def derive_runner(renderer_root):
    text = blob_bytes(renderer_root,"companion/local_video.py",RUNNER_BLOB).decode("utf-8")
    return replace_once(text,
        "    from core.stages.export import ExportStage, _spherical_sources_to_prepare, _spherical_export_proxy_target",
        "    from montara_core.adapters.frame_export import install_frame_export\n"
        "    install_frame_export(body)\n"
        "    from core.stages.export import ExportStage, _spherical_sources_to_prepare, _spherical_export_proxy_target")


def install_frame_export(body):
    """Install a source-derived module in this child only, before first import."""
    cfg = body["frame_adaptation"]
    if cfg["id"] != ADAPTATION or body["branding"] != "none":
        raise ValueError("Unsupported frame adaptation")
    expected = {}
    for entry in cfg["windows"]:
        key = (entry["path"],entry["song"],entry["source"],entry["count"])
        if key in expected:
            raise ValueError("Duplicate frame window")
        expected[key]=(entry["seek"],entry["duration"])
    samples=cfg["total_frames"]*1600
    if type(samples) is not int or samples <= 0:
        raise ValueError("Invalid frame mux sample count")

    def frame_seek(path, segment):
        # Donor normalizes its legacy seconds to six decimals. Only recover
        # exact indices when they correspond to the admitted integer window.
        coords=[]
        for field in ("master_start_sec","clip_start_sec"):
            value=float(segment[field])*30
            frame=round(value)
            if abs(value-frame)>0.00004:
                raise ValueError("Renderer changed frame clock")
            coords.append(frame)
        count=segment["frame_count"]
        if type(count) is not int or abs(float(segment["duration_sec"])*30-count)>0.00004:
            raise ValueError("Renderer changed frame duration")
        key=(str(Path(path)),*coords,count)
        if key not in expected:
            raise ValueError("Renderer requested unapproved frame window")
        return expected[key]

    def frame_filters(audio_start, duration, content_start, content_end, audio_delay):
        if (audio_start != 0 or audio_delay != 0 or content_start != 0
                or content_end is None or abs(duration-cfg["total_frames"]/30)>1/30
                or abs(content_end-cfg["total_frames"]/30)>1/30):
            raise ValueError("Renderer changed master timeline")
        # Same 1.5s Stage fades, at exact sample positions. Physical input
        # coverage already checked. apad remains presentation policy, never
        # permission to invent missing content.
        fade=72000
        return [f"atrim=end_sample={samples}","asetpts=PTS-STARTPTS","apad",
                f"atrim=end_sample={samples}","asetpts=PTS-STARTPTS",
                f"afade=t=in:ss=0:ns={fade}",
                f"afade=t=out:ss={max(0,samples-fade)}:ns={fade}"]

    root=Path(cfg["engine_root"])
    source=blob_bytes(root,"core/stages/export.py",EXPORT_BLOB).decode("utf-8")
    source=replace_once(source,"EXPORT_SEGMENT_RECIPE_VERSION = 25",
                        "EXPORT_SEGMENT_RECIPE_VERSION = '25+frame-adapter-v1'")
    source=replace_once(source,'    duration = max(0.1, float(segment["duration_sec"]))\n    frame_count = _segment_frame_count(segment)',
                        '    frame_count = _segment_frame_count(segment)\n    duration = frame_count / TARGET_EXPORT_FPS')
    source=replace_once(source,'    segment_duration = max(0.1, float(segment["duration_sec"]))',
                        '    segment_duration = _segment_frame_count(segment) / TARGET_EXPORT_FPS')
    source=replace_once(source,'        f"{float(segment[\'clip_start_sec\']):.3f}",\n        "-t",\n        f"{duration * float(segment.get(\'playback_speed\', 1.0)):.3f}",',
                        '        _frame_seek(clip_path, segment)[0],\n        "-t",\n        _frame_seek(clip_path, segment)[1],')
    # The donor stream-copy trim is millisecond based and cannot prove an
    # arbitrary non-keyframe start. Retain the normal original encode path.
    source=replace_once(source,'    if platform != "youtube" or intro_fade or outro_fade or color_profile:\n        return False',
                        '    return False  # frame-adapter-v1: original encode only\n'
                        '    if platform != "youtube" or intro_fade or outro_fade or color_profile:\n        return False')
    source=replace_once(source,'    if force_proxy:\n        proxy_path = source.get("proxy_path")',
                        '    if force_proxy:\n        raise FFmpegError("Frame adapter does not authorize proxy substitution")\n'
                        '        proxy_path = source.get("proxy_path")')
    before='''    filters = []
    if content_start is not None and content_end is not None:
        selected_duration = max(0.0, content_end - content_start)
        filters.extend([f"atrim=duration={selected_duration:.3f}", "asetpts=PTS-STARTPTS"])
    if audio_delay > 0:
        delay_ms = int(round(audio_delay * 1000))
        filters.append(f"adelay={delay_ms}:all=1")
    filters.extend(["apad", f"atrim=0:{duration:.3f}", "asetpts=PTS-STARTPTS"])
    if content_start is not None:
        filters.append(f"afade=t=in:st={content_start:.3f}:d={CONTENT_FADE_DURATION:.3f}")
    if content_end is not None:
        filters.append(f"afade=t=out:st={max(0.0, content_end - CONTENT_FADE_DURATION):.3f}:d={CONTENT_FADE_DURATION:.3f}")'''
    source=replace_once(source,before,
        "    filters = _frame_filters(audio_start, duration, content_start, content_end, audio_delay)")
    # No rounded -t to truncate either stream; exact video frames + sample trim
    # are authoritative. MP4 movie timescale represents both 30fps and 48kHz.
    source=replace_once(source,'        "-b:a",\n        "192k",\n        "-t",\n        f"{duration:.3f}",\n        "-movflags",',
                        '        "-b:a",\n        "192k",\n        "-movie_timescale",\n        "48000",\n        "-movflags",')
    # MP4 segment container durations may be rounded to milliseconds even
    # when each segment's decoded frames are correct. Accumulated concat
    # offsets must instead come from integer frame boundaries.
    source=replace_once(source,
        '        concat_path.write_text("".join(_concat_file_line(path) for path in segment_paths), encoding="utf-8")',
        '        concat_path.write_text(_frame_concat(segment_paths, render_segments, _concat_file_line, _frame_total), encoding="utf-8")')
    name="core.stages.export"
    importlib.import_module("core.stages")
    if name in sys.modules:
        raise ValueError("Frame adaptation must precede donor import")
    module=types.ModuleType(name)
    module.__file__=str(root/"core/stages/export.py")
    module.__package__="core.stages"
    module.__dict__.update(_frame_seek=frame_seek,_frame_filters=frame_filters,
                           _frame_concat=exact_concat_lines,_frame_total=cfg["total_frames"])
    sys.modules[name]=module
    try:
        exec(compile(source,module.__file__,"exec"),module.__dict__)
        setattr(sys.modules["core.stages"],"export",module)
    except BaseException:
        sys.modules.pop(name,None)
        raise
