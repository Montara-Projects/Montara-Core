"""Exact frame contract oracle (not a renderer/capability advertisement)."""
from fractions import Fraction


def plan_frames(shots, source_frames, master_samples, sample_rate):
    """Return exact source ranges and timeline, rejecting lossy or ambiguous input."""
    if type(sample_rate) is not int or sample_rate <= 0 or type(master_samples) is not int:
        raise ValueError("invalid PCM coverage")
    elapsed = 0
    result = []
    if not isinstance(shots, list) or not 1 <= len(shots) <= 1000:
        raise ValueError("invalid shots")
    for shot in shots:
        if set(shot) != {"representation_id", "song_start_frame", "source_start_frame", "frame_count"}:
            raise ValueError("invalid frame shot")
        song, source, count = (shot[k] for k in ("song_start_frame", "source_start_frame", "frame_count"))
        rid = shot["representation_id"]
        if (any(type(x) is not int for x in (song, source, count))
                or song != elapsed or source < 0 or count <= 0
                or rid not in source_frames or source + count > source_frames[rid]):
            raise ValueError("noncontiguous timeline or insufficient source")
        result.append((rid, source, source + count, song))
        elapsed += count
    required = (elapsed * sample_rate + 29) // 30
    if master_samples < required:
        raise ValueError("insufficient PCM samples")
    return result, elapsed, required


def source_window(start, end):
    """Exact decoded-frame oracle for CFR30 PTS0; no decimal time seek."""
    if type(start) is not int or type(end) is not int or not 0 <= start < end:
        raise ValueError("invalid frame window")
    return f"trim=start_frame={start}:end_frame={end},setpts=PTS-STARTPTS"


def _microseconds(value, *, ceil=False):
    """FFmpeg time arguments are decimal microseconds, not rounded milliseconds."""
    scaled = value * 1000000
    count = -(-scaled.numerator // scaled.denominator) if ceil else scaled.numerator // scaled.denominator
    return count, f"{count // 1000000}.{count % 1000000:06d}"


def exact_seek_arguments(pts, timebase, start, count):
    """Prototype, using observed decoded PTS of a verified flat CFR30 source.

    Caller must bind pts/timebase to the actual SHA-verified source, not a proxy
    or browser assertion. Frame count remains authoritative in the renderer.
    """
    if (type(start) is not int or type(count) is not int or count <= 0
            or start < 0 or start + count > len(pts) or not pts
            or type(timebase) is not Fraction or timebase <= 0 or pts[0] != 0
            or any(type(p) is not int for p in pts)):
        raise ValueError("invalid verified frame window")
    previous = None
    for index, timestamp in enumerate(pts):
        time = timestamp * timebase
        if ((previous is not None and time <= previous)
                or abs(time - Fraction(index, 30)) > min(timebase/2, Fraction(1,120))):
            raise ValueError("noncontiguous CFR30 source")
        previous = time
    seek_us, seek = _microseconds(pts[start] * timebase)
    # End at the first unselected frame (or one cadence tick after final PTS).
    # Round this duration upward so a fractional tick is never clipped early;
    # -frames:v and frame verification bound the actual output.
    end = pts[start+count]*timebase if start+count < len(pts) else pts[-1]*timebase+Fraction(1,30)
    _, duration = _microseconds(end-Fraction(seek_us,1000000), ceil=True)
    return seek, duration
