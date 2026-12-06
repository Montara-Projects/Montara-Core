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
