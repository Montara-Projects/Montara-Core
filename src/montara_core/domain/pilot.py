"""Conservative engineering-pilot limits, not general product capabilities."""
from dataclasses import dataclass
from pathlib import Path

from montara_core.domain.projects import InvalidValue
from montara_core.domain.execution import shot_schema, FrameShot, OutputProfile, stage_semantics
from montara_core.domain.mix import SONG_MAX_SECONDS, SONG_MAX_MIX_BYTES

FIXTURES = {"camera-a.mp4": "video", "camera-b.mp4": "video", "master.wav": "audio"}
# Immutable H2.10 synthetic bank, verified in BRAIN #32 / 7230075212.
# No caller-supplied manifests, no generation or decoding in the HTTP path.
FIXTURE_PINS = (
    ("camera-a.mp4", "f290175c1fb7f2587baf6e535b0f6adde0ad78b2d31ec250ae027a0590abfbc7", 63410),
    ("camera-b.mp4", "2817a6ab4b4833f40a5eb9534a90c2c173d3affe408045594f54daa09d87674d", 63194),
    ("master.wav", "8ae3abdb2fef54830f15e0177af8daa92cfb8481564fc9822a9acee950eaf33e", 576078),
)
MAX_PROJECTS = 4
MAX_JOBS = 8
MAX_RECIPES = 8
MAX_FILE_BYTES = 256 * 1024 * 1024
MAX_INPUT_BYTES = 512 * 1024 * 1024
MAX_DURATION_MS = 60_000
MIN_FREE_BYTES = 2 * 1024**3


@dataclass(frozen=True)
class PilotSettings:
    issuer: str
    allowed_subjects: tuple[str, ...]
    renderer_root: Path
    engine_root: Path
    render_timeout_sec: int = 180
    fixture_bank_root: Path | None = None


def validate_pilot_recipe(shots, *, full_song=False):
    if full_song:
        if (shot_schema(shots)!=2 or not 1<=len(shots)<=1000 or
                len({s.representation_id for s in shots})>2 or
                sum(s.frame_count for s in shots)>SONG_MAX_SECONDS*30):
            raise InvalidValue("full-song recipe exceeds profile")
        return
    if shot_schema(shots) == 2:
        if (len(shots) > 30 or any(s.source_start_frame + s.frame_count > MAX_DURATION_MS * 30 // 1000 for s in shots)
                or sum(s.frame_count for s in shots) > MAX_DURATION_MS * 30 // 1000):
            raise InvalidValue("frame recipe exceeds engineering limit")
        return
    if (len(shots) > 30 or any(s.end_ms > MAX_DURATION_MS for s in shots)
            or sum(s.end_ms - s.start_ms for s in shots) > MAX_DURATION_MS):
        raise InvalidValue("pilot recipe exceeds engineering limit")


def validate_pilot_snapshot(document, *, song_budget=None):
    shots = document["shots"]
    if document.get("schema") == 2:
        from montara_core.domain.media import validate_frame_recipe
        if type(document["schema"]) is not int or document["stage_semantics"] != stage_semantics(2):
            raise InvalidValue("invalid frame snapshot semantics")
        frame_shots = tuple(FrameShot(**s) for s in shots)
        validate_frame_recipe(document["master_representation_id"], frame_shots, OutputProfile(**document["profile"]))
        validate_pilot_recipe(frame_shots,full_song=song_budget is not None)
        exceeds_time = False
    elif document.get("schema", 1) == 1:
        exceeds_time = (len(shots) > 30 or any(s["end_ms"] > MAX_DURATION_MS for s in shots)
            or sum(s["end_ms"] - s["start_ms"] for s in shots) > MAX_DURATION_MS)
    else:
        raise InvalidValue("unsupported snapshot schema")
    if song_budget is not None:
        if document.get("schema")!=2 or type(song_budget) is not int or song_budget<=0:
            raise InvalidValue("invalid full-song snapshot policy")
        master=document["master_representation_id"]
        inputs=document["inputs"]
        if (not 2<=len(inputs)<=3 or
                [i["representation_id"] for i in inputs]!=sorted({master,*(s.representation_id for s in frame_shots)}) or
                any(type(i["size_bytes"]) is not int or not 0<i["size_bytes"]<=(SONG_MAX_MIX_BYTES if i["representation_id"]==master else song_budget) for i in inputs) or
                sum(i["size_bytes"] for i in inputs if i["representation_id"]!=master)>song_budget):
            raise InvalidValue("full-song snapshot exceeds profile")
        return
    if (exceeds_time or len(document["inputs"]) > 3
            or any(i["size_bytes"] > MAX_FILE_BYTES for i in document["inputs"])
            or sum(i["size_bytes"] for i in document["inputs"]) > MAX_INPUT_BYTES):
        raise InvalidValue("pilot snapshot exceeds engineering limit")
