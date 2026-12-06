"""H4.2 private lab donor, not a Core authorization endpoint or an installed capability."""
from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import stat
import subprocess
import sys
import uuid
import wave
from montara_core.adapters.pcm_wav import pcm_master_info

MIXER_PIN = "f15ff91c1b80fc5f157099dcd9451d958d553ae6"
WRAPPER_PIN = "7113fd2801558cc31bf9b2c1bfab360c7faa40ca"
WRAPPER_BLOB = "7875fa71690806bc61bb24aab38de07f8b7d6e0e"
EXTRACT_BLOB = "626565407d9ffd4815ccf19ffb410b4293fca492"
TYPES_BLOB = "3424b7bb3e635c1962e97ec1c8a7b9f97031babc"
PIPELINE_BLOB = "b0b7583f20cd56b9e9dae29dc3f3df8bb0d22102"
PROFILE = "mix-pcm-lab-v1"


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def plan_digest(plan):
    return hashlib.sha256(canonical(plan).encode("utf-8")).hexdigest()


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def uid(value):
    require(isinstance(value, str) and str(uuid.UUID(value)) == value, "invalid identifier")


def integer(value, low, high):
    require(type(value) is int and low <= value <= high, "invalid sample count or offset")


def identity(path, row):
    require(path.is_absolute() and path.resolve(strict=True) == path, "noncanonical staged source")
    for item in (path, *path.parents):
        info = item.lstat()
        require(not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400,
                "link or reparse source")
    require(path.is_file() and path.stat().st_size == row["size_bytes"] and digest(path) == row["sha256"],
            "staged source identity mismatch")


def pcm_info(path):
    with wave.open(str(path), "rb") as stream:
        info = dict(sample_rate=stream.getframerate(), channels=stream.getnchannels(),
                    frames=stream.getnframes(), sample_width=stream.getsampwidth())
        require(stream.getcomptype() == "NONE", "compressed PCM")
        stride = info["channels"] * info["sample_width"]
        remaining = info["frames"]
        while remaining:
            n = min(65536, remaining)
            require(len(stream.readframes(n)) == n * stride, "truncated PCM")
            remaining -= n
    return info


def validate_plan(plan, expected_digest):
    require(set(plan) == {"schema", "profile", "mix_revision_id", "mixer_revision",
                          "wrapper_revision", "sample_rate", "song_start_sample", "sample_count",
                          "tracks", "master_policy"}, "unsupported MIX plan fields")
    require(type(plan["schema"]) is int and plan["schema"] == 1 and plan["profile"] == PROFILE
            and plan["mixer_revision"] == MIXER_PIN and plan["wrapper_revision"] == WRAPPER_PIN,
            "unsupported MIX profile or pin")
    uid(plan["mix_revision_id"])
    require(plan["sample_rate"] == 48000 and type(plan["sample_rate"]) is int
            and plan["master_policy"] == "v1-automatic-no-reference-target-minus15",
            "unsupported rate or mastering policy")
    integer(plan["song_start_sample"], 0, 48000 * 86400)
    integer(plan["sample_count"], 48000, 48000 * 60)
    # This first slice intentionally uses the existing millisecond extractor.
    # No rounding of an unrepresentable sample position is permitted.
    require(plan["song_start_sample"] % 48 == 0 and plan["sample_count"] % 48 == 0,
            "window is outside exact millisecond extraction profile")
    require(isinstance(plan["tracks"], list) and len(plan["tracks"]) == 2, "two tracks required")
    ids = []
    for row in plan["tracks"]:
        require(set(row) == {"representation_id", "sha256", "size_bytes", "offset_samples",
                             "role", "fader_db", "mute"}, "unsupported track fields")
        uid(row["representation_id"])
        ids.append(row["representation_id"])
        require(isinstance(row["sha256"], str) and len(row["sha256"]) == 64
                and all(c in "0123456789abcdef" for c in row["sha256"]), "invalid source hash")
        integer(row["size_bytes"], 1, 100000000)
        integer(row["offset_samples"], -48000 * 86400, 48000 * 86400)
        require(row["offset_samples"] % 48 == 0, "offset not representable without rounding")
        require(row["role"] in {"bass", "keys", "guitar_electric", "synth", "vocal"}
                and type(row["mute"]) is bool and type(row["fader_db"]) in (int, float)
                and math.isfinite(row["fader_db"]) and -60 <= row["fader_db"] <= 12,
                "unsupported role or fader")
    require(ids == sorted(set(ids)), "track ids must be unique and canonical order")
    require(plan_digest(plan) == expected_digest, "mix plan digest mismatch")


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args])


def verify_checkout(root, pin):
    require(root.resolve(strict=True) == root, "noncanonical donor checkout")
    require(git(root, "rev-parse", "HEAD").decode().strip() == pin, "donor revision mismatch")
    require(not git(root, "status", "--porcelain", "--untracked-files=no"), "modified donor checkout")


def blob(root, pin, path, expected):
    oid = git(root, "rev-parse", f"{pin}:{path}").decode().strip()
    require(oid == expected, "donor blob mismatch")
    data = git(root, "cat-file", "blob", oid)
    require(hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest() == oid,
            "donor content mismatch")
    return data


def prepare_wrapper(v1, mixer, root):
    """Derive a private copy from exact V1 blobs, never edit either checkout."""
    verify_checkout(v1, WRAPPER_PIN)
    verify_checkout(mixer, MIXER_PIN)
    require(git(mixer, "rev-parse", f"{MIXER_PIN}:jam_mix_pipeline.py").decode().strip() == PIPELINE_BLOB,
            "Mixer pipeline blob mismatch")
    package = root / "donor" / "mixer_adapter"
    package.mkdir(parents=True)
    source = blob(v1, WRAPPER_PIN, "mixer_adapter/single_song.py", WRAPPER_BLOB).decode()
    replacements = (
        ('MIXER = Path(__file__).resolve().parents[1] / "mixer"',
         'MIXER = Path(os.environ["MONTARA_MIXER_ROOT"])'),
        ("output_path=output, verify_announcement=False, prepared_plan=plan, retain_diagnostic_audio=False,",
         'output_path=output, verify_announcement=False, prepared_plan=plan, '
         'artifact_dir=self.work_dir / "pcm-artifacts", retain_diagnostic_audio=True,'),
        ('        produced = Path(str(result.get("output_path") or result.get("path") or output))',
         '        self.master_wav = Path(result["preserved_artifacts"]["master_wav"])\n'
         '        self.mix_result = result\n'
         '        produced = Path(str(result.get("output_path") or result.get("path") or output))'),
    )
    for before, after in replacements:
        require(source.count(before) == 1, "wrapper derivation precondition failed")
        source = source.replace(before, after)
    (package / "single_song.py").write_text(source, encoding="utf-8")
    (package / "extract.py").write_bytes(blob(v1, WRAPPER_PIN, "mixer_adapter/extract.py", EXTRACT_BLOB))
    (package.parent / "track_types.py").write_bytes(blob(v1, WRAPPER_PIN, "track_types.py", TYPES_BLOB))
    return package.parent


def verify_master(path, expected, plan, plan_sha):
    """Both consumers use this same local binding, never a basename or latest mix."""
    validate_plan(plan, plan_sha)
    require(set(expected) == {"schema", "profile", "mix_revision_id", "mix_plan_sha256",
                              "mixer_revision", "wrapper_revision", "master", "meter",
                              "applied_controls_sha256"}, "invalid master manifest")
    require(expected["schema"] == 1 and expected["profile"] == PROFILE
            and expected["mix_revision_id"] == plan["mix_revision_id"]
            and expected["mix_plan_sha256"] == plan_sha
            and expected["mixer_revision"] == MIXER_PIN and expected["wrapper_revision"] == WRAPPER_PIN,
            "wrong mix revision")
    master = expected["master"]
    require(set(master) == {"sha256", "size_bytes", "sample_rate", "channels",
                           "frames", "sample_width", "codec"}, "invalid PCM manifest")
    identity(path, master)
    info = pcm_master_info(path)
    require(info == {k: master[k] for k in info} and info["frames"] == plan["sample_count"]
            and info["sample_rate"] == 48000 and info["channels"] == 2
            and (info["codec"],info["sample_width"]) in (("pcm_s24le",3),("pcm_f32le",4)), "wrong PCM format")
    require(set(expected["meter"]) == {"integrated_lufs", "true_peak_dbfs", "target_lufs", "ceiling_dbfs"}
            and all(type(x) in (float, int) and math.isfinite(x) for x in expected["meter"].values())
            and expected["meter"]["target_lufs"] == -15.0
            and expected["meter"]["ceiling_dbfs"] == -1.0
            and expected["meter"]["true_peak_dbfs"] <= -1.0, "invalid mastering evidence")
    return master["sha256"]


def verify_bound_master(path, manifest, plan, plan_sha, binding):
    """The caller supplies the authorized derived representation independently.
    
    This comparison is not itself authority: the caller must obtain and verify
    the immutable binding through Core and local consent before either use.
    """
    require(set(binding) == {"representation_id", "mix_revision_id", "mix_plan_sha256",
                             "sha256", "size_bytes"}, "invalid authorized master binding")
    uid(binding["representation_id"])
    require(binding["mix_revision_id"] == plan["mix_revision_id"]
            and binding["mix_plan_sha256"] == plan_sha
            and binding["sha256"] == manifest["master"]["sha256"]
            and binding["size_bytes"] == manifest["master"]["size_bytes"], "wrong authorized master")
    return verify_master(path, manifest, plan, plan_sha)


def execute(plan, plan_sha, sources, root, v1, mixer, ffmpeg, ffprobe):
    """One fresh worker/process; trusted private paths from caller, no remote I/O."""
    validate_plan(plan, plan_sha)
    require(set(sources) == {x["representation_id"] for x in plan["tracks"]}, "missing or extra staged source")
    require(root.is_dir() and not any(root.iterdir()), "fresh private work directory required")
    for tool in (ffmpeg, ffprobe):
        require(tool.is_absolute() and tool.is_file(), "private absolute tool required")
    original_info = {}
    for row in plan["tracks"]:
        source = sources[row["representation_id"]]
        identity(source, row)
        info = pcm_info(source)
        require(info["sample_rate"] == 48000 and info["channels"] in (1, 2)
                and info["sample_width"] in (2, 3), "unsupported source PCM")
        original_info[row["representation_id"]] = info
    donor = prepare_wrapper(v1, mixer, root)
    os.environ["MONTARA_MIXER_ROOT"] = str(mixer)
    os.environ["ZUCKER_MIXER_STATE_ROOT"] = str(root / "state")
    os.environ["MONTARA_FFMPEG"] = str(ffmpeg)
    os.environ["MONTARA_FFPROBE"] = str(ffprobe)
    sys.path.insert(0, str(donor))
    from mixer_adapter.extract import window_command
    from mixer_adapter.single_song import SingleSongMix
    import track_types
    import soundfile as sf
    import numpy as np

    tracks = root / "tracks"
    tracks.mkdir()
    roles, faders, mutes = {}, {}, {}
    start, end = plan["song_start_sample"], plan["song_start_sample"] + plan["sample_count"]
    for index, row in enumerate(plan["tracks"]):
        rid = row["representation_id"]
        offset = row["offset_samples"]
        source_frames = original_info[rid]["frames"]
        source_start = max(0, start - offset)
        overlap = max(0, min(end, offset + source_frames) - max(start, offset))
        delay = max(0, offset - start)
        require(source_start % 48 == 0 and overlap % 48 == 0 and delay % 48 == 0,
                "source window would be rounded")
        name = f"track-{index}.wav"
        out = tracks / name
        command = window_command(str(ffmpeg), str(sources[rid]), source_start / 48000,
                                 overlap / 48000, delay // 48, plan["sample_count"] / 48000,
                                 original_info[rid]["channels"], 48000, str(out))
        subprocess.run(command, check=True, timeout=60)
        info = sf.info(str(out))
        print("EXTRACTED_PCM=" + canonical(dict(format=info.format, subtype=info.subtype,
             sample_rate=info.samplerate, frames=info.frames, channels=info.channels)), flush=True)
        require(info.format in ("WAV", "WAVEX") and info.subtype == "FLOAT" and info.samplerate == 48000
                and info.frames == plan["sample_count"]
                and info.channels == original_info[rid]["channels"], "extracted track length or format mismatch")
        # A WAVEX container is not a lossy codec. Independently validate the
        # exact physical sample sequence (PCM16/24 fit exactly in float32).
        # Check before DSP, in bounded blocks, including intentional silence.
        with sf.SoundFile(str(sources[rid])) as original, sf.SoundFile(str(out)) as extracted:
            position = 0
            while position < plan["sample_count"]:
                count = min(65536, plan["sample_count"] - position)
                wanted = np.zeros((count, info.channels), dtype=np.float32)
                a, b = max(position, delay), min(position + count, delay + overlap)
                if b > a:
                    original.seek(source_start + a - delay)
                    block = original.read(b-a, dtype="float32", always_2d=True)
                    require(len(block) == b-a, "source PCM window truncated")
                    wanted[a-position:b-position] = block
                actual = extracted.read(count, dtype="float32", always_2d=True)
                require(np.array_equal(wanted, actual), "extracted PCM samples differ from authorized window")
                position += count
        roles[name] = {"type": row["role"], "side": "", "chosen": True}
        faders[name], mutes[name] = row["fader_db"], row["mute"]
    job = SingleSongMix(tracks, root / "mix", track_types=track_types.validate(roles))
    require(Path(job.pipeline.__file__).resolve() == mixer / "jam_mix_pipeline.py"
            and Path(job.app.__file__).resolve() == mixer / "jam_app.py", "wrong Mixer import")
    job.pipeline.FFMPEG_PATH = str(ffmpeg)
    require(job.pipeline.TRUE_PEAK_CEILING_DBFS == -1.0, "master ceiling changed")
    produced = job.render(faders, root / "delivery.mp3", mutes, effects=None)
    require(produced.suffix == ".mp3" and produced.is_file(), "missing legacy MP3 delivery")
    master = job.master_wav
    require(master.resolve() == root / "mix" / "pcm-artifacts" / "song_01_master.wav"
            and master.is_file() and not master.is_symlink(), "wrong preserved master")
    info = pcm_master_info(master)
    require(info["sample_rate"] == 48000 and info["channels"] == 2
            and info["frames"] == plan["sample_count"]
            and (info["codec"],info["sample_width"]) in (("pcm_s24le",3),("pcm_f32le",4)),
            "preserved master length or native PCM format mismatch")
    lufs, peak = job.pipeline.measure_audio_loudness_and_peak(master)
    require(math.isfinite(lufs) and math.isfinite(peak) and peak <= -1.0, "master meter failed")
    controls = job.mix_result["applied_mix_state"]
    require(controls["target_lufs"] == -15.0, "mastering target changed")
    for name in faders:
        effective = controls["stems"][name]
        require(effective["fader_db"] == faders[name] and effective["mute"] is mutes[name],
                "applied controls mismatch")
    for row in plan["tracks"]:
        identity(sources[row["representation_id"]], row)
    verify_checkout(mixer, MIXER_PIN)
    verify_checkout(v1, WRAPPER_PIN)
    return seal_master(master, root, plan, plan_sha, lufs, peak, plan_digest(controls))


def seal_master(master, root, plan, plan_sha, lufs, peak, controls_sha):
    """Seal final native PCM bytes, never quantize or decode legacy delivery."""
    validate_plan(plan,plan_sha)
    info=pcm_master_info(master)
    require(info["sample_rate"] == 48000 and info["channels"] == 2
            and info["frames"] == plan["sample_count"]
            and (info["codec"],info["sample_width"]) in (("pcm_s24le",3),("pcm_f32le",4)),
            "wrong final master PCM")
    require(math.isfinite(lufs) and math.isfinite(peak) and peak <= -1.0,
            "master meter failed")
    # Rename only actual verified WAV within this new private attempt.
    candidate = root / "master.wav"
    require(not candidate.exists(), "candidate exists")
    master.rename(candidate)
    manifest = dict(schema=1, profile=PROFILE, mix_revision_id=plan["mix_revision_id"],
                    mix_plan_sha256=plan_sha, mixer_revision=MIXER_PIN, wrapper_revision=WRAPPER_PIN,
                    master=dict(info, sha256=digest(candidate),
                                size_bytes=candidate.stat().st_size),
                    meter=dict(integrated_lufs=lufs, true_peak_dbfs=peak, target_lufs=-15.0, ceiling_dbfs=-1.0),
                    applied_controls_sha256=controls_sha)
    verify_master(candidate, manifest, plan, plan_sha)
    with (root / "master-manifest.json").open("x", encoding="utf-8") as file:
        file.write(canonical(manifest) + "\n")
        file.flush()
        os.fsync(file.fileno())
    return manifest


if __name__ == "__main__":
    # Entrypoint only for the isolated laboratory worker.
    config = json.loads(Path(sys.argv[1]).read_text())
    execute(config["plan"], config["plan_sha256"],
            {k: Path(v) for k, v in config["sources"].items()},
            *(Path(config[k]) for k in ("root", "v1", "mixer", "ffmpeg", "ffprobe")))
