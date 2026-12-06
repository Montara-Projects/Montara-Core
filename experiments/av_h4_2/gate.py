"""One new synthetic two-stem MIX gate and a decoded-frame probe, not H3 AV."""
import ast
import copy
import hashlib
import json
import math
import os
from pathlib import Path
from typing import Any
from fractions import Fraction
import shutil
import subprocess
import sys
import tempfile
import uuid
import wave

import numpy as np
import soundfile as sf

from mix_pcm import (MIXER_PIN, WRAPPER_PIN, PROFILE, plan_digest, digest,
                     validate_plan, verify_master, verify_bound_master, pcm_info, git, verify_checkout)
from frame_contract import plan_frames, source_window, exact_seek_arguments
from montara_core.adapters.native_engine_process import native_env, run_native

RATE = 48000
ENGINE_PIN = "9af275b18535005e36bd289a68ceb4a1d2f6c506"
EXPORT_BLOB = "dfa5b85092a2dd1ab63279898a7eb17a09b9389f"
HERE = Path(__file__).resolve().parent


def rejected(fn):
    try:
        fn()
    except (ValueError, FileNotFoundError):
        return
    raise AssertionError("negative accepted")


def call(argv, **kwargs):
    return subprocess.check_output(argv, timeout=90, **kwargs)


def synth(path, hz, phase):
    # Distinct modulated nonharmonic stems; not recordings.
    t = np.arange(17 * RATE) / RATE
    envelope = .10 + .07 * (1 + np.sin(2*np.pi*1.7*t + phase))
    samples = np.rint(32767 * envelope * np.sin(2*np.pi*hz*t)).astype("<i2")
    with wave.open(str(path), "wb") as file:
        file.setparams((1, 2, RATE, 0, "NONE", "not compressed"))
        file.writeframes(samples.tobytes())


def tone(data, hz):
    # A two-second central window away from the vendor's edge fades.
    x = data[4*RATE:6*RATE].mean(axis=1)
    return abs(np.dot(x, np.exp(-2j*np.pi*hz*np.arange(len(x))/RATE))) / len(x)


def mix_gate(root, v1, mixer, ffmpeg, ffprobe):
    sources = {}
    rows = []
    for i, (hz, role, offset) in enumerate(((181, "bass", 0), (739, "keys", 60000))):
        rid = str(uuid.UUID(int=i+1))
        path = root / f"stem-{i}.wav"
        synth(path, hz, i)
        sources[rid] = path
        rows.append(dict(representation_id=rid, sha256=digest(path), size_bytes=path.stat().st_size,
                         offset_samples=offset, role=role, fader_db=0.0, mute=False))
    plan = dict(schema=1, profile=PROFILE, mix_revision_id=str(uuid.UUID(int=101)),
                mixer_revision=MIXER_PIN, wrapper_revision=WRAPPER_PIN, sample_rate=RATE,
                song_start_sample=RATE, sample_count=16*RATE, tracks=rows,
                master_policy="v1-automatic-no-reference-target-minus15")
    second = copy.deepcopy(plan)
    second["mix_revision_id"] = str(uuid.UUID(int=102))
    second["tracks"][1]["mute"] = True
    results = []
    for index, current in enumerate((plan, second)):
        dest = root / f"mix-{index}"
        dest.mkdir(mode=0o700)
        home, temp = root / f"home-{index}", root / f"temp-{index}"
        home.mkdir(); temp.mkdir()
        sha = plan_digest(current)
        config = root / f"job-{index}.json"
        config.write_text(json.dumps(dict(plan=current, plan_sha256=sha,
            sources={k:str(v) for k,v in sources.items()}, root=str(dest), v1=str(v1),
            mixer=str(mixer), ffmpeg=str(ffmpeg), ffprobe=str(ffprobe))))
        log_path = root / f"mix-{index}.log"
        with log_path.open("xb") as log:
            code = run_native([sys.executable, "-I", "-B", str(HERE / "mix_pcm.py"), str(config)],
                              cwd=root, env=native_env(home, temp), log=log, timeout=240)
        if code:
            print(log_path.read_text(errors="replace")[-12000:], flush=True)
            raise AssertionError("real MIX worker failed")
        master = dest / "master.wav"
        manifest = json.loads((dest / "master-manifest.json").read_text())
        # Simulated independently supplied immutable representation binding,
        # not actual Core registration. Both consumers must match it.
        binding = dict(representation_id=str(uuid.UUID(int=201+index)),
                       mix_revision_id=current["mix_revision_id"], mix_plan_sha256=sha,
                       sha256=manifest["master"]["sha256"], size_bytes=manifest["master"]["size_bytes"])
        assert verify_bound_master(master, manifest, current, sha, binding) == binding["sha256"]
        assert verify_bound_master(master, manifest, current, sha, binding) == binding["sha256"]
        bad_binding = dict(binding, sha256="0"*64)
        rejected(lambda: verify_bound_master(master,manifest,current,sha,bad_binding))
        data, rate = sf.read(str(master), dtype="float64", always_2d=True)
        assert rate == RATE and data.shape == (16*RATE, 2)
        # Exact extraction check of both windows, including delayed entry.
        for n, row in enumerate(current["tracks"]):
            raw, _ = sf.read(str(sources[row["representation_id"]]), dtype="float32", always_2d=True)
            extracted, _ = sf.read(str(dest / "tracks" / f"track-{n}.wav"), dtype="float32", always_2d=True)
            wanted = np.zeros_like(extracted)
            begin = max(0, current["song_start_sample"] - row["offset_samples"])
            delay = max(0, row["offset_samples"] - current["song_start_sample"])
            count = min(len(raw)-begin, len(wanted)-delay)
            wanted[delay:delay+count] = raw[begin:begin+count]
            assert np.array_equal(extracted, wanted), "sample offset or extraction changed"
        results.append((current, sha, master, manifest, tone(data,181), tone(data,739)))
        print("MIX_RESULT="+json.dumps(dict(revision=index+1, sha256=manifest["master"]["sha256"],
              size_bytes=manifest["master"]["size_bytes"], frames=len(data), meter=manifest["meter"],
              tone181=results[-1][4],tone739=results[-1][5]),sort_keys=True),flush=True)
    p1,s1,m1,e1,a1,b1=results[0]
    p2,s2,m2,e2,a2,b2=results[1]
    assert e1["master"]["sha256"] != e2["master"]["sha256"]
    assert a1 > 1e-4 and b1 > 1e-4 and a2 > 1e-4
    assert b2 / a2 < .1 * b1 / a1, "mute did not change audible tone balance"
    rejected(lambda: verify_master(m1,e1,p2,s2))
    rejected(lambda: verify_master(m1,e2,p2,s2))
    bad = copy.deepcopy(plan); bad["tracks"][0]["offset_samples"] += 1
    rejected(lambda: validate_plan(bad,plan_digest(bad)))
    bad = copy.deepcopy(plan); bad["tracks"][0]["role"] = "unknown"
    rejected(lambda: validate_plan(bad,plan_digest(bad)))
    rejected(lambda: validate_plan(plan,"0"*64))
    missing = root / "absent.wav"
    rejected(lambda: verify_master(missing,e1,p1,s1))
    for row in rows:
        assert digest(sources[row["representation_id"]]) == row["sha256"]
    print("MIX_PCM_GATE=PASS; MIX_EXECUTIONS=2; EXACT_WINDOW_SAMPLES=PASS; DIFFERENT_MIX=PASS; MASTER_BINDING_NEGATIVES=PASS",flush=True)


def frame_gate(root, engine, ffmpeg, ffprobe, *, seek_only=False):
    verify_checkout(engine, ENGINE_PIN)
    assert git(engine,"rev-parse",f"{ENGINE_PIN}:core/stages/export.py").decode().strip()==EXPORT_BLOB
    source = git(engine,"cat-file","blob",EXPORT_BLOB)
    node = next(n for n in ast.parse(source).body
                if isinstance(n,ast.FunctionDef) and n.name=="_segment_video_command_base")
    namespace={"Path":Path,"Any":Any}
    exec(compile(ast.Module(body=[node],type_ignores=[]),"pinned_export_command","exec"),namespace)
    make_command=namespace[node.name]
    # #417's color-marker principle extended to unique per-frame values.
    # This is a new tiny source-only fixture, no Stage/MP4 output render.
    video=root/"frame-source.mp4"
    # Generate and decode the same pixel format directly: conversion between
    # full-range gray and limited-range YUV collapses some unique markers.
    raw=b"".join(bytes([20+n])*64*64 + bytes([128])*(64*64//2) for n in range(96))
    subprocess.run([str(ffmpeg),"-v","error","-nostdin","-n","-f","rawvideo","-pix_fmt","yuv420p",
                    "-s","64x64","-r","30","-i","pipe:0","-c:v","libx264","-qp","0",
                    "-pix_fmt","yuv420p",str(video)],input=raw,check=True,timeout=60)
    out_args=["-map","0:v:0","-an","-pix_fmt","yuv420p","-f","rawvideo","pipe:1"]
    decoded=call([str(ffmpeg),"-v","error","-i",str(video),*out_args])
    frame_bytes=64*64*3//2
    frames=[decoded[i:i+frame_bytes] for i in range(0,len(decoded),frame_bytes)]
    assert len(frames)==96 and len(set(frames))==96
    if seek_only:
        metadata = json.loads(call([str(ffprobe),"-v","error","-select_streams","v:0",
                  "-show_streams","-show_frames","-show_entries",
                  "stream=time_base,r_frame_rate,avg_frame_rate,start_time:frame=best_effort_timestamp",
                  "-of","json",str(video)]))
        stream=metadata["streams"][0]
        assert stream["r_frame_rate"]=="30/1" and stream["avg_frame_rate"]=="30/1"
        assert Fraction(stream["start_time"])==0
        pts=[int(frame["best_effort_timestamp"]) for frame in metadata["frames"]]
        tb=Fraction(stream["time_base"])
        assert len(pts)==len(frames)
        for start,count in ((0,1),(60,7),(61,7),(62,7),(62,1),(63,7),(95,1)):
            seek,duration=exact_seek_arguments(pts,tb,start,count)
            cmd=make_command(str(ffmpeg),str(video),{"clip_start_sec":start/30,"playback_speed":1},count/30)
            i=cmd.index("-progress"); del cmd[i:i+2]
            cmd[cmd.index("-ss")+1]=seek
            cmd[cmd.index("-t")+1]=duration
            actual=call([*cmd,"-frames:v",str(count),*out_args])
            assert actual==b"".join(frames[start:start+count]), f"wrong source frame: {start}/{count}"
            print("EXACT_SEEK="+json.dumps(dict(source_start=start,count=count,seek=seek,duration=duration,
                  decoded_exact=True)),flush=True)
        rejected(lambda: exact_seek_arguments(pts,tb,95,2))
        bad=list(pts);bad[62]=bad[61]
        rejected(lambda: exact_seek_arguments(bad,tb,62,1))
        print("EXACT_SEEK_CANDIDATE=PASS; SOURCE_DECODE_ONLY=YES; STAGE_RENDERS=0",flush=True)
        return
    shots=[dict(representation_id="A",song_start_frame=0,source_start_frame=0,frame_count=61),
           dict(representation_id="B",song_start_frame=61,source_start_frame=62,frame_count=7)]
    intervals,total,needed=plan_frames(shots,{"A":96,"B":96},68*1600,48000)
    assert total==68 and needed==108800 and intervals[1]==("B",62,69,61)
    rejected(lambda: plan_frames(shots,{"A":96,"B":68},needed,48000))
    rejected(lambda: plan_frames(shots,{"A":96,"B":96},needed-1,48000))
    bad=copy.deepcopy(shots); bad[1]["song_start_frame"]=60
    rejected(lambda: plan_frames(bad,{"A":96,"B":96},needed,48000))
    for start,count in ((61,7),(62,7),(62,1)):
        end=start+count
        expected=b"".join(frames[start:end])
        exact=call([str(ffmpeg),"-v","error","-i",str(video),"-vf",source_window(start,end),*out_args])
        assert exact==expected
        cmd=make_command(str(ffmpeg),str(video),{"clip_start_sec":start/30,"playback_speed":1},count/30)
        # Remove progress output only (it shares stdout with raw decoded frames).
        i=cmd.index("-progress"); del cmd[i:i+2]
        legacy=call([*cmd,*out_args])
        actual=[frames.index(legacy[i:i+frame_bytes]) if legacy[i:i+frame_bytes] in frames else -1
                for i in range(0,len(legacy),frame_bytes)]
        print("FRAME_SEEK="+json.dumps(dict(source_start=start,expected=list(range(start,end)),
              actual=actual,legacy_exact=legacy==expected,exact_index_trim=True)),flush=True)
    print("FRAME_ORACLE=PASS; STAGE_RENDERS=0; FRAME_CAPABILITY_NOT_ACTIVATED=YES",flush=True)


def main():
    v1,mixer,engine=(Path(x).resolve(strict=True) for x in sys.argv[1:4])
    ffmpeg,ffprobe=(Path(shutil.which(x)).resolve(strict=True) for x in ("ffmpeg","ffprobe"))
    with tempfile.TemporaryDirectory(prefix="h42-",dir=os.environ["RUNNER_TEMP"]) as td:
        root=Path(td).resolve()
        seek_only = "--seek-only" in sys.argv[4:]
        frame_only = "--frame-only" in sys.argv[4:]
        if not (seek_only or frame_only):
            mix_gate(root,v1,mixer,ffmpeg,ffprobe)
        frame_gate(root,engine,ffmpeg,ffprobe,seek_only=seek_only)
    print("H42_SEEK_FOCAL=PASS; MIX_REPEATED=NO; LEGACY_PROBE_REPEATED=NO" if seek_only
          else "H42_FRAME_FOCAL=PASS; MIX_REPEATED=NO; H3_RENDER_REPEATS=0" if frame_only
          else "H42_AV_FOCAL=PASS; H3_RENDER_REPEATS=0; PHYSICAL_INSTALLS=0",flush=True)


if __name__=="__main__":
    main()
