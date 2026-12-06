"""Focal real frame adapter + native FLOAT safety trim, no MIX rerun."""
import copy
from fractions import Fraction
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import uuid

import numpy as np
import soundfile as sf

from mix_pcm import (MIXER_PIN, WRAPPER_PIN, PROFILE, plan_digest, digest,
                     seal_master, verify_bound_master)
from montara_core.adapters.pcm_wav import pcm_master_info
from montara_core.adapters.zucker_engine import ZuckerEngineAdapter, EngineExecutionError
from montara_core.domain.execution import (ExecutionSpec,InputFile,FrameShot,OutputProfile,
                                          spec_document,snapshot_digest)
from dataclasses import replace

RATE=48000
N=122
MASTER_N=196800
TOOLS=[str(Path(shutil.which(n)).resolve()) for n in ("ffmpeg","ffprobe")]
FF,FP=TOOLS


def call(args, **kw):
    return subprocess.check_output(args,timeout=180,**kw)


def reject(fn):
    try:
        fn()
    except (ValueError,EngineExecutionError):
        return
    raise AssertionError("negative accepted")


def uid(n):
    return str(uuid.UUID(int=n))


def generate_camera(path,cam):
    # Unique spatial bit-code at every frame. Relative dark/bright cells
    # survive H264, color matching and resize; no identity from count alone.
    w,h=640,360
    raw=bytearray()
    for i in range(140):
        y=np.full((h,w),105,dtype=np.uint8)
        y[30:70,20+i:90+i]=170
        code=i+cam*256
        for bit in range(9):
            y[140:220,40+bit*62:80+bit*62]=220 if code & (1<<bit) else 32
        raw.extend(y.tobytes());raw.extend(bytes([128])*(w*h//2))
    subprocess.run([FF,"-v","error","-nostdin","-n","-f","rawvideo","-pix_fmt","yuv420p",
        "-s","640x360","-r","30","-i","pipe:0","-f","lavfi","-i",
        f"sine=frequency={443+cam*100}:sample_rate=48000:duration=5",
        "-map","0:v:0","-map","1:a:0","-c:v","libx264","-threads","2","-g","60",
        "-crf","17","-pix_fmt","yuv420p","-c:a","aac","-shortest",str(path)],
        input=bytes(raw),check=True,timeout=120)


def code(frame):
    values=[float(frame[160:200,50+b*62:70+b*62].mean()) for b in range(9)]
    # Fixed high contrast, no reliance on a color profile's exact luma.
    return sum((1<<b) for b,v in enumerate(values) if v>125)


def tone(x,hz):
    t=np.arange(len(x))/RATE
    return abs(np.dot(x,np.exp(-2j*np.pi*hz*t)))/len(x)


def main():
    v1,engine,mixer=(Path(x).resolve(strict=True) for x in sys.argv[1:4])
    with tempfile.TemporaryDirectory(prefix="h42real-",dir=os.environ["RUNNER_TEMP"]) as td:
        root=Path(td).resolve()
        os.environ["ZUCKER_MIXER_STATE_ROOT"]=str(root/"mix-state")
        os.environ["TMPDIR"]=str(root)
        tempfile.tempdir=str(root)
        sys.path.insert(0,str(mixer))
        import jam_mix_pipeline as pipeline
        pipeline.FFMPEG_PATH=FF
        assert Path(pipeline.__file__).resolve()==mixer/"jam_mix_pipeline.py"
        master=root/"pre-safety.wav"
        t=np.arange(MASTER_N)/RATE
        samples=np.stack((.2*np.sin(2*np.pi*997*t),.17*np.sin(2*np.pi*997*t)),axis=1)
        sf.write(str(master),samples,RATE,subtype="PCM_24")
        assert pcm_master_info(master)["codec"]=="pcm_s24le"
        before,_=sf.read(str(master),dtype="float64",always_2d=True)
        # Actual pinned safety trim function, not another mix and not a
        # hand-built fake FLOAT result.
        pipeline.attenuate_wav_in_place(master,-3.0)
        expected,_=sf.read(str(master),dtype="float64",always_2d=True)
        assert pcm_master_info(master)==dict(sample_rate=48000,channels=2,
                         frames=MASTER_N,sample_width=4,codec="pcm_f32le")
        err=float(np.max(np.abs(expected-before*10**(-3/20))))
        assert err<2e-7
        lufs,peak=pipeline.measure_audio_loudness_and_peak(master)
        assert peak<=-1 and np.isfinite(lufs)
        raw_sha=digest(master)
        # Synthetic binding for focal byte/manifest validation only; not a
        # fabricated Core receipt or a claim that a new mix was rendered.
        rows=[dict(representation_id=uid(i),sha256="0"*64,size_bytes=1,
                   offset_samples=0,role="keys",fader_db=0,mute=False) for i in (1,2)]
        plan=dict(schema=1,profile=PROFILE,mix_revision_id=uid(10),mixer_revision=MIXER_PIN,
                  wrapper_revision=WRAPPER_PIN,sample_rate=RATE,song_start_sample=0,
                  sample_count=MASTER_N,tracks=rows,
                  master_policy="v1-automatic-no-reference-target-minus15")
        plan_sha=plan_digest(plan)
        seal_dir=root/"sealed";seal_dir.mkdir()
        manifest=seal_master(master,seal_dir,plan,plan_sha,lufs,peak,"1"*64)
        candidate_master=seal_dir/"master.wav"
        binding=dict(representation_id=uid(3),mix_revision_id=uid(10),mix_plan_sha256=plan_sha,
                     sha256=raw_sha,size_bytes=candidate_master.stat().st_size)
        assert verify_bound_master(candidate_master,manifest,plan,plan_sha,binding)==raw_sha
        assert digest(candidate_master)==raw_sha
        wrong=copy.deepcopy(manifest);wrong["master"]["codec"]="pcm_s24le"
        reject(lambda:verify_bound_master(candidate_master,wrong,plan,plan_sha,binding))
        wrong=copy.deepcopy(manifest);wrong["master"]["sample_width"]=3
        reject(lambda:verify_bound_master(candidate_master,wrong,plan,plan_sha,binding))
        reject(lambda:verify_bound_master(candidate_master,manifest,plan,plan_sha,dict(binding,sha256="0"*64)))
        truncated=root/"truncated.wav";truncated.write_bytes(candidate_master.read_bytes()[:-1])
        reject(lambda:pcm_master_info(truncated))
        nonfinite=root/"nan.wav";sf.write(str(nonfinite),np.array([[float("nan"),0.]],dtype=np.float32),RATE,subtype="FLOAT")
        reject(lambda:pcm_master_info(nonfinite))
        print("NATIVE_FLOAT="+json.dumps(dict(sha256=raw_sha,bytes=binding["size_bytes"],
             frames=MASTER_N,codec="pcm_f32le",lufs=lufs,peak=peak,trim_max_error=err,
             original_bytes_preserved=True)),flush=True)
        # New exact-frame export with one one-frame B shot and nonzero source
        # origins. Do not repeat seven source-only windows or previous mixes.
        workspace=root/"work";workspace.mkdir()
        pa,pb,pm=(workspace/(uid(i)+ext) for i,ext in ((1,".mp4"),(2,".mp4"),(3,".wav")))
        generate_camera(pa,0);generate_camera(pb,1);shutil.copyfile(candidate_master,pm)
        def item(i,path):
            return InputFile(uid(i),path,digest(path),path.stat().st_size)
        inputs=(item(1,pa),item(2,pb),item(3,pm))
        shots=(FrameShot(uid(1),0,5,61),FrameShot(uid(2),61,62,1),FrameShot(uid(1),62,70,60))
        spec=ExecutionSpec(uid(11),uid(12),uid(13),1,uid(14),inputs,uid(3),shots,OutputProfile(),workspace)
        spec=replace(spec,snapshot_sha256=snapshot_digest(spec_document(spec)))
        reject(lambda:ZuckerEngineAdapter(v1,engine).execute(spec,stop_requested=lambda:False))
        reject(lambda:ZuckerEngineAdapter(v1,engine,enable_frame_recipes=True).execute(spec))
        assert not (workspace/"engine").exists()
        try:
            result=ZuckerEngineAdapter(v1,engine,enable_frame_recipes=True).execute(spec,stop_requested=lambda:False)
        except Exception:
            log=workspace/"engine/render.log"
            if log.exists(): print(log.read_text(errors="replace")[-14000:],flush=True)
            raise
        report=json.loads((workspace/"engine/candidate-manifest.json").read_text())
        assert report["snapshot_sha256"]==spec.snapshot_sha256 and report["stage_semantics"]["id"]=="stage-frame-v1"
        assert result.sha256==digest(result.path)
        decoded=call([FF,"-v","error","-i",str(result.path),"-map","0:v:0","-vf","scale=640:360",
                      "-pix_fmt","gray","-f","rawvideo","pipe:1"])
        frames=np.frombuffer(decoded,dtype=np.uint8).reshape(-1,360,640)
        assert len(frames)==N
        measured=[code(frames[i]) for i in (59,60,61,62,63)]
        print("FRAME_CODES="+json.dumps(measured),flush=True)
        assert measured==[64,65,318,70,71]
        probe=json.loads(call([FP,"-v","error","-show_streams","-of","json",str(result.path)]))
        audio=next(s for s in probe["streams"] if s["codec_type"]=="audio")
        assert audio["codec_name"]=="aac" and audio["sample_rate"]=="48000"
        assert Fraction(audio["duration_ts"])*Fraction(audio["time_base"])==Fraction(N,30)
        raw=call([FF,"-v","error","-i",str(result.path),"-map","0:a:0","-f","f32le","pipe:1"])
        decoded_audio=np.frombuffer(raw,dtype="<f4").reshape(-1,2)
        central=decoded_audio[80000:110000,0]
        assert tone(central,997)>20*max(tone(central,443),tone(central,543))
        correlation=float(np.corrcoef(central,expected[80000:110000,0])[0,1])
        assert correlation>.98
        assert np.mean(decoded_audio[:4000,0]**2)<.1*np.mean(central**2)
        assert np.mean(decoded_audio[N*1600-4000:N*1600,0]**2)<.1*np.mean(central**2)
        for i in inputs: assert digest(i.path)==i.sha256
        print("FRAME_FLOAT_ADAPTER="+json.dumps(dict(frames=N,master_samples=N*1600,
             decoded_samples=len(decoded_audio),master_sha256=raw_sha,mp4_sha256=result.sha256,
             correlation=correlation,cut_codes=measured,stage="stage-frame-v1")),flush=True)
        print("H42_NATIVE_FLOAT_FRAME_GATE=PASS; MIX_EXECUTIONS=0; LEGACY_WINDOWS_REPEATED=0; STAGE_RENDERS=1",flush=True)


if __name__=="__main__":
    main()
