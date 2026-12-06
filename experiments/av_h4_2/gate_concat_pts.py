"""Differential concat/mux PTS evidence only, no Stage or Mixer invocation."""
from fractions import Fraction
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import numpy as np
import soundfile as sf
from montara_core.adapters.frame_export import install_frame_export,verify_output_frame_pts

FF=str(Path(shutil.which("ffmpeg")).resolve())
FP=str(Path(shutil.which("ffprobe")).resolve())


def call(args,**kw):
    return subprocess.check_output(args,timeout=90,**kw)


def main():
    engine=Path(sys.argv[1]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="h42concat-",dir=os.environ["RUNNER_TEMP"]) as td:
        root=Path(td).resolve()
        os.environ["ZUCKER_DATA_ROOT"]=str(root/"state")
        os.environ["ZUCKER_GLOBAL_CACHE"]=str(root/"state"/"Cache")
        sys.path.insert(0,str(engine))
        # Deliberately awkward segment lengths, not previously accredited
        # 61/1/60. Donor segment movie timescale is default; concatenation
        # must not accumulate its rounded duration fields.
        counts=[1,2,4,5,7,8,11]
        total=sum(counts)
        cfg=dict(branding="none",frame_adaptation=dict(id="frame-adapter-v1",
            engine_root=str(engine),windows=[],total_frames=total))
        install_frame_export(cfg)
        from core.stages import export
        paths=[]
        for i,count in enumerate(counts):
            path=root/f"segment-{i}.mp4"
            # Already encoded stand-alone tiny segments, no Stage render,
            # unique per-frame values and B-frame-compatible H264.
            raw=b"".join(bytes([20+i*24+k])*64*64+bytes([128])*(64*64//2)
                         for k in range(count))
            subprocess.run([FF,"-v","error","-nostdin","-n","-f","rawvideo","-pix_fmt","yuv420p",
                "-s","64x64","-r","30","-i","pipe:0","-c:v","libx264","-qp","0",
                "-pix_fmt","yuv420p","-video_track_timescale","30000",str(path)],
                input=raw,check=True,timeout=60)
            paths.append(path)
        # Exact decoded source segment bytes for comparison, not another
        # rendition of an earlier frame-window fixture.
        args=["-map","0:v:0","-an","-pix_fmt","yuv420p","-f","rawvideo","pipe:1"]
        wanted=b"".join(call([FF,"-v","error","-i",str(p),*args]) for p in paths)
        concat=root/"concat.txt"
        segments=[dict(frame_count=n) for n in counts]
        concat.write_text(export._frame_concat(paths,segments,export._concat_file_line,total))
        audio=root/"master.wav"
        n=total*1600
        t=np.arange(n+1600)/48000
        # New test input only: float PCM, no mastering/trim/MIX execution.
        sf.write(str(audio),np.stack((.1*np.sin(2*np.pi*997*t),)*2,axis=1),48000,subtype="FLOAT")
        output=root/"mux.mp4"
        export._mux_continuous_master_audio(concat,str(audio),output,0.,total/30,2500000,
            None,content_start=0.,content_end=total/30,concat_input=True,
            video_size_bytes=sum(p.stat().st_size for p in paths))
        info=json.loads(call([FP,"-v","error","-show_streams","-of","json",str(output)]))
        video=next(s for s in info["streams"] if s["codec_type"]=="video")
        audio=next(s for s in info["streams"] if s["codec_type"]=="audio")
        pts=json.loads(call([FP,"-v","error","-select_streams","v:0","-show_frames",
                             "-show_entries","frame=best_effort_timestamp","-of","json",str(output)]))["frames"]
        tb=Fraction(video["time_base"])
        verify_output_frame_pts(pts,tb,total)
        assert Fraction(video["duration_ts"])*tb==Fraction(total,30)
        assert Fraction(audio["duration_ts"])*Fraction(audio["time_base"])==Fraction(total,30)
        assert Fraction(video["start_time"])==Fraction(audio["start_time"])==0
        # Stream-copy mux only, no quality loss or reordered/duplicate frames.
        actual=call([FF,"-v","error","-i",str(output),*args])
        assert actual==wanted
        bad=[dict(x) for x in pts];bad[3]["best_effort_timestamp"]+=1
        try: verify_output_frame_pts(bad,tb,total)
        except ValueError: pass
        else: raise AssertionError("Wrong single PTS accepted")
        print("EXACT_CONCAT_MUX="+json.dumps(dict(segment_counts=counts,total_frames=total,
              exact_decoded_pts=len(pts),audio_samples=n,decoded_video_identical=True,
              wrong_single_pts_rejected=True)),flush=True)
        print("H42_CONCAT_DIFFERENTIAL=PASS; MIX_EXECUTIONS=0; LEGACY_WINDOWS_REPEATED=0; STAGE_RENDERS=0",flush=True)


if __name__=="__main__":
    main()
