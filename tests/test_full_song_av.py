"""Full-song delta only: no Mixer DSP, renderer, install or network."""
import importlib.util
from fractions import Fraction
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from uuid import UUID
import wave

from montara_core.adapters import zucker_engine as engine
from montara_core.adapters.pcm_wav import pcm_master_info

WORKER = Path(__file__).resolve().parents[1] / "experiments" / "av_h4_2" / "mix_pcm.py"
spec = importlib.util.spec_from_file_location("full_song_mix_pcm", WORKER)
mix = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mix)


def plan():
    return dict(schema=1, profile=mix.SONG_PROFILE, mix_revision_id=str(UUID(int=3)),
                mixer_revision=mix.MIXER_PIN, wrapper_revision=mix.WRAPPER_PIN,
                sample_rate=48000, song_start_sample=1, sample_count=48000*780,
                tracks=[dict(representation_id=str(UUID(int=i)), sha256="a"*64,
                             size_bytes=400*1024**2, offset_samples=i,
                             role="vocal", fader_db=0, mute=False) for i in (1, 2)],
                master_policy="v1-automatic-no-reference-target-minus15")


class FullSongAVTests(unittest.TestCase):
    def test_worker_accepts_long_exact_song_and_rejects_wrong_profile_and_bounds(self):
        p = plan()
        mix.validate_plan(p, mix.plan_digest(p))
        self.assertEqual(mix.song_extract_timeout(p["sample_count"]), 3420)
        self.assertEqual(engine.song_phase_timeout(23400), 3420)
        for field, value in (("profile", mix.PROFILE), ("profile", "unknown"),
                             ("sample_count", 48000*780+1600), ("sample_count", 48001)):
            with self.subTest(field=field,value=value), self.assertRaises(ValueError):
                bad = dict(p, **{field:value})
                mix.validate_plan(bad, mix.plan_digest(bad))
        # Same endpoint and one-frame minimum as Core's full-song contract.
        edge = dict(p, song_start_sample=48000*86400-1600, sample_count=1600)
        mix.validate_plan(edge, mix.plan_digest(edge))
        self.assertEqual(mix.song_extract_timeout(1600), 301)
        self.assertEqual(engine.song_phase_timeout(1), 301)
        edge["song_start_sample"] += 1
        with self.assertRaises(ValueError):
            mix.validate_plan(edge, mix.plan_digest(edge))
        p["tracks"][0]["size_bytes"] = 2**32
        with self.assertRaises(ValueError):
            mix.validate_plan(p, mix.plan_digest(p))
        with self.assertRaises(engine.EngineExecutionError):
            engine.song_phase_timeout(23401)

    @unittest.skipUnless(shutil.which("ffmpeg"), "FFmpeg needed only for tiny sample extraction")
    def test_sample_exact_non_ms_offsets_and_no_overlap(self):
        # Independent PCM16 sequence, no DSP, one second output per case.
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            source = root / "source.wav"
            samples = [((i * 197) % 60001) - 30000 for i in range(240)]
            with wave.open(str(source), "wb") as w:
                w.setnchannels(1); w.setsampwidth(2); w.setframerate(48000)
                w.writeframes(struct.pack("<240h", *samples))
            for n, (start, overlap, delay) in enumerate(((3, 73, 7), (0, 0, 50000), (5, 175, 0))):
                out = root / f"out{n}.wav"
                command = mix.song_window_command(shutil.which("ffmpeg"), source, start,
                                                   overlap, delay, 48000, 1, out)
                subprocess.run(command, check=True, timeout=15)
                info = pcm_master_info(out)
                self.assertEqual((info["frames"], info["codec"]), (48000, "pcm_f32le"))
                # Decode FLOAT bytes independently using ffmpeg, not the command's filters.
                raw = subprocess.check_output([shutil.which("ffmpeg"), "-v", "error", "-i",
                                               str(out), "-f", "f32le", "-"], timeout=15)
                actual = struct.unpack("<48000f", raw)
                expected = [0.0]*48000
                if overlap:
                    expected[delay:delay+overlap] = [s/32768 for s in samples[start:start+overlap]]
                self.assertEqual(actual, tuple(expected))

    @unittest.skipUnless(shutil.which("ffmpeg"), "FFmpeg needed only for tiny sample extraction")
    def test_stereo_pcm24_fractional_millisecond_exact(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            source, out = root/"source.wav", root/"out.wav"
            samples = [((i * 199993) % 16000001) - 8000000 for i in range(480)]
            with wave.open(str(source), "wb") as w:
                w.setnchannels(2); w.setsampwidth(3); w.setframerate(48000)
                w.writeframes(b"".join(v.to_bytes(3, "little", signed=True) for v in samples))
            start, overlap, delay, count = 9, 211, 13, 49600  # 31 frames; not a 0.1s grid
            subprocess.run(mix.song_window_command(shutil.which("ffmpeg"), source, start,
                overlap, delay, count, 2, out), check=True, timeout=15)
            info = pcm_master_info(out)
            self.assertEqual((info["frames"], info["channels"], info["codec"]),
                             (count, 2, "pcm_f32le"))
            raw = subprocess.check_output([shutil.which("ffmpeg"), "-v", "error", "-i",
                                           str(out), "-f", "f32le", "-"], timeout=15)
            wanted = [0.0] * (2 * count)
            wanted[2*delay:2*(delay+overlap)] = [
                v / 8388608 for v in samples[2*start:2*(start+overlap)]]
            self.assertEqual(struct.unpack(f"<{2*count}f", raw), tuple(wanted))

    @unittest.skipUnless(shutil.which("ffmpeg") and shutil.which("ffprobe"),
                         "FFmpeg/ffprobe needed only for small prefix probe")
    def test_actual_prefix_probe_with_next_frame_and_no_full_source_decode(self):
        # Exercise only the new prefix IO path (150 frames, no Engine export).
        with tempfile.TemporaryDirectory() as d:
            source = Path(d)/"camera.mp4"
            subprocess.run([shutil.which("ffmpeg"), "-v", "error", "-f", "lavfi",
                "-i", "color=c=red:s=320x240:r=30", "-t", "5", "-c:v", "libx264",
                "-pix_fmt", "yuv420p", str(source)], check=True, timeout=15)
            with patch.object(engine, "_probe", wraps=engine._probe) as probe:
                pts, tb = engine._check_camera(source, None, exact_end_frame=31,
                                                song_timeout=15)
                self.assertEqual(len(pts), 32)
                self.assertEqual(pts[-1]*tb, Fraction(31,30))
                self.assertIn("%+4", probe.call_args.args)
            prefix = engine._probe(source, "-select_streams", "v:0", "-read_intervals", "%+4",
                                   "-show_frames", "-show_entries", "frame=best_effort_timestamp")
            self.assertGreaterEqual(len(prefix["frames"]), 32)
            self.assertLess(len(prefix["frames"]), 150)

    def test_master_manifest_profile_binding_and_size_before_identity(self):
        p = plan()
        manifest = dict(schema=1, profile=mix.PROFILE, mix_revision_id=p["mix_revision_id"],
                        mix_plan_sha256=mix.plan_digest(p), mixer_revision=mix.MIXER_PIN,
                        wrapper_revision=mix.WRAPPER_PIN,
                        master=dict(sha256="a"*64, size_bytes=mix.SONG_MAX_MASTER_BYTES+1,
                                    sample_rate=48000, channels=2, frames=p["sample_count"],
                                    sample_width=4, codec="pcm_f32le"),
                        meter={}, applied_controls_sha256="b"*64)
        with patch.object(mix, "identity") as identity:
            with self.assertRaisesRegex(ValueError, "wrong mix revision"):
                mix.verify_master(Path("unused"), manifest, p, mix.plan_digest(p))
            manifest["profile"] = mix.SONG_PROFILE
            with self.assertRaises(ValueError):
                mix.verify_master(Path("unused"), manifest, p, mix.plan_digest(p))
            identity.assert_not_called()

    def test_confirmed_phase_timeout_is_typed_only_for_new_profile(self):
        adapter = engine.ZuckerEngineAdapter(Path("renderer"), Path("engine"))
        with patch.object(adapter, "_render_checked",
                          side_effect=engine.NativeTimeoutDrained(["probe"], 301)):
            with self.assertRaises(engine.EngineTimeoutDrained):
                adapter._render(None, full_song=True)
            with self.assertRaises(engine.EngineExecutionError) as old:
                adapter._render(None)
            self.assertNotIsInstance(old.exception, engine.EngineTimeoutDrained)

    def test_source_prefix_is_io_bound_not_pts_oracle(self):
        # Nonzero source interval may start beyond the song duration. No video render.
        stream = dict(codec_type="video", codec_name="h264", avg_frame_rate="30/1",
                      r_frame_rate="30/1", start_time="0", width=1920, height=1080,
                      pix_fmt="yuv420p", time_base="1/30", duration_ts="24000")
        metadata = dict(streams=[stream], format=dict(format_name="mov,mp4"))
        frames = [dict(best_effort_timestamp=i) for i in range(1802)]
        with patch.object(engine, "_probe", side_effect=[metadata, {"frames":frames}]) as probe:
            pts, tb = engine._check_camera(Path("source.mp4"), None, exact_end_frame=1801,
                                          song_timeout=600)
            self.assertEqual((pts[-1],tb), (1801,Fraction(1,30)))
            self.assertIn("-read_intervals", probe.call_args.args)
            self.assertIn("%+63", probe.call_args.args)
            self.assertEqual(probe.call_args.kwargs, {"timeout":600})
        for broken in (frames[:1800], [*frames[:900],dict(best_effort_timestamp=901),*frames[901:]]):
            with patch.object(engine, "_probe", side_effect=[metadata, {"frames":broken}]):
                with self.assertRaises(engine.EngineExecutionError):
                    engine._check_camera(Path("source.mp4"), None, exact_end_frame=1801,
                                         song_timeout=600)


if __name__ == "__main__":
    unittest.main()
