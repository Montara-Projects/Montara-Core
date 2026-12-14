"""New QA boundaries only. No ordinary package, no actual user installation."""
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import private_media as m
from assemble_private import expected_inventory

def pin(data):
    return len(data),hashlib.sha256(data).hexdigest()

class Delta(unittest.TestCase):
    def setUp(self):
        os.umask(0o077)
        self.tmp=tempfile.TemporaryDirectory(dir=Path.home().resolve(),prefix="montara-qa-fixture-")
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve()
    def test_detect_pair_not_arbitrary_or_escape(self):
        prefix=self.root/"prefix";prefix.mkdir(mode=0o700)
        bin=prefix/"bin";bin.mkdir(mode=0o700)
        values={"ffmpeg":b"fixture ffmpeg, not executable code","ffprobe":b"fixture ffprobe, not executable code"}
        for n,b in values.items():
            (bin/n).write_bytes(b);(bin/n).chmod(0o700)
        pins={n:(*pin(b),0,"") for n,b in values.items()}
        with patch.object(m,"PINS",pins),patch.object(m,"command",side_effect=AssertionError("must not execute discovery")):
            got=m.local_pair(self.root,[(prefix,bin)])
            self.assertEqual(got,{n:bin/n for n in values})
            (bin/"ffprobe").write_bytes(b"bad")
            self.assertIsNone(m.local_pair(self.root,[(prefix,bin)]))
            outside=self.root/"outside";outside.write_bytes(values["ffprobe"]);outside.chmod(0o700)
            (bin/"ffprobe").unlink();(bin/"ffprobe").symlink_to(outside)
            self.assertIsNone(m.local_pair(self.root,[(prefix,bin)]))
        print("MAC_PRIVATE_DISCOVERY=PASS EXACT_PAIR_FIRST NO_UNKNOWN_EXEC ESCAPE_DENIED",flush=True)
    def test_archive_shape_and_pin(self):
        data=b"fixture"
        z=self.root/"ffmpeg.zip"
        for name in ("ffmpeg","../ffmpeg"):
            if z.exists():z.unlink()
            with zipfile.ZipFile(z,"w") as archive:archive.writestr(name,data)
            pins={"ffmpeg":(*pin(data),*pin(z.read_bytes()))}
            with patch.object(m,"PINS",pins):
                dst=self.root/"out"
                if name=="ffmpeg":
                    m.extract("ffmpeg",z,dst);self.assertEqual(dst.read_bytes(),data);dst.unlink()
                else:
                    with self.assertRaises(m.Refused):m.extract("ffmpeg",z,dst)
                    self.assertFalse(dst.exists())
        print("MAC_PRIVATE_ARCHIVE=PASS EXACT_SINGLE_MEMBER NO_TRAVERSAL",flush=True)
    def test_seed_excludes_media_and_pins_profile(self):
        seed=self.root/"seed";seed.mkdir()
        (seed/"media").mkdir()
        profile=seed/"mac-profile.json"
        profile.write_text(json.dumps({"trees":{"media":m.expected_rows()}}))
        result=expected_inventory(seed,"a"*40)
        self.assertEqual({k:v for k,v in result["files"].items() if k.startswith("media/")},
                         {"media/"+n:{**r,"executable":True} for n,r in m.expected_rows().items()})
        (seed/"media/ffmpeg").write_bytes(b"unexpected")
        with self.assertRaises(RuntimeError):expected_inventory(seed,"a"*40)
        print("MAC_PRIVATE_SEED=PASS NO_REDISTRIBUTED_MEDIA EXACT_EXPECTED_PROFILE",flush=True)

if __name__=="__main__":unittest.main(verbosity=2)
