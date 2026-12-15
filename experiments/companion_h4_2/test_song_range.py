"""Only new Range primitive boundaries; no AV render or historical rerun."""
import hashlib
from http.client import HTTPMessage
from pathlib import Path
import tempfile
import unittest
from contextlib import ExitStack
from song_range import (BLOCK, RangeDenied, RangeView, byte_interval, copy_verified, media_request)


class SongRangeTests(unittest.TestCase):
    def test_intervals(self):
        self.assertEqual(byte_interval(None, 100), (200, 0, 100))
        self.assertEqual(byte_interval("bytes=7-12", 100), (206, 7, 13))
        self.assertEqual(byte_interval("bytes=90-", 100), (206, 90, 100))
        self.assertEqual(byte_interval("bytes=-12", 100), (206, 88, 100))
        self.assertEqual(byte_interval("bytes=0-999", 100), (206, 0, 100))
        for bad in ("bytes=100-", "bytes=-0", "bytes=7-6", "bytes=0-1,5-9", "bytes=-", "bytes=+1-3"):
            with self.subTest(bad=bad), self.assertRaises(RangeDenied):
                byte_interval(bad, 100)

    def test_browser_gate(self):
        headers = HTTPMessage()
        headers["Host"] = "127.0.0.1:12345"
        headers["Sec-Fetch-Site"] = "same-origin"
        headers["Sec-Fetch-Dest"] = "video"
        path = "/preview-media/" + "a"*64
        self.assertEqual(media_request(headers, 12345, path), ("a"*64, None))
        for key, value in (("Origin", "https://stage.invalid"), ("Cookie", "bad=1"), ("Host", "evil.invalid")):
            headers[key] = value
            with self.assertRaises(RangeDenied):
                media_request(headers, 12345, path)
            del headers[key]
            if key == "Host":
                headers["Host"] = "127.0.0.1:12345"
        with self.assertRaises(RangeDenied):
            media_request(headers, 12345, path+"?file=secret")

    def test_verified_copy_and_bounded_reads(self):
        data = bytes(range(256)) * (BLOCK//128+4)
        digest = hashlib.sha256(data).hexdigest()
        clock = [100.]
        with tempfile.TemporaryDirectory() as root, ExitStack() as stack:
            source, scratch = Path(root)/"source", Path(root)/"scratch"
            source.write_bytes(data)
            with source.open("rb") as inp, scratch.open("xb") as out:
                copy_verified(inp, out, size=len(data), digest=digest, still_allowed=lambda: True)
            self.assertEqual(scratch.read_bytes(), data)
            view = RangeView(deadline=200, clock=lambda: clock[0])
            tokens = [view.add_verified(str(i), mime, stack.enter_context(scratch.open("rb")),
                      size=len(data), digest=digest, still_allowed=lambda: True).rsplit("/", 1)[1]
                      for i, mime in enumerate(("video/mp4", "audio/wav"))]
            with self.assertRaises(RangeDenied):
                view.acquire(tokens[0], None)
            view.authorize_ready()
            with view.acquire(tokens[0], "bytes=11-") as reader, view.acquire(tokens[1], "bytes=-20") as second:
                self.assertEqual(reader.read(), data[11:11+BLOCK])
                self.assertEqual(second.read(), data[-20:])
                with self.assertRaises(RangeDenied):
                    view.acquire(tokens[0], None)
                self.assertFalse(view.close(timeout=0))
                with self.assertRaises(RangeDenied):
                    reader.read()
            self.assertTrue(view.close(timeout=0))
            with self.assertRaises(RangeDenied):
                view.acquire(tokens[0], None)

    def test_hash_cancel_and_expiry(self):
        data = b"sample" * 10
        digest = hashlib.sha256(data).hexdigest()
        clock = [0.]
        with tempfile.TemporaryDirectory() as root, ExitStack() as stack:
            p = Path(root)/"media"; p.write_bytes(data)
            with p.open("rb") as inp, (Path(root)/"bad").open("xb") as out:
                with self.assertRaises(RangeDenied):
                    copy_verified(inp, out, size=len(data), digest=digest, still_allowed=lambda: False)
            view = RangeView(deadline=50, clock=lambda: clock[0])
            with self.assertRaises(RangeDenied):
                view.add_verified("x", "video/mp4", stack.enter_context(p.open("rb")),
                                  size=len(data), digest="0"*64, still_allowed=lambda: True)
            tokens = [view.add_verified(str(i), mime, stack.enter_context(p.open("rb")),
                      size=len(data), digest=digest, still_allowed=lambda: True).rsplit("/", 1)[1]
                      for i,mime in enumerate(("video/mp4","audio/wav"))]
            view.authorize_ready()
            with view.acquire(tokens[0], None) as reader:
                clock[0] = 9; view.refresh()
                clock[0] = 19
                with self.assertRaises(RangeDenied):
                    reader.read()
                with self.assertRaises(RangeDenied):
                    view.refresh()
            self.assertTrue(view.close(timeout=0))


if __name__ == "__main__":
    unittest.main()
