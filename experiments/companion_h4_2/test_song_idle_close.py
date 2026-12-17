"""Only the idle-close delta, after completion gate 49445823912."""
import unittest
from types import SimpleNamespace
import tempfile
from pathlib import Path
from unittest.mock import patch
from composition import IntegratedCeremony,accepted_bridge

ROOT=Path(__file__).resolve().parents[2]

class SongIdleClose(unittest.TestCase):
    def test_idle_only_and_no_unresolved_reservation(self):
        accepted=accepted_bridge(ROOT/"release/companion-h4.1")
        with tempfile.TemporaryDirectory() as d:
            base=SimpleNamespace(p=SimpleNamespace(state=Path(d).resolve(),song_enabled=True),phase="media",channel="a"*64)
            c=IntegratedCeremony(accepted,base,sources=[],frame_adapter=None,mix_worker=None)
            packet=accepted.message(base.channel,"stop",{"reason":"STOP"})
            c.slice=SimpleNamespace(phase="running",preview=SimpleNamespace(closed=True))
            with patch.object(c,"cutoff",return_value=False):
                with self.assertRaises(Exception):c.dispatch(packet)
                c.slice.phase="media";c.slice.preview.closed=False
                with self.assertRaises(Exception):c.dispatch(packet)
                c.slice.preview.closed=True
                with patch("lifecycle.ensure_idle_reservations",side_effect=RuntimeError("unresolved")):
                    with self.assertRaisesRegex(RuntimeError,"unresolved"):c.dispatch(packet)
                self.assertEqual(base.phase,"media")
                self.assertEqual(c.dispatch(packet),accepted.message(base.channel,"session-closed",{}))
                self.assertEqual(base.phase,"session-closed")

if __name__=="__main__":unittest.main()
