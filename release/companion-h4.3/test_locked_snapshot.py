"""Only the physically observed self-lock conflict; real Windows byte locks.
No install/build, network, Mixer, Engine or media.
"""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import native_fs
from lifecycle import installation_lock,private
import prepare

REPO=Path(__file__).resolve().parents[2]
selector=prepare.load("h310_selector_test",REPO/"release/companion-h3.10-wan/selector.py")

class LockedSnapshot(unittest.TestCase):
    def test_native_lock_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()/"fixture"
            native_fs.make_private(root)
            state=root/"state";experiment=root/"experiment"
            for p in (state,experiment):native_fs.make_private(p)
            lock=state/"companion.lock"
            lock.write_bytes(b"0");native_fs.own_new(lock)
            journal=state/"journal.json";journal.write_bytes(b"one");native_fs.own_new(journal)
            proof=experiment/"proof.json";proof.write_bytes(b"evidence");native_fs.own_new(proof)
            initial=lock.stat()
            original=selector.state_snapshot(root)
            self.assertEqual(original["state/companion.lock"],hashlib.sha256(b"0").hexdigest())
            script="""import sys
from pathlib import Path
from lifecycle import installation_lock,private
try:
    with installation_lock(private(Path(sys.argv[1]))): print("ACQUIRED")
except OSError:
    print("DENIED")
    sys.exit(23)
"""
            def contender():
                return subprocess.run([sys.executable,"-B","-c",script,str(state)],
                    capture_output=True,text=True,timeout=20)
            with installation_lock(private(state)):
                with self.assertRaises(PermissionError):selector.state_snapshot(root)
                # The fixed path must never ask selector.sha to read lock.
                old_sha=selector.sha
                def guard(p):
                    if p==lock:raise AssertionError("locked byte read")
                    return old_sha(p)
                with patch.object(selector,"sha",side_effect=guard):
                    before=prepare.locked_state_snapshot(root,selector,native_fs)
                    self.assertEqual(before["state/companion.lock"][:5],
                        ("locked-metadata-v1",initial.st_dev,initial.st_ino,1,1))
                    self.assertEqual({k:v for k,v in before.items() if k!="state/companion.lock"},
                        {k:v for k,v in original.items() if k!="state/companion.lock"})
                    self.assertEqual(prepare.locked_state_snapshot(root,selector,native_fs),before)
                    c=contender();self.assertEqual((c.returncode,c.stdout.strip()),(23,"DENIED"),c.stderr)
                    journal.write_bytes(b"two")
                    self.assertNotEqual(prepare.locked_state_snapshot(root,selector,native_fs),before)
                    journal.write_bytes(b"one")
                    proof.write_bytes(b"changed")
                    self.assertNotEqual(prepare.locked_state_snapshot(root,selector,native_fs),before)
                    proof.write_bytes(b"evidence")
                    self.assertEqual(prepare.locked_state_snapshot(root,selector,native_fs),before)
            c=contender();self.assertEqual((c.returncode,c.stdout.strip()),(0,"ACQUIRED"),c.stderr)
            final=lock.stat()
            self.assertEqual((initial.st_dev,initial.st_ino,initial.st_size,initial.st_mtime_ns),
                             (final.st_dev,final.st_ino,final.st_size,final.st_mtime_ns))
            self.assertEqual(selector.state_snapshot(root),original)
            print("H43_SELF_LOCK_REPRO=PASS FIXED_SNAPSHOT=PASS SECOND_PROCESS_DENIED=PASS RELEASE=PASS STATE_CHANGE_DETECTED=PASS LOCK_IDENTITY=PASS BUILD=0 AV=0 MIX=0 NETWORK=0")
if __name__=="__main__":unittest.main(verbosity=2)
