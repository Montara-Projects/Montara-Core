"""Mac-only bootstrap delta. Real native runner, synthetic scratch/profile,
no private candidate, external tool admission, pairing, Engine or Mixer.
"""
from pathlib import Path
import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from unittest.mock import patch
import venv
sys.path.insert(0,str(Path(__file__).resolve().parent))
import mac_profile as mac
import mac_prepare as prep
from mac_wheel_plan import load_closure

def reject(fn):
    try:fn()
    except (RuntimeError,OSError,ValueError):return
    raise AssertionError("unexpected Mac admission")

def main():
    mac.guard_platform()
    _,rows=load_closure()
    assert len(rows)==26
    assert all(r["file"].endswith("-any.whl") or r["file"].endswith("_arm64.whl") for r in rows.values())
    assert rows["montara-core"]["bytes"]==130142
    payload=prep.common.payload_paths()
    assert "app/h43/launch.py" in payload and "app/h43/physical.py" in payload
    assert "app/companion_h4_2/owner-bridge.js" not in payload  # one sealed bundle
    local=prep.load("focal_bundle",prep.RECIPE/"experiments/companion_h4_2/local_page.py")
    raw=local.build_local_bundle(prep.RECIPE/"experiments/companion_h4_2")
    assert hashlib.sha256(raw).hexdigest()=="a1ff43b6230b126f1d84ca7711ee2db108360d197fd155bb9620176080c8b3ee"
    assert prep.sha(prep.RECIPE/"experiments/owner_h4_3/owner.js")=="d1dba04929b6c32ddd00011bf2ea4919ea230c7535c9d3fae3dab5f5fc737798"
    print("MAC_SHARED_PAYLOAD=PASS SAME_OWNER_JS SAME_BUNDLE CORE_PIN NATIVE_WHEELS26 NO_WIN32",flush=True)
    old=os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve()/"MontaraV2Lab";prep.newdir(root)
            mac.apfs(root)
            fixture=root/"fixture";prep.newdir(fixture)
            p=fixture/"regular";prep.durable(p,b"x")
            assert mac.checked_inventory(fixture,prep.pkg)["regular"]=={"bytes":1,"sha256":hashlib.sha256(b"x").hexdigest()}
            p.chmod(0o644);reject(lambda:mac.verify_private(p));p.chmod(0o600)
            alias=fixture/"alias";alias.symlink_to(p)
            reject(lambda:mac.checked_inventory(fixture,prep.pkg));alias.unlink()
            os.link(p,alias);reject(lambda:mac.verify_private(p));alias.unlink()
            record={"schema":1,"scope":mac.SCOPE,"runtime_executable":mac.RUNTIME,"tool_paths":mac.TOOLS,
                "tool_versions":{k:"fixture-not-a-provider" for k in mac.TOOLS},
                "trees":{k:{} for k in mac.TREES}}
            for rel in (mac.RUNTIME,*mac.TOOLS.values()):
                folder,name=rel.split("/",1)
                record["trees"][folder][name]={"bytes":1,"sha256":"a"*64}
            record["trees"]["notices"]={n:{"bytes":1,"sha256":"b"*64} for n in mac.REVIEW}
            assert mac.profile_shape(record)==record
            for key,val in (("scope","private-synthetic-windows"),("runtime_executable","/usr/bin/python3"),("schema",True)):
                bad=copy.deepcopy(record);bad[key]=val;reject(lambda:mac.profile_shape(bad))
            bad=copy.deepcopy(record);del bad["trees"]["notices"]["signature-review.json"]
            reject(lambda:mac.profile_shape(bad))
            bad=copy.deepcopy(record);bad["trees"]["runtime"]["../escape"]={"directory":True}
            reject(lambda:mac.profile_shape(bad))
            for path in prep.initial_names(root):assert not path.exists()
            # Exercise the actual final-path copies venv pattern on ARM64,
            # without installing a package, donor or private runtime.
            venv.EnvBuilder(with_pip=False,symlinks=False).create(root/"scratch-venv")
            installed=root/"scratch-venv"
            assert not (installed/"bin/python").is_symlink()
            prep.pkg.inventory(installed,None,normalize=True)
            assert all(not (installed/rel).is_symlink() for rel in prep.pkg.inventory(installed,None))
            output=subprocess.check_output([installed/"bin/python","-I","-B","-c",
                 "import platform,sys; print(platform.machine(),sys.version_info[:3])"],text=True)
            assert output.strip()=="arm64 (3, 12, 10)"
            # Real APFS exclusive create/link and lock; only own scratch.
            state=root/"state";prep.newdir(state);prep.durable(state/"companion.lock",b"0")
            with prep.existing_lock(root):
                reject(lambda: _relock(root))
                assert (state/"companion.lock").read_bytes()==b"0"
            with prep.existing_lock(root):pass
            source=fixture/"source";prep.durable(source,b"1")
            target=fixture/"target";os.link(source,target)
            reject(lambda:os.link(source,target))
            assert target.read_bytes()==b"1"
            target.unlink()
            assert source.stat().st_nlink==1
    finally:os.umask(old)
    print("MAC_PROFILE_DELTA=PASS APFS POSIX_CUSTODY SYMLINK_HARDLINK_MODE_DENIED PROFILE_SHAPE PRIVATE_VENV_COPIES STABLE_FLOCK NO_OVERWRITE NO_PROVIDER_NO_AV_NO_BUILD",flush=True)

def _relock(root):
    with prep.existing_lock(root):raise AssertionError("concurrent lock admitted")

if __name__=="__main__":main()
