"""Only new Mac closure and native preconditions, no old AV/lifecycle gates."""
from pathlib import Path
import copy
import json
import sys
import platform
import tempfile
import hashlib
from mac_wheel_plan import closure,check_wheels,load_closure,NATIVE_DELTA,HERE

def reject(fn):
    try:fn()
    except RuntimeError:return
    raise AssertionError("unexpected admission")

def main():
    plan=json.loads((HERE/"wheel-plan.json").read_bytes())
    rows=closure(plan)
    assert len(rows)==23 and set(NATIVE_DELTA).isdisjoint(rows)
    assert rows["soundfile"]["file"].endswith("_arm64.whl") and "pywin32" not in rows
    assert rows["montara-core"]["sha256"]==plan["core_wheel"]["sha256"]
    assert sum(x["bytes"] for x in rows.values())>36699032
    bad=copy.deepcopy(plan);bad["mac_mixer_closure"][0]["sha256"]="a"*64
    reject(lambda:closure(bad))
    bad=copy.deepcopy(plan);bad["mac_mixer_closure"][1]["file"]="bad-win_amd64.whl"
    reject(lambda:closure(bad))
    reject(lambda:closure(plan,{}))
    bad={k:{"file":v,"version":plan["historical"][k]["version"],"bytes":1,"sha256":"a"*64}
         for k,v in NATIVE_DELTA.items()}
    bad["pillow"]["file"]=plan["historical"]["pillow"]["file"]
    reject(lambda:closure(plan,bad))
    with tempfile.TemporaryDirectory() as d:
        folder=Path(d).resolve();p=folder/"fixture.whl"
        fixture={"fixture":{"file":p.name,"bytes":3,"sha256":hashlib.sha256(b"abc").hexdigest()}}
        assert check_wheels(folder,fixture,allow_missing=True)==["fixture"]
        reject(lambda:check_wheels(folder,fixture))
        p.write_bytes(b"abc");assert check_wheels(folder,fixture)==[]
        p.write_bytes(b"bad");reject(lambda:check_wheels(folder,fixture))
        p.unlink();p.symlink_to(folder/"absent");reject(lambda:check_wheels(folder,fixture))
    _,locked=load_closure(require_complete=False)
    assert len(locked) in (23,26)
    assert sys.platform=="darwin" and platform.machine()=="arm64" and sys.version_info[:3]==(3,12,10)
    print("MAC_WHEEL_PLAN=PASS NATIVE_ARM64 EXACT_COMMON22 PROTECTED_CORE1 WIN_WHEELS_DENIED WRONG_HASH_DENIED NO_AV NO_BUILD",flush=True)
if __name__=="__main__":main()
