"""Native Mac wheel closure derived from the accepted H4.3 plan.

No network, package install, build, state or credentials here. Missing native
rows must be acquired and reviewed separately, never borrowed from Windows.
"""
import json
from pathlib import Path
import re
import hashlib

HERE=Path(__file__).resolve().parent
NATIVE_DELTA={
    "cryptography": "cryptography-50.0.2-cp311-abi3-macosx_11_0_arm64.whl",
    "opencv-python-headless": "opencv_python_headless-4.11.0.86-cp37-abi3-macosx_13_0_arm64.whl",
    "pillow": "pillow-13.0.0-cp312-cp312-macosx_11_0_arm64.whl",
}
def need(ok,reason):
    if not ok:raise RuntimeError(reason)

def sha(path):
    with path.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()

def row(name,value):
    f=value["file"].removeprefix("wheels/")
    need(re.fullmatch(r"[A-Za-z0-9_.+-]+\.whl",f) is not None and
         type(value["bytes"]) is int and 0<value["bytes"]<=200*1024**2 and
         re.fullmatch(r"[0-9a-f]{64}",value["sha256"]) is not None and
         value["version"],"invalid wheel row")
    return {"name":name,"file":f,"version":value["version"],"bytes":value["bytes"],"sha256":value["sha256"]}

def closure(plan,delta=None,*,core_row=None):
    """One exact name/version per distribution, no Windows wheel fallback."""
    common={**plan["historical"],**plan["additional"]}
    need("pywin32" in common and len(common)==26,"ordinary H43 wheel closure")
    common.pop("pywin32")
    known={}
    for entry in plan["mac_mixer_closure"]:
        name=entry["name"]
        need(name in common and name not in known and entry["version"]==common[name]["version"],"Mac closure identity")
        v=row(name,entry)
        need(v["file"].endswith("-any.whl") or v["file"].endswith("_arm64.whl"),"Mac wheel platform")
        if v["file"].endswith("-any.whl"):
            need(v==row(name,common[name]),"universal wheel identity")
        known[name]=v
    need(len(known)==16 and plan["mac_abi"]["loaded_native_sha256"]==
         next(e["native"]["_soundfile_data/libsndfile_arm64.dylib"] for e in plan["mac_mixer_closure"] if e["name"]=="soundfile"),
         "Mac MIX ABI identity")
    for name,value in common.items():
        if name in known:continue
        if name in NATIVE_DELTA:
            need(not value["file"].endswith("-any.whl"),"native delta changed")
        else:
            v=row(name,value)
            need(v["file"].endswith("-any.whl"),"unreviewed native delta")
            known[name]=v
    need(set(common)-set(known)==set(NATIVE_DELTA) and len(known)==22,"Mac delta identity")
    if delta is not None:
        need(type(delta) is dict and set(delta)==set(NATIVE_DELTA),"Mac delta incomplete")
        for name,value in delta.items():
            need(type(value) is dict and set(value)=={"file","version","bytes","sha256"} and
                 value["file"]==NATIVE_DELTA[name] and value["version"]==common[name]["version"],
                 "Mac delta identity")
            known[name]=row(name,value)
    core=row("montara-core",plan["core_wheel"] if core_row is None else core_row)
    need(core["file"]=="montara_core-0.1.0-py3-none-any.whl","protected Core wheel")
    known["montara-core"]=core
    return dict(sorted(known.items()))

def load_closure(*,require_complete=True,core_row=None):
    plan=json.loads((HERE/"wheel-plan.json").read_bytes())
    p=HERE/"mac-wheel-delta.json"
    delta=json.loads(p.read_bytes()) if p.is_file() else None
    need(not require_complete or delta is not None,"Mac native delta not yet reviewed")
    return plan,closure(plan,delta,core_row=core_row)

def check_wheels(folder,rows,*,allow_missing=False):
    """Read only the explicitly pinned basenames. Never scan another home."""
    missing=[]
    for name,value in rows.items():
        p=folder/value["file"]
        if not p.exists() and not p.is_symlink():
            missing.append(name);continue
        need(p.is_file() and not p.is_symlink() and p.resolve()==p and
             p.stat().st_size==value["bytes"] and sha(p)==value["sha256"],"wheel bytes differ")
    need(allow_missing or not missing,"private wheelhouse incomplete")
    return missing

if __name__=="__main__":
    plan,rows=load_closure(require_complete=False)
    print(json.dumps({"known_wheels":len(rows),"known_bytes":sum(x["bytes"] for x in rows.values()),
                      "missing_native_pins":sorted(set(NATIVE_DELTA)-set(rows)),
                      "AV":0,"BUILD":0},sort_keys=True))
