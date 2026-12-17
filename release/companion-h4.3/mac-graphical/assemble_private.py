"""QA-only assembler, no Developer ID impersonation, no distribution.
Release engineering entry. The final archive must be authenticated outside
the app before execution; ad hoc signing is integrity only. No OS overrides.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import platform
import plistlib
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from assemble import (HERE,RECIPE,SCOPE,need,sha,hexid,read,command,inventory,headroom)
from private_media import expected_rows
sys.path.insert(0,str(HERE.parent))
import song_release as song

def canonical(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
def expected_inventory(seed,rev):
    observed=inventory(seed,rev)
    need("media" in observed["directories"] and not any(
        p.startswith("media/") for p in (*observed["files"],*observed["directories"])),"no redistributed media")
    profile=read(seed/"mac-profile.json")
    need(profile["trees"]["media"]==expected_rows(),"approved external media profile")
    for n,row in expected_rows().items():
        observed["files"]["media/"+n]={**row,"executable":True}
    return observed
def main():
    a=argparse.ArgumentParser(allow_abbrev=False)
    for n in ("seed","output","decision"):a.add_argument("--"+n,type=Path,required=True)
    a.add_argument("--decision-sha256",required=True)
    a=a.parse_args()
    need(sys.platform=="darwin" and platform.machine()=="arm64" and os.getuid()!=0,"native ordinary release host")
    need(a.seed.resolve(strict=True)==a.seed and a.seed.is_dir() and a.output.is_absolute() and
         a.output.parent.resolve(strict=True)==a.output.parent and a.output.name=="Montara Companion QA.app"
         and not os.path.lexists(a.output),"exclusive QA output")
    need(hexid(a.decision_sha256,64) and sha(a.decision)==a.decision_sha256,"reviewed QA decision pin")
    d=read(a.decision)
    need(set(d)=={"schema","scope","status","recipe_commit","recipe_tree","profile_sha256","closure_sha256",
                  "session_authority_public_key","seed_inventory_sha256","delivery_authentication"} and
         d["schema"]==2 and d["scope"]==SCOPE and d["status"]=="GO_PRIVATE_QA_BUILD" and
         d["delivery_authentication"]=="INDEPENDENT_APPROVED_ARCHIVE_REQUIRED" and
         all(hexid(d[k],n) for k,n in (("recipe_commit",40),("recipe_tree",40),("profile_sha256",64),
             ("closure_sha256",64),("seed_inventory_sha256",64))) and
         len(base64.b64decode(d["session_authority_public_key"],validate=True))==32,"separate QA release decision")
    rev=d["recipe_commit"];tree=d["recipe_tree"]
    for folder in (RECIPE,a.seed/"updates"/rev/"recipe"):
        need(command(["/usr/bin/git","-C",folder,"rev-parse","HEAD"])==rev and
             command(["/usr/bin/git","-C",folder,"rev-parse","HEAD^{tree}"])==tree and
             not command(["/usr/bin/git","-C",folder,"status","--porcelain","--untracked-files=all"]),"exact clean recipe")
    inv=expected_inventory(a.seed,rev);rows=inv["files"]
    need(hashlib.sha256(canonical(inv)).hexdigest()==d["seed_inventory_sha256"] and
         rows["mac-profile.json"]["sha256"]==d["profile_sha256"] and
         rows["updates/"+rev+"/mac-build-decision.json"]["sha256"]==d["closure_sha256"] and
         "notices/fixture-manifest.json" in rows and not rows["notices/fixture-manifest.json"]["executable"],"approved seed pins")
    update=a.seed/"updates"/rev
    provenance=song.source_manifest(update/song.PROVENANCE,rows["updates/"+rev+"/"+song.PROVENANCE]["sha256"])
    song.verify_source(provenance,command,"/usr/bin/git",RECIPE)
    song.verify_wheel(song.wheel_path(update),provenance,RECIPE/"src")
    need(read(update/"mac-build-decision.json")=={"schema":2,"scope":SCOPE,"status":"GO_PRIVATE_BUILD",
         "recipe_commit":rev,"recipe_tree":tree,"profile_sha256":d["profile_sha256"],**song.pins(provenance),
         "baseline_manifest_sha256":None,"baseline_seal_sha256":None},"ordinary Build decision")
    manifest={"schema":2,"scope":SCOPE,"team_id":"",**{k:d[k] for k in ("recipe_commit","recipe_tree","profile_sha256",
        "closure_sha256","session_authority_public_key")},"build_headroom_bytes":headroom(a.seed,rev)+256*1024**2,**inv}
    os.umask(0o077)
    a.output.mkdir(mode=0o700)
    content=a.output/"Contents";content.mkdir()
    macos=content/"MacOS";macos.mkdir();resources=content/"Resources";resources.mkdir()
    info=plistlib.loads((HERE/"Info.plist").read_bytes())
    info.update(CFBundleIdentifier="com.montara.companion.privateqa",CFBundleDisplayName="Montara Companion QA")
    with (content/"Info.plist").open("xb") as f:plistlib.dump(info,f)
    # Distinct compile-time mode; the commercial build-source.sh is untouched.
    command(["/usr/bin/xcrun","swiftc","-swift-version","5","-target","arm64-apple-macos14.0","-O",
             "-D","MONTARA_PRIVATE_QA",*[HERE/x for x in ("Release.swift","Session.swift","Private.swift","App.swift")],
             "-o",macos/"Montara Companion"])
    command(["/usr/bin/ditto",a.seed,resources/"seed"])
    need(expected_inventory(resources/"seed",rev)==inv,"seed readback")
    with (resources/"release.json").open("xb") as f:
        f.write(canonical(manifest));f.flush();os.fsync(f.fileno())
    command(["/usr/bin/codesign","--sign","-",a.output])
    command(["/usr/bin/codesign","--verify","--deep","--strict",a.output])
    print("MAC_PRIVATE_QA_CANDIDATE=PASS AD_HOC_INTEGRITY_ONLY EXTERNAL_AUTHENTICATION_PENDING DISTRIBUTION=NO",flush=True)
if __name__=="__main__":
    try:main()
    except Exception as e:
        print("MAC_PRIVATE_QA_ASSEMBLE_STOP="+type(e).__name__+"; PRESERVE; NO_RETRY",flush=True)
        raise SystemExit(1) from None
