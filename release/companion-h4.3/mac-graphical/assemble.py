"""Release-engineering entry; never called by JM or from the unsigned app.

Prepare one exact, signed .app from independently admitted staged inputs.
No provider downloads, key creation, credential, state, WAN, notarization
submission or distribution. Refuses without explicit approved decision.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import zipfile

HERE=Path(__file__).resolve().parent
RECIPE=HERE.parents[2]
SCOPE="private-synthetic-macos-arm64"
def need(ok,msg):
    if not ok:raise RuntimeError(msg)
def sha(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def hexid(v,n):
    return type(v) is str and re.fullmatch("[a-f0-9]{"+str(n)+"}",v) is not None
def read(p):
    need(p.is_file() and not p.is_symlink() and 0<p.stat().st_size<=32*1024**2,"bounded decision")
    def unique(rows):
        result={}
        for k,v in rows:
            need(k not in result,"duplicate metadata")
            result[k]=v
        return result
    return json.loads(p.read_bytes(),object_pairs_hook=unique)
def command(args,cwd=None):
    return subprocess.check_output(list(map(str,args)),cwd=cwd,stderr=subprocess.STDOUT,timeout=300,
        env={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","HOME":str(Path.home()),"LANG":"C","GIT_CONFIG_NOSYSTEM":"1",
             "GIT_CONFIG_GLOBAL":"/dev/null","GIT_OPTIONAL_LOCKS":"0","GIT_TERMINAL_PROMPT":"0"},text=True).strip()
def inventory(seed,revision):
    allowed=("runtime/","media/","git/","notices/","wheels/","checkouts/renderer/","checkouts/engine/",
             "checkouts/mix-wrapper-h43/","checkouts/mixer-h43/","updates/"+revision+"/recipe/")
    exact={"mac-profile.json","updates/"+revision+"/mac-build-decision.json",
           "updates/"+revision+"/song-core-provenance.json",
           "updates/"+revision+"/core-wheel/montara_core-0.1.0-py3-none-any.whl"}
    rows={};directories=[];folded={};total=0
    for parent,dirs,files in os.walk(seed,followlinks=False):
        for name in sorted(dirs+files):
            p=Path(parent)/name;rel=p.relative_to(seed).as_posix();st=p.lstat()
            need(p.resolve(strict=True)==p and not stat.S_ISLNK(st.st_mode),"no symlink seed")
            key=rel.casefold()
            need(key not in folded,"case collision")
            folded[key]=rel
            if stat.S_ISDIR(st.st_mode):
                need(any(x.startswith(rel+"/") or (rel+"/").startswith(x) for x in allowed) or
                     any(x.startswith(rel+"/") for x in exact),"unexpected seed directory")
                directories.append(rel)
                need(len(directories)<=100000,"seed directory budget")
                continue
            need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and
                 (rel in exact or rel.startswith(allowed)) and 0<=st.st_size<=2*1024**3,
                 "unexpected seed member")
            rows[rel]={"bytes":st.st_size,"sha256":sha(p),"executable":bool(st.st_mode&0o111)}
            total+=st.st_size
            need(total<=12*1024**3 and len(rows)<=100000,"seed budget")
    return {"files":rows,"directories":sorted(directories)}
def headroom(seed,revision):
    unpacked=0;compressed=0
    paths=list((seed/"wheels").glob("*.whl"))
    need(len(paths)==25 and not any(p.name.startswith("montara_core-") for p in paths),"Mac dependency wheels")
    paths.append(seed/"updates"/revision/"core-wheel/montara_core-0.1.0-py3-none-any.whl")
    for p in paths:
        compressed+=p.stat().st_size
        with zipfile.ZipFile(p) as z:unpacked+=sum(x.file_size for x in z.infolist())
    return 2*1024**3+2*unpacked+compressed+512*1024**2
def main():
    a=argparse.ArgumentParser(allow_abbrev=False)
    for name in ("seed","output","decision"):a.add_argument("--"+name,type=Path,required=True)
    for name in ("decision-sha256","signing-identity"):a.add_argument("--"+name,required=True)
    a=a.parse_args()
    need(sys.platform=="darwin" and platform.machine()=="arm64" and os.getuid()!=0,"native ordinary release host")
    need(a.seed.resolve(strict=True)==a.seed and a.seed.is_dir() and a.output.is_absolute() and
         a.output.parent.resolve(strict=True)==a.output.parent and a.output.name=="Montara Companion.app" and
         not os.path.lexists(a.output),"exclusive release output")
    need(hexid(a.decision_sha256,64) and sha(a.decision)==a.decision_sha256,"reviewed decision pin")
    d=read(a.decision)
    need(set(d)=={"schema","scope","status","recipe_commit","recipe_tree","profile_sha256","closure_sha256",
                  "team_id","signing_identity","session_authority_public_key","seed_inventory_sha256"} and
         d["schema"]==1 and d["scope"]==SCOPE and d["status"]=="GO_GRAPHICAL_PRIVATE_BUILD" and
         d["signing_identity"]==a.signing_identity and a.signing_identity.startswith("Developer ID Application: ") and
         re.fullmatch("[A-Z0-9]{10}",d["team_id"]) is not None and
         all(hexid(d[k],n) for k,n in (("recipe_commit",40),("recipe_tree",40),("profile_sha256",64),
             ("closure_sha256",64),("seed_inventory_sha256",64))),"separate FER/JM release decision")
    # No key creation or selection by guessing. If the agreed authority key
    # is not present, refuse an actual user delivery build.
    import base64
    need(type(d["session_authority_public_key"]) is str and
         len(base64.b64decode(d["session_authority_public_key"],validate=True))==32,"approved admission verifier")
    rev=d["recipe_commit"];tree=d["recipe_tree"]
    git=Path("/usr/bin/git")
    need(command([git,"-C",RECIPE,"rev-parse","HEAD"])==rev and
         command([git,"-C",RECIPE,"rev-parse","HEAD^{tree}"])==tree and
         not command([git,"-C",RECIPE,"status","--porcelain","--untracked-files=all"]),"exact clean graphical recipe")
    seed_inventory=inventory(a.seed,rev)
    rows=seed_inventory["files"]
    # The approved local synthetic fixture manifest is sealed with the seed,
    # never provided by the remote session signer or synthesized by this tool.
    need("notices/fixture-manifest.json" in rows and not rows["notices/fixture-manifest.json"]["executable"],
         "approved synthetic fixture manifest required")
    canon=lambda x:json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
    need(hashlib.sha256(canon(seed_inventory)).hexdigest()==d["seed_inventory_sha256"] and
         rows["mac-profile.json"]["sha256"]==d["profile_sha256"] and
         rows["updates/"+rev+"/mac-build-decision.json"]["sha256"]==d["closure_sha256"],"reviewed seed pin")
    staged=a.seed/"updates"/rev/"recipe"
    need(command([git,"-C",staged,"rev-parse","HEAD"])==rev and
         command([git,"-C",staged,"rev-parse","HEAD^{tree}"])==tree and
         not command([git,"-C",staged,"status","--porcelain","--untracked-files=all"]),"exact staged recipe")
    # Same protected source and wheel as the private QA assembler; commercial
    # signing/notarization/admission policy is unchanged.
    sys.path.insert(0,str(HERE.parent))
    import song_release as song
    update=a.seed/"updates"/rev
    provenance=song.source_manifest(update/song.PROVENANCE,rows["updates/"+rev+"/"+song.PROVENANCE]["sha256"])
    song.verify_source(provenance,command,git,RECIPE)
    song.verify_wheel(song.wheel_path(update),provenance,RECIPE/"src")
    need(read(update/"mac-build-decision.json")=={"schema":2,"scope":SCOPE,"status":"GO_PRIVATE_BUILD",
         "recipe_commit":rev,"recipe_tree":tree,"profile_sha256":d["profile_sha256"],**song.pins(provenance),
         "baseline_manifest_sha256":None,"baseline_seal_sha256":None},"ordinary Build decision")
    # All embedded binaries must already have been reviewed/signed from
    # inside out; this tool does not rewrite, strip or re-sign donor files.
    manifest={"schema":1,"scope":SCOPE,**{k:d[k] for k in ("recipe_commit","recipe_tree","profile_sha256",
        "closure_sha256","team_id","session_authority_public_key")},"build_headroom_bytes":headroom(a.seed,rev),**seed_inventory}
    os.umask(0o077)
    a.output.mkdir(mode=0o700)
    content=a.output/"Contents";content.mkdir()
    macos=content/"MacOS";macos.mkdir();resources=content/"Resources";resources.mkdir()
    command(["/usr/bin/ditto",HERE/"Info.plist",content/"Info.plist"])
    command(["/bin/sh",HERE/"build-source.sh",macos/"Montara Companion"])
    command(["/usr/bin/ditto",a.seed,resources/"seed"])
    need(inventory(resources/"seed",rev)==seed_inventory,"seed readback")
    with (resources/"release.json").open("xb") as f:
        f.write(canon(manifest));f.flush();os.fsync(f.fileno())
    # Explicit approved Developer ID only, outer signature last. The notary
    # and stapling step are separate release actions, not a local fallback.
    command(["/usr/bin/codesign","--sign",a.signing_identity,"--options","runtime","--timestamp",a.output])
    command(["/usr/bin/codesign","--verify","--deep","--strict",a.output])
    requirement='anchor apple generic and certificate leaf[subject.OU] = "'+d["team_id"]+'" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists'
    command(["/usr/bin/codesign","--verify","--strict","-R="+requirement,a.output])
    print("MAC_GUI_SIGNED_CANDIDATE=PASS NOTARIZATION_PENDING DISTRIBUTION=NO ACTIVATION=NO",flush=True)
if __name__=="__main__":
    try:main()
    except Exception as e:
        print("MAC_GUI_ASSEMBLE_STOP="+type(e).__name__+"; PRESERVE; NO_RETRY",flush=True)
        raise SystemExit(1) from None
