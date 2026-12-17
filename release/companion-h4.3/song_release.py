"""New song distribution provenance, independent of immutable H43 donor.
The digest is supplied by the release authority, not inferred from the file.
The manifest is the same protected server manifest (Efrain), unmodified.
"""
import base64
import csv
from email.parser import BytesParser
import hashlib
import io
import json
from pathlib import PurePosixPath
import re
import stat
import zipfile
import protected_release as historical

WHEEL=historical.WHEEL
PROVENANCE="song-core-provenance.json"
SLOT08="9745c8b12c7eb442f3432c0d6765eeddba35bca5cf17134c68848f2e1c8c463a"
SLOT08_SEAL="7a096bb358d0dd17678216ee683fd21d23497f65d04210989e994df9e99ef200"
APPROVED_SRC_TREE="005aff575218e25c42cd63bbc329734fd67d2f03"

def need(ok,message):
    if not ok:raise RuntimeError(message)

def hexid(v,n):
    return isinstance(v,str) and re.fullmatch("[0-9a-f]{"+str(n)+"}",v) is not None

def source_manifest(path,digest):
    need(hexid(digest,64) and path.is_file() and not path.is_symlink() and
         0<path.stat().st_size<=65536,"external protected provenance required")
    raw=path.read_bytes()
    need(hashlib.sha256(raw).hexdigest()==digest and digest!=historical.MANIFEST_SHA256,"new provenance digest")
    def unique(pairs):
        d={}
        for k,v in pairs:
            need(k not in d,"duplicate provenance key");d[k]=v
        return d
    m=json.loads(raw,object_pairs_hook=unique)
    need(set(m)=={"format","scope","core_commit","core_tree","python","files"} and m["format"]==1 and m["scope"]=="h43-physical-synthetic-attended" and
         m["python"]=="3.12.12" and hexid(m["core_commit"],40) and hexid(m["core_tree"],40) and
         m["core_commit"]!=historical.CORE and m["core_tree"]!=historical.TREE,"new protected Core identity")
    r=m["files"]["wheels/"+WHEEL]
    need(set(r)=={"size","sha256"} and type(r["size"]) is int and 0<r["size"]<=64*1024**2 and
         hexid(r["sha256"],64) and r["sha256"]!=historical.WHEEL_SHA256,"new protected wheel identity")
    return {"core_commit":m["core_commit"],"core_tree":m["core_tree"],"core_manifest_sha256":digest,
            "wheel":{"file":WHEEL,"version":"0.1.0","bytes":r["size"],"sha256":r["sha256"]}}

def verify_source(p,command,git,recipe):
    c=p["core_commit"]
    need(command([git,"-C",recipe,"rev-parse",c+"^{tree}"])==p["core_tree"] and
         command([git,"-C",recipe,"rev-parse",c+":src"])==APPROVED_SRC_TREE and
         command([git,"-C",recipe,"rev-parse",c+":pyproject.toml"])=="873fdff82271499527bbae2b9e79cc126ec8ec13" and
         not command([git,"-C",recipe,"diff","--name-only",c,"HEAD","--","src","pyproject.toml","README.md"]),
         "approved integrated source identity")
    command([git,"-C",recipe,"merge-base","--is-ancestor",c,"HEAD"])

def wheel_path(update):
    return update/"core-wheel"/WHEEL

def verify_wheel(path,p,source=None):
    r=p["wheel"]
    need(path.name==WHEEL and path.is_file() and not path.is_symlink() and
         path.stat().st_size==r["bytes"] and historical.sha(path)==r["sha256"],"new wheel pin")
    d="montara_core-0.1.0.dist-info/"
    with zipfile.ZipFile(path) as z:
        infos=z.infolist()
        need(len(infos)<30000 and sum(i.file_size for i in infos)<64*1024**2,"wheel bounds")
        names=[i.filename for i in infos if not i.is_dir()]
        need(len(infos)==len({i.filename for i in infos}),"duplicate wheel path")
        for i in infos:
            n=i.filename.rstrip("/")
            q=PurePosixPath(n)
            need(not q.is_absolute() and ".." not in q.parts and q.as_posix()==n and
                 "\\" not in n and ":" not in n and not n.endswith(".pyc") and
                 stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG,stat.S_IFDIR),"invalid wheel member")
        payload={n for n in names if n.startswith("montara_core/")}
        need(payload and set(names)==payload|{n for n in names if n.startswith(d)},"wheel payload closure")
        if source is not None:
            expected={f.relative_to(source).as_posix():f for f in (source/"montara_core").rglob("*") if f.is_file()}
            need(payload==set(expected) and all(z.read(n)==f.read_bytes() for n,f in expected.items()),"wheel exact approved source")
        rp=d+"RECORD";seen=set()
        for row in csv.reader(io.StringIO(z.read(rp).decode("utf-8"))):
            need(len(row)==3 and row[0] in names and row[0] not in seen,"wheel RECORD entry")
            seen.add(row[0])
            if row[0]==rp:need(row[1:]==["",""],"wheel RECORD self");continue
            b=z.read(row[0]);h=base64.urlsafe_b64encode(hashlib.sha256(b).digest()).decode().rstrip("=")
            need(row[1:]==["sha256="+h,str(len(b))],"wheel RECORD identity")
        need(seen==set(names),"wheel RECORD closure")
        meta=BytesParser().parsebytes(z.read(d+"METADATA"))
        wheel=BytesParser().parsebytes(z.read(d+"WHEEL"))
        need(meta.get_all("Name")==["montara-core"] and meta.get_all("Version")==["0.1.0"] and
             len(meta.get_all("Requires-Dist",[]))==1 and
             all(req.replace(" ","").replace("'","\"").lower()=='pyjwt[crypto]==2.15.1;extra=="oidc"' for req in meta.get_all("Requires-Dist",[])) and
             wheel.get_all("Root-Is-Purelib")==["true"] and wheel.get_all("Tag")==["py3-none-any"],
             "wheel metadata/pure tag")

def pins(p):
    return {k:p[k] for k in ("core_commit","core_tree","core_manifest_sha256")}

def verify_slot_manifest(m,p):
    r=p["wheel"]
    need(all(m[k]==v for k,v in pins(p).items()) and m["wheels"]["montara-core"]==r and
         m["files"]["wheels/"+WHEEL]=={k:r[k] for k in ("bytes","sha256")} and
         m["files"]["app/h43/"+PROVENANCE]["sha256"]==p["core_manifest_sha256"] and
         m["compatibility"]["capabilities"]==["lifecycle.v1","mix.pcm.v1","export.stage-frame-v1","song.full.v1"],
         "new song installed manifest identity")
