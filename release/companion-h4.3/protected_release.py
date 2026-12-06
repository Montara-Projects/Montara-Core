"""Exact protected Core release identity, independent of recipe HEAD."""
import hashlib
import json

CORE="5895e883e21d3cb3e59f154c832cb8e6016428a1"
TREE="94c8678e72a21401975fdcf080f8e67a0df61945"
MANIFEST_SHA256="25ce2b486a9632622324ff0bf1e69c51d9d3b191bd972546bbe922aa46691a0f"
WHEEL="montara_core-0.1.0-py3-none-any.whl"
WHEEL_BYTES=130142
WHEEL_SHA256="4bf80e34cb3a97283dd86ddd121e3ad6189a6e779f3de5f8c12f3834c15ee79b"
WHEEL_ROW={"version":"0.1.0","file":WHEEL,"bytes":WHEEL_BYTES,"sha256":WHEEL_SHA256}
FILE_ROW={"bytes":WHEEL_BYTES,"sha256":WHEEL_SHA256}

def need(ok,message):
    if not ok:raise RuntimeError(message)

def sha(path):
    with path.open("rb") as stream:return hashlib.file_digest(stream,"sha256").hexdigest()

def verify_source(command,git,recipe):
    need(command([git,"-C",recipe,"rev-parse",CORE+"^{tree}"])==TREE and
         not command([git,"-C",recipe,"diff","--name-only",CORE,"HEAD","--","src","pyproject.toml","README.md"]),
         "Core source changed from protected release")
    command([git,"-C",recipe,"merge-base","--is-ancestor",CORE,"HEAD"])

def verify_provenance(path):
    need(path.is_file() and 0<path.stat().st_size<=65536 and sha(path)==MANIFEST_SHA256,
         "Efrain protected manifest pin")
    m=json.loads(path.read_bytes())
    need(m["core_commit"]==CORE and m["core_tree"]==TREE and
         m["scope"]=="h43-physical-synthetic-attended" and
         m["files"]["wheels/"+WHEEL]=={"size":WHEEL_BYTES,"sha256":WHEEL_SHA256},
         "protected manifest identity")

def verify_plan(plan):
    need(plan["core_commit"]==CORE and plan["core_tree"]==TREE and
         plan["core_manifest_sha256"]==MANIFEST_SHA256 and plan["core_wheel"]==WHEEL_ROW,
         "protected wheel plan identity")

def verify_wheel(path):
    need(path.name==WHEEL and path.is_file() and path.stat().st_size==WHEEL_BYTES and sha(path)==WHEEL_SHA256,
         "protected Core wheel pin")

def verify_slot_manifest(m):
    need(m["core_commit"]==CORE and m["core_tree"]==TREE and
         m["core_manifest_sha256"]==MANIFEST_SHA256 and
         m["wheels"]["montara-core"]==WHEEL_ROW and
         m["files"]["wheels/"+WHEEL]==FILE_ROW,
         "protected Core installed manifest identity")
