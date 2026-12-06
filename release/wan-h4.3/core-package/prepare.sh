#!/usr/bin/env bash
# Build offline in a private, isolated scratch. Does NOT deploy or start Core.
# Usage: bash prepare.sh SOURCE COMMIT TREE PRIVATE_PYTHON WHEELHOUSE NEW_BUNDLE
set -euo pipefail
umask 077
export LC_ALL=C.UTF-8 PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1 PIP_CONFIG_FILE=/dev/null PIP_NO_INDEX=1 PIP_DISABLE_PIP_VERSION_CHECK=1
unset PYTHONPATH PYTHONHOME PIP_INDEX_URL PIP_EXTRA_INDEX_URL PIP_TRUSTED_HOST
test "$#" = 6
test "$(id -u)" != 0
src=$(realpath -e -- "$1"); pin=$2; tree=$3; py=$(realpath -e -- "$4"); wh=$(realpath -e -- "$5")
[[ "$pin" =~ ^[0-9a-f]{40}$ && "$tree" =~ ^[0-9a-f]{40}$ ]]
test "$(git -C "$src" rev-parse "$pin^{commit}")" = "$pin"
test "$(git -C "$src" rev-parse "$pin^{tree}")" = "$tree"
test "$("$py" -I -c 'import sys; print(sys.version.split()[0])')" = 3.12.12
test "$(uname -m)" = x86_64
test -d "$wh"
out=$(realpath -m -- "$6")
test "$out" = "$6"
test ! -e "$out" && test ! -L "$out"
paths=(README.md pyproject.toml src/montara_core release/manifests/h2.7-python-lock.json experiments/remote_h39_pilot/core_start_h43.py experiments/remote_h39_pilot/persistent_issuer.py experiments/remote_h39_credentials/issuer.py experiments/owner_h4_3/index.html experiments/owner_h4_3/montara.css experiments/owner_h4_3/mix-levels.js experiments/owner_h4_3/frame-editor.js experiments/owner_h4_3/owner.js)
for p in "${paths[@]}"; do git -C "$src" cat-file -e "$pin:$p"; done
# Trusted exact reviewed tree. No working-tree edits or untracked inputs.
git -C "$src" ls-tree -r "$pin" -- "${paths[@]}" | awk '$1!="100644" && $1!="100755" {bad=1} END{exit bad}'
scratch=$(mktemp -d "$(dirname -- "$out")/.h43-core-build.XXXXXXXX")
mkdir "$scratch/source" "$out" "$out/wheels"
# On any failure preserve scratch and partial output; never overwrite/retry in place.
git -C "$src" archive --format=tar "$pin" "${paths[@]}" | tar -xf - -C "$scratch/source"
"$py" -I - "$scratch/source/release/manifests/h2.7-python-lock.json" "$scratch" "$out" <<'PY'
import json,sys
from pathlib import Path
lock=json.loads(Path(sys.argv[1]).read_text())
assert lock["python"]=="3.12.12"
assert lock["build"]==["setuptools==75.8.2","wheel==0.45.1"]
assert lock["oidc_additions"]==["PyJWT==2.15.1","cryptography==50.0.2","cffi==2.1.1","pycparser==3.12"]
Path(sys.argv[2],"build.lock").write_text(lock["build_lock"])
Path(sys.argv[3],"oidc.lock").write_text(lock["oidc_lock"])
PY
"$py" -I -m venv "$scratch/build"
bp="$scratch/build/bin/python"
"$bp" -I -m pip --isolated install --no-index --no-deps --require-hashes --find-links "$wh" -r "$scratch/build.lock"
"$bp" -I -m pip --isolated download --no-index --no-deps --only-binary=:all: --require-hashes --find-links "$wh" -r "$out/oidc.lock" -d "$out/wheels"
"$bp" -I -m pip --isolated wheel --no-index --no-deps --no-build-isolation --wheel-dir "$out/wheels" "$scratch/source"
for p in "${paths[@]:4}"; do
  mkdir -p "$out/$(dirname "$p")"
  cp -- "$scratch/source/$p" "$out/$p"
done
"$py" -I - "$scratch/source" "$out" "$pin" "$tree" <<'PY'
from pathlib import Path
import hashlib,json,sys,zipfile
source,out=map(Path,sys.argv[1:3])
def sha(b): return hashlib.sha256(b).hexdigest()
wheels=list((out/"wheels").glob("montara_core-*.whl"));assert len(wheels)==1
wheel=wheels[0]
expected={p.relative_to(source/"src").as_posix():p.read_bytes() for p in (source/"src/montara_core").rglob("*") if p.is_file()}
with zipfile.ZipFile(wheel) as z:
    names=[n for n in z.namelist() if n.startswith("montara_core/") and not n.endswith("/")]
    assert len(names)==len(set(names)) and set(names)==set(expected)
    assert all(z.read(n)==raw for n,raw in expected.items())
assert len(list((out/"wheels").glob("*.whl")))==5
(out/"runtime.lock").write_text((out/"oidc.lock").read_text()+"montara-core[oidc]==0.1.0 --hash=sha256:"+sha(wheel.read_bytes())+"\n")
files={p.relative_to(out).as_posix():{"size":p.stat().st_size,"sha256":sha(p.read_bytes())} for p in sorted(out.rglob("*")) if p.is_file()}
manifest={"format":1,"scope":"h43-physical-synthetic-attended","core_commit":sys.argv[3],"core_tree":sys.argv[4],"python":"3.12.12","files":files}
raw=(json.dumps(manifest,sort_keys=True,separators=(",",":"))+"\n").encode()
(out/"manifest.json").write_bytes(raw)
print("MANIFEST_SHA256="+sha(raw))
print("CORE_PACKAGE_BUILT_NO_STATE_NO_CREDENTIALS=PASS")
PY
