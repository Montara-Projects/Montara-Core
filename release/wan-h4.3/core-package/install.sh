#!/usr/bin/env bash
# Install ONLY into a new private scratch/final slot under the dedicated non-root UID.
# Usage: bash install.sh BUNDLE MANIFEST_SHA CORE_COMMIT CORE_TREE PRIVATE_PYTHON NEW_SLOT
# No initialization, configuration, activation, host service or network.
set -euo pipefail
umask 077
export LC_ALL=C.UTF-8 PYTHONDONTWRITEBYTECODE=1 PIP_CONFIG_FILE=/dev/null PIP_NO_INDEX=1 PIP_DISABLE_PIP_VERSION_CHECK=1
unset PYTHONPATH PYTHONHOME PIP_INDEX_URL PIP_EXTRA_INDEX_URL PIP_TRUSTED_HOST
test "$#" = 6
test "$(id -u)" != 0
test "$(uname -m)" = x86_64
bundle=$(realpath -e -- "$1"); manifest_sha=$2; pin=$3; tree=$4; py=$(realpath -e -- "$5"); slot=$(realpath -m -- "$6")
test "$slot" = "$6" && test ! -e "$slot" && test ! -L "$slot"
test "$("$py" -I -c 'import sys; print(sys.version.split()[0])')" = 3.12.12
"$py" -I - "$bundle" "$manifest_sha" "$pin" "$tree" <<'PY'
from pathlib import Path
import hashlib,json,sys
b=Path(sys.argv[1]);p=b/"manifest.json"
assert p.is_file() and not p.is_symlink() and p.stat().st_size<=65536
raw=p.read_bytes()
assert hashlib.sha256(raw).hexdigest()==sys.argv[2]
m=json.loads(raw)
assert m["format"]==1 and m["scope"]=="h43-physical-synthetic-attended" and m["python"]=="3.12.12"
assert m["core_commit"]==sys.argv[3] and m["core_tree"]==sys.argv[4]
files={}
for p in b.rglob("*"):
    assert not p.is_symlink()
    if p.is_dir(): continue
    assert p.is_file()
    rel=p.relative_to(b).as_posix()
    if rel=="manifest.json": continue
    assert p.stat().st_size<=64*1024**2
    files[rel]={"size":p.stat().st_size,"sha256":hashlib.sha256(p.read_bytes()).hexdigest()}
assert files==m["files"]
assert set(files)-{n for n in files if n.startswith("wheels/") and n.endswith(".whl")}=={"oidc.lock","runtime.lock","experiments/remote_h39_pilot/core_start_h43.py","experiments/remote_h39_pilot/persistent_issuer.py","experiments/remote_h39_credentials/issuer.py","experiments/owner_h4_3/index.html","experiments/owner_h4_3/montara.css","experiments/owner_h4_3/mix-levels.js","experiments/owner_h4_3/frame-editor.js","experiments/owner_h4_3/owner.js"}
assert len(files)==15
PY
mkdir "$slot"
# Source bundle privately retained and not mutable during installation.
cp -R -- "$bundle/experiments" "$slot/experiments"
cp -- "$bundle/manifest.json" "$bundle/runtime.lock" "$slot/"
"$py" -I -m venv "$slot/venv"
p="$slot/venv/bin/python"
"$p" -I -m pip --isolated install --no-index --no-deps --require-hashes --find-links "$bundle/wheels" -r "$bundle/runtime.lock"
"$p" -I -m pip check
"$p" -I -B -c 'import montara_core,jwt,cryptography'
# No config/profile, DB, CA or listener. CLI smoke remains a QA gate at final pin.
echo CORE_SLOT_INSTALLED_NO_STATE=PASS
