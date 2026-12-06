#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
test "$#" = 3
src=$(realpath -e "$1"); root=$(realpath -e "$2"); py=$(realpath -e "$3")
test "$(id -u)" != 0
pin=5895e883e21d3cb3e59f154c832cb8e6016428a1
tree=94c8678e72a21401975fdcf080f8e67a0df61945
test "$(git -C "$src" rev-parse "$pin^{tree}")" = "$tree"
export SOURCE_DATE_EPOCH=$(git -C "$src" show -s --format=%ct "$pin")
export PYTHONHASHSEED=0 TZ=UTC
echo SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH"
recipe="$src/release/wan-h4.3/core-package"
bash -n "$recipe/prepare.sh"
bash -n "$recipe/install.sh"
bash "$recipe/prepare.sh" "$src" "$pin" "$tree" "$py" "$root/wheels" "$root/bundle"
sha=$(sha256sum "$root/bundle/manifest.json" | cut -d' ' -f1)
bash "$recipe/install.sh" "$root/bundle" "$sha" "$pin" "$tree" "$py" "$root/slot"
"$root/slot/venv/bin/python" -I -B - "$root" <<'PY'
import ast,json,sys
from pathlib import Path
root=Path(sys.argv[1]);bundle=root/"bundle";slot=root/"slot"
p=slot/"experiments/remote_h39_pilot/core_start_h43.py"
ast.parse(p.read_text())
assert p.read_bytes()==(bundle/"experiments/remote_h39_pilot/core_start_h43.py").read_bytes()
print("H43_PACKAGE_MANIFEST="+(bundle/"manifest.json").read_text().strip())
for name,path in (("bundle",bundle),("slot",slot),("wheelhouse",root/"wheels")):
    regular=[p for p in path.rglob("*") if p.is_file() and not p.is_symlink()]
    print("H43_SIZE="+json.dumps({"kind":name,"regular_files":len(regular),"logical_bytes":sum(p.stat().st_size for p in regular)},sort_keys=True))
PY
mkdir "$root/test"
"$root/slot/venv/bin/python" -I -B "$src/qa/h43-protected-93/startup.py" "$root/slot" "$src" "$root/test"
