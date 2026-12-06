#!/usr/bin/env bash
# Exact recipe reuse; no host configuration, no DB, CA, service, render or artifact upload.
set -Eeuo pipefail
umask 077
test "$#" = 3
test "$(id -u)" != 0
src=$(realpath -e "$1"); root=$(realpath -e "$2"); py=$(realpath -e "$3")
pin=25c3a0457dee9c0132a019fb272e8953cca53fcd
tree=02adf074fa7926b54aa8c7400f81a3efa679615f
test "$(git -C "$src" rev-parse "$pin^{tree}")" = "$tree"
test "$(git -C "$src" rev-parse "$pin:release/manifests/h2.7-python-lock.json")" = 81731b789adba706f2971e3260e56345f2b0381c
export SOURCE_DATE_EPOCH=$(git -C "$src" show -s --format=%ct "$pin")
export PYTHONHASHSEED=0 TZ=UTC
echo SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH"
recipe="$src/release/wan-h3.10a/core-package"
bash "$recipe/prepare.sh" "$src" "$pin" "$tree" "$py" "$root/wheels" "$root/bundle-a"
bash "$recipe/prepare.sh" "$src" "$pin" "$tree" "$py" "$root/wheels" "$root/bundle-b"
cmp "$root/bundle-a/manifest.json" "$root/bundle-b/manifest.json"
diff -qr "$root/bundle-a" "$root/bundle-b"
sha=$(sha256sum "$root/bundle-a/manifest.json" | cut -d' ' -f1)
echo H43_REPRODUCIBLE_BUNDLE_BYTE_EQUAL=PASS MANIFEST_SHA256="$sha"
bash "$recipe/install.sh" "$root/bundle-a" "$sha" "$pin" "$tree" "$py" "$root/slot"
"$root/slot/venv/bin/python" -I -B - "$root" <<'PY'
import ast,hashlib,json,sys,os
from pathlib import Path
import montara_core
from montara_core.bootstrap.core import build_core
from montara_core.bootstrap.channel import create_remote_channel_server
from montara_core.adapters.sqlite_core import SQLiteCoreStore
from montara_core.api.authenticated import create_authenticated_server
import inspect
root=Path(sys.argv[1]);slot=root/"slot";bundle=root/"bundle-a"
assert Path(montara_core.__file__).resolve().is_relative_to(slot/"venv")
assert "enable_mix" in inspect.signature(build_core).parameters
assert "enable_frame_recipes" in inspect.signature(build_core).parameters
# Material difference in accepted implementation, tested without any DB creation.
absent=root/"never-created.db"
try:
    SQLiteCoreStore(absent, enable_companion=True,enable_channel=True,
        enable_lifecycle=True,enable_invitations=True,
        pairing_scope=("https://montara.test","h43-physical"),
        reopen_identity=(0,0),enable_frame_recipes=True,enable_mix=True)
except ValueError as ex:
    assert str(ex)=="MIX requires isolated frame laboratory"
else:
    raise AssertionError("MIX reopened despite current explicit guard")
assert not absent.exists()
assert not list(slot.rglob("*.db"))
assert not list(slot.rglob("*.sqlite"))
manifest=json.loads((bundle/"manifest.json").read_text())
print("H43_WHEEL_IMPORT_AND_MIX_REOPEN_REFUSAL=PASS DB_CREATED=0 LISTENERS_CREATED=0")
print("H43_BUNDLE_MANIFEST="+json.dumps(manifest,sort_keys=True,separators=(",",":")))
for name,base in (("bundle",bundle),("slot",slot),("wheelhouse",root/"wheels")):
    regular=[p for p in base.rglob("*") if p.is_file() and not p.is_symlink()]
    print("H43_SIZE="+json.dumps({"kind":name,"regular_files":len(regular),"logical_bytes":sum(p.stat().st_size for p in regular)},sort_keys=True))
print("H43_CORE_CANDIDATE_ONLY=PASS ACTIVATION=STOP_MIX_REOPEN_NOT_SUPPORTED")
PY
