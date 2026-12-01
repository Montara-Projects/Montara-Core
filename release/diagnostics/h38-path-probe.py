"""H3.8 read-only policy and cheap filesystem reproduction. No media or product changes."""
import ast
import ctypes
from ctypes import wintypes
import hashlib
import json
import os
from pathlib import Path
import platform
import sys
import subprocess
import tempfile
from typing import Any
import winreg

assert sys.platform == "win32" and sys.version_info[:3] == (3, 12, 10)
assert os.environ.get("GITHUB_ACTIONS") == "true"
# Read the exact Git object, independently of Windows checkout line endings.
engine = Path(sys.argv[1]).resolve().parent.parent
assert subprocess.check_output(["git", "-C", str(engine), "rev-parse", "HEAD"], text=True).strip() == "9af275b18535005e36bd289a68ceb4a1d2f6c506"
object_id = subprocess.check_output(["git", "-C", str(engine), "rev-parse", "HEAD:core/project.py"], text=True).strip()
assert object_id == "b656aa22e6e94c93227c2dfc559efe1a4422fc2e"
source = subprocess.check_output(["git", "-C", str(engine), "cat-file", "blob", object_id])
blob = hashlib.sha1(b"blob " + str(len(source)).encode() + b"\0" + source).hexdigest()
assert blob == "b656aa22e6e94c93227c2dfc559efe1a4422fc2e", blob
node = next(n for n in ast.parse(source).body
            if isinstance(n, ast.FunctionDef) and n.name == "atomic_write_json")
# Run exact pinned function body with its original stdlib dependencies.
exec(compile(ast.Module(body=[node], type_ignores=[]), "pinned_atomic_write_json", "exec"), globals())
def units(p):
    return len(str(p).encode("utf-16-le")) // 2

def outcome(fn):
    try:
        fn()
        return {"result": "PASS"}
    except OSError as exc:
        return {"result": "OS_ERROR", "class": type(exc).__name__,
                "errno": exc.errno, "winerror": getattr(exc, "winerror", None)}

with open(sys.executable, "rb") as f:
    python_hash = hashlib.file_digest(f, "sha256").hexdigest()
try:
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\FileSystem") as key:
        policy = winreg.QueryValueEx(key, "LongPathsEnabled")[0]
except FileNotFoundError:
    policy = "absent"
print("ENV=" + json.dumps({"python": platform.python_version(), "python_sha256": python_hash,
    "windows": platform.version(), "machine": platform.machine(), "LongPathsEnabled": policy,
    "pinned_project_blob": blob}, sort_keys=True), flush=True)

# The A variant is a documented legacy path control, not the actual CPython code path.
kernel = ctypes.WinDLL("kernel32", use_last_error=True)
create = kernel.CreateFileA
create.argtypes = [ctypes.c_char_p, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                   wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
create.restype = wintypes.HANDLE
close = kernel.CloseHandle
close.argtypes = [wintypes.HANDLE]
close.restype = wintypes.BOOL
invalid = ctypes.c_void_p(-1).value
name = "Montara original quality-youtube-20000101-000000-000000000.recipe.json"
assert len(name) == 70
with tempfile.TemporaryDirectory(prefix="h38-path-", dir=os.environ["RUNNER_TEMP"]) as td:
    root = Path(td).resolve()
    assert root.is_dir()
    results = []
    for expected in (240, 259, 260, 274):
        # Exact target basename, mkstemp adds dot + dot + 8 + .tmp (14).
        parent_len = expected - 1 - len(name) - 14
        padding = parent_len - units(root) - 1
        assert 1 <= padding <= 200, padding
        parent = root / ("p" * padding)
        parent.mkdir()
        target = parent / name
        assert units(target) == expected - 14 and parent.is_dir()
        def atomic():
            atomic_write_json(target, {"fixture": True})
            assert json.loads(target.read_text(encoding="utf-8")) == {"fixture": True}
            target.unlink()
        actual = outcome(atomic)
        control = parent / ("c" * (expected - parent_len - 1))
        assert units(control) == expected
        def direct():
            fd = os.open(control, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.close(fd)
            control.unlink()
        direct_result = outcome(direct)
        handle = create(str(control).encode("ascii"), 0x40000000, 0, None, 1, 0x80, None)
        if handle == invalid:
            ansi = {"result": "OS_ERROR", "winerror": ctypes.get_last_error()}
        else:
            assert close(handle)
            control.unlink()
            ansi = {"result": "PASS"}
        row = {"parent_utf16": parent_len, "parent_exists": parent.is_dir(),
               "target_utf16": units(target), "temp_utf16": expected,
               "pinned_atomic": actual, "direct_os_open": direct_result, "legacy_CreateFileA": ansi}
        print("PATH_CASE=" + json.dumps(row, sort_keys=True), flush=True)
        results.append(row)
    assert results[0]["pinned_atomic"]["result"] == "PASS"
    assert results[0]["direct_os_open"]["result"] == "PASS"
    assert all(r["parent_exists"] for r in results)
print("PATH_PROBE_COMPLETE=PASS; POLICY_UNCHANGED=YES; AV_EXECUTIONS=0; AV_RENDERS=0; PACKAGE_BUILDS=0", flush=True)
