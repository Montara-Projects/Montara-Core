"""The private PBS donor uses @executable_path/../lib/libpython3.12.dylib.
A --copies venv moves the executable, not that dependency. Copy the exact
already admitted library into its final relative location before ensurepip.
No install_name_tool, resigning, global paths, environment injection or links.
"""
import hashlib
import os
from pathlib import Path
import shutil
import stat

def need(ok,msg):
    if not ok:raise RuntimeError(msg)
def sha(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def create(base,target,command):
    base,target=Path(base),Path(target)
    source=base.parent.parent/"lib/libpython3.12.dylib"
    need(base.resolve(strict=True)==base and base.is_file() and base.name=="python3.12" and
         source.resolve(strict=True)==source and source.is_file() and source.stat().st_nlink==1 and
         not os.path.lexists(target) and target.parent.resolve(strict=True)==target.parent,
         "exact private relocatable runtime and exclusive venv")
    expected=sha(source)
    command([base,"-I","-B","-m","venv","--copies","--without-pip",target])
    library=target/"lib/libpython3.12.dylib"
    need(library.parent.resolve(strict=True)==library.parent and not os.path.lexists(library),"exclusive venv dylib")
    with source.open("rb") as inp,library.open("xb") as out:
        shutil.copyfileobj(inp,out,1024*1024);out.flush();os.fsync(out.fileno())
    library.chmod(0o600)
    need(sha(library)==expected and sha(source)==expected and library.stat().st_nlink==1,"private dylib copy")
    py=target/"bin/python"
    need(py.resolve(strict=True)==py and py.is_file(),"private venv executable")
    command([py,"-I","-B","-m","ensurepip","--upgrade","--default-pip"])
    need(not any(p.is_symlink() for p in target.rglob("*")),"no venv symlink")
    return py
