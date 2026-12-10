"""Mac-specific private profile admission for the common H4.3 launcher.
An externally approved profile digest is required; this module never obtains
or approves a provider, relaxes Gatekeeper or installs external tools.
"""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import shutil
import stat
import subprocess
import sys

SCOPE="private-synthetic-macos-arm64"
RUNTIME="runtime/bin/python3.12"
TOOLS={"ffmpeg":"media/ffmpeg","ffprobe":"media/ffprobe","git":"git/bin/git"}
TREES=("runtime","media","git","notices")
REVIEW=("provenance.json","dylib-review.json","license-review.json","signature-review.json")
PROFILE_FIELDS={"schema","scope","runtime_executable","tool_paths","tool_versions","trees"}
def need(ok,msg):
    if not ok:raise RuntimeError(msg)
def sha(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def hex64(s):return isinstance(s,str) and re.fullmatch(r"[a-f0-9]{64}",s) is not None
def read(p):
    verify_private(p)
    need(p.is_file() and 0<p.stat().st_size<=8*1024**2,"bounded private metadata")
    def unique(pairs):
        result={}
        for k,v in pairs:
            need(k not in result,"duplicate metadata")
            result[k]=v
        return result
    return json.loads(p.read_bytes(),object_pairs_hook=unique)
def verify_private(p):
    p=Path(p)
    need(p.is_absolute() and p.resolve(strict=True)==p,"canonical private path")
    for item in (p,*p.parents):
        need(not stat.S_ISLNK(item.lstat().st_mode),"symlink ancestor")
    s=p.lstat()
    need(s.st_uid==os.getuid() and not s.st_mode&0o077 and
         (stat.S_ISDIR(s.st_mode) or stat.S_ISREG(s.st_mode) and s.st_nlink==1),"private POSIX custody")
    return p
def private_dir(p):
    p=verify_private(p)
    need(p.is_dir() and stat.S_IMODE(p.stat().st_mode)==0o700,"private directory")
    # Deny extended ACL on the directory that protects its descendants.
    # No chmod/ACL repair on a caller's existing directories.
    line=subprocess.check_output(["/bin/ls","-lde",str(p)],text=True,timeout=10).splitlines()
    need(len(line)==1 and not line[0].split()[0].endswith("+"),"extended ACL")
    return p
def guard_platform():
    need(sys.platform=="darwin" and platform.machine()=="arm64" and os.getuid()!=0 and
         sys.version_info[:3]==(3,12,10) and sys.flags.isolated and sys.flags.dont_write_bytecode,
         "ordinary isolated native CPython3.12.10 ARM64")
    need(int(platform.mac_ver()[0].split(".")[0])>=14,"macOS14 required")
    translated=subprocess.run(["/usr/sbin/sysctl","-n","sysctl.proc_translated"],capture_output=True,text=True,timeout=10)
    # Apple's sysctl may be absent on a native process; machine ARM64 is
    # already mandatory. Never accept a positive translation indicator.
    need((translated.returncode==0 and translated.stdout.strip()=="0") or
         (translated.returncode!=0 and not translated.stdout.strip() and
          "unknown oid" in translated.stderr.lower()),"native process required")
def apfs(root):
    private_dir(root)
    device=subprocess.check_output(["/bin/df","-P",str(root)],text=True,timeout=10).splitlines()[-1].split()[0]
    need(re.fullmatch(r"/dev/disk[0-9]+(?:s[0-9]+)*",device) is not None,"local device")
    fs=plistlib.loads(subprocess.check_output(["/usr/sbin/diskutil","info","-plist",device],timeout=10))
    need(fs["FilesystemType"]=="apfs","local APFS required")
def profile_shape(p):
    need(type(p) is dict and set(p)==PROFILE_FIELDS and type(p["schema"]) is int and p["schema"]==1 and
         p["scope"]==SCOPE and p["runtime_executable"]==RUNTIME and p["tool_paths"]==TOOLS and
         type(p["trees"]) is dict and set(p["trees"])==set(TREES) and
         type(p["tool_versions"]) is dict and set(p["tool_versions"])==set(TOOLS),"Mac profile shape")
    for name,value in p["tool_versions"].items():
        need(isinstance(value,str) and 0<len(value)<=512 and "\n" not in value and "\r" not in value,
             "tool version identity")
    for name,rows in p["trees"].items():
        need(type(rows) is dict and rows and len(rows)<=30000 and "installed.json" not in rows,"profile inventory shape")
        for rel,row in rows.items():
            # inventory is always recomputed, not traversed from caller strings.
            need(isinstance(rel,str) and not Path(rel).is_absolute() and ".." not in Path(rel).parts and
                 type(row) is dict and (set(row)=={"directory"} and row["directory"] is True or
                 set(row)=={"bytes","sha256"} and type(row["bytes"]) is int and row["bytes"]>=0 and hex64(row["sha256"])),
                 "profile inventory row")
    for rel in (RUNTIME,*TOOLS.values()):
        parent,sub=rel.split("/",1)
        need("sha256" in p["trees"][parent].get(sub,{}),"profile executable pin")
    need(all("sha256" in p["trees"]["notices"].get(n,{}) for n in REVIEW),"profile review files")
    return p
def clean_environment(root):
    # No user's V1, DYLD/Python/PIP/Git injection or global defaults.
    for k in tuple(os.environ):
        if k.startswith(("DYLD_","LD_","PYTHON","PIP_","GIT_")) or k in (
                "BROWSER","VIRTUAL_ENV","__PYVENV_LAUNCHER__","SDKROOT","MACOSX_DEPLOYMENT_TARGET",
                "SSL_CERT_FILE","SSL_CERT_DIR","REQUESTS_CA_BUNDLE","CURL_CA_BUNDLE"):
            del os.environ[k]
    home=root/"home" if (root/"home").is_dir() else root
    temp=root/"tmp" if (root/"tmp").is_dir() else root
    private_dir(home);private_dir(temp)
    os.environ.update(PATH=os.pathsep.join(map(str,(root/"media",root/"runtime/bin",root/"git/bin",
                   Path("/usr/bin"),Path("/bin"),Path("/usr/sbin"),Path("/sbin")))),
        HOME=str(home),TMPDIR=str(temp),TEMP=str(temp),TMP=str(temp),
        XDG_CONFIG_HOME=str(home/".config"),XDG_CACHE_HOME=str(home/".cache"),
        GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL=os.devnull,GIT_OPTIONAL_LOCKS="0",
        GIT_CONFIG_COUNT="1",GIT_CONFIG_KEY_0="core.autocrlf",GIT_CONFIG_VALUE_0="false",
        GIT_EXEC_PATH=str(root/"git/bin"),
        GIT_TERMINAL_PROMPT="0",PIP_CONFIG_FILE=os.devnull,PIP_NO_INDEX="1",PIP_DISABLE_PIP_VERSION_CHECK="1",
        PYTHONDONTWRITEBYTECODE="1")
def checked_inventory(folder,pkg):
    private_dir(folder)
    need(not os.path.lexists(folder/"installed.json"),"unexpected profile seal")
    rows=pkg.inventory(folder,None)
    for rel in rows:
        verify_private(folder/rel)
    return rows
def private_base(root):
    # CPython venv may report the base via the normalized python/python3
    # aliases rather than python3.12. All three are independently pinned
    # regular files in the exact private runtime; never trust a name alone.
    base=verify_private(root/RUNTIME)
    actual=verify_private(Path(sys._base_executable))
    allowed={root/"runtime/bin"/n for n in ("python","python3","python3.12")}
    need(actual in allowed and sha(actual)==sha(base) and
         Path(sys.base_prefix).resolve()==root/"runtime" and
         Path(sys.base_exec_prefix).resolve()==root/"runtime" and os.access(base,os.X_OK),
         "exact private base interpreter")
    return base

def admit(root,expected,pkg):
    guard_platform();apfs(root)
    need(root.name=="MontaraV2Lab" and hex64(expected),"private root/profile pin")
    path=verify_private(root/"mac-profile.json")
    need(sha(path)==expected,"approved profile digest")
    profile=profile_shape(read(path))
    for name in TREES:
        folder=root/name
        need(folder.stat().st_dev==root.stat().st_dev and checked_inventory(folder,pkg)==profile["trees"][name],
             "private profile inventory changed")
    base=private_base(root)
    clean_environment(root)
    tools={}
    for name,rel in TOOLS.items():
        p=verify_private(root/rel)
        need(os.access(p,os.X_OK) and Path(shutil.which(name) or "").resolve()==p,"private tool resolution")
        args=[p,"--version" if name=="git" else "-version"]
        value=pkg.command(args).splitlines()[0]
        need(value==profile["tool_versions"][name],"private tool version")
        tools[name]={"file":rel,"bytes":p.stat().st_size,"sha256":sha(p),"version":value}
    runtime={"platform":"darwin","machine":"arm64","python":"3.12.10","python_sha256":sha(base)}
    return profile,runtime,tools
def mapped_images(root,slot,expected_sndfile):
    """Check actual dyld images, not merely an installed dylib name."""
    import soundfile
    dyld=ctypes.CDLL(None)
    dyld._dyld_image_count.restype=ctypes.c_uint32
    dyld._dyld_get_image_name.argtypes=[ctypes.c_uint32]
    dyld._dyld_get_image_name.restype=ctypes.c_char_p
    snd=set()
    for i in range(dyld._dyld_image_count()):
        raw=dyld._dyld_get_image_name(i)
        need(raw is not None,"dyld image identity")
        p=Path(os.fsdecode(raw))
        need(p.is_absolute(),"dyld absolute image")
        if "libsndfile" in p.name.lower():snd.add(p.resolve())
        # OS shared cache paths need not exist as independent disk files.
        if p.is_relative_to("/usr/lib") or p.is_relative_to("/System/Library"):continue
        real=p.resolve(strict=True)
        need(real==p and (real.is_relative_to(root/"runtime") or real.is_relative_to(slot)),
             "native image outside private profile")
        verify_private(real)
    need(snd=={expected_sndfile} and soundfile.__libsndfile_version__=="1.2.2" and
         sha(expected_sndfile)=="e9fd4d76bc457dcfb956617e8d467df85087ce069747fccd78e1e702d8629c14",
         "MIX mapped Mac libsndfile identity")
