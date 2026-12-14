"""Private Mac QA: local approved pair first, direct upstream only if absent.
No global install, PATH probing, arbitrary executable, shell, or AV changes.
The authenticated release pins the same two bytes as the profile.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import re
import stat
import subprocess
import sys
import tempfile
import time
import zipfile

BASE="https://ffmpeg.martin-riedl.de/download/macos/arm64/1795207104_9.1"
PINS={
 "ffmpeg":(66848272,"bc18dd239c4e699e080f0d92d3707004a160da54e12f8d4946e4145080143d40",
           28623086,"1f66e9a690a7f1c9e60b012379f8869c11818d1797f45b21dbb2f2564ba61ae1"),
 "ffprobe":(66656944,"9f0f5582b5d59c26279309b71fa8d7e2cec23910a2dfb0212e6724f2e18a521d",
            28541295,"6ef2df5f575042923a28537ab37adf936f28bf3e7b85de23a1447ed447ec1dbd")
}
TEAM="KU3N25YGLU"
class Refused(RuntimeError): pass
def need(ok):
    if not ok: raise Refused("private media refused")
def sha(p):
    with p.open("rb") as f: return hashlib.file_digest(f,"sha256").hexdigest()
def expected_rows():
    return {name:{"bytes":v[0],"sha256":v[1]} for name,v in PINS.items()}
def exact_file(p,size,digest):
    s=p.lstat()
    need(stat.S_ISREG(s.st_mode) and not s.st_mode&0o022 and s.st_size==size
         and p.resolve(strict=True)==p and sha(p)==digest)
def private(p,*,directory):
    s=p.lstat()
    need(p.resolve(strict=True)==p and s.st_uid==os.getuid() and s.st_mode&0o077==0
         and (stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode) and s.st_nlink==1))
def command(args,home,*,timeout=30):
    env={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","HOME":str(home),"TMPDIR":str(home),"LANG":"C","LC_ALL":"C"}
    r=subprocess.run(list(map(str,args)),cwd=home,env=env,stdin=subprocess.DEVNULL,
                     capture_output=True,timeout=timeout,check=True)
    need(len(r.stdout)<=2*1024*1024 and len(r.stderr)<=2*1024*1024)
    return r.stdout.decode("utf-8","strict")
def candidates(home):
    # Not PATH, Spotlight, shell startup, recursive scans, V1, or caller paths.
    for prefix,bin_path in ((Path("/opt/homebrew"),Path("/opt/homebrew/bin")),
                            (Path("/usr/local"),Path("/usr/local/bin")),
                            (Path("/opt/local"),Path("/opt/local/bin")),
                            (home/"bin",home/"bin"),(home/".local/bin",home/".local/bin")):
        yield prefix,bin_path
def local_pair(home,locations=None):
    for prefix,folder in (candidates(home) if locations is None else locations):
        try:
            canonical=prefix.resolve(strict=True)
            need(canonical==prefix)
            pair={}
            for name,(size,digest,_,__) in PINS.items():
                p=(folder/name).resolve(strict=True)
                need(p.is_relative_to(canonical))
                for parent in (p,*p.parents):
                    s=parent.lstat()
                    need(s.st_uid in (0,os.getuid()) and not stat.S_ISLNK(s.st_mode) and not s.st_mode&0o022)
                exact_file(p,size,digest)
                need(os.access(p,os.X_OK))
                pair[name]=p
            return pair
        except (OSError,RuntimeError,ValueError):
            continue
    return None

def download(name,target):
    # Native system TLS trust (private PBS need not ship a CA bundle).
    # No curlrc, proxy or redirects; bound the streamed response independently.
    _,__,size,digest=PINS[name]
    url=BASE+"/"+name+".zip"
    env={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","HOME":str(target.parent),"LANG":"C","LC_ALL":"C"}
    argv=["/usr/bin/curl","--disable","--fail","--silent","--show-error",
          "--proto","=https","--noproxy","*","--connect-timeout","20","--max-time","180",
          "--max-filesize",str(size),"--output","-",url]
    with target.open("xb") as out, subprocess.Popen(argv,env=env,cwd=target.parent,
            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as source:
        try:
            total=0
            while chunk:=source.stdout.read(1024*1024):
                total+=len(chunk);need(total<=size);out.write(chunk)
            need(source.wait(timeout=5)==0)
            out.flush();os.fsync(out.fileno())
        except BaseException:
            if source.poll() is None:source.kill()
            raise
    exact_file(target,size,digest)

def extract(name,archive,dst):
    size,digest,zip_size,zip_digest=PINS[name]
    exact_file(archive,zip_size,zip_digest)
    with zipfile.ZipFile(archive) as z:
        rows=z.infolist()
        need(len(rows)==1)
        row=rows[0];mode=row.external_attr>>16
        need(row.filename==name and not row.is_dir() and row.file_size==size
             and not row.flag_bits&1 and stat.S_IFMT(mode) in (0,stat.S_IFREG))
        with z.open(row) as source, dst.open("xb") as out:
            count=0
            while chunk:=source.read(1024*1024):
                count+=len(chunk);need(count<=size);out.write(chunk)
            out.flush();os.fsync(out.fileno())
    exact_file(dst,size,digest)
    dst.chmod(0o700)

def inspect(name,path,home):
    size,digest,_,__=PINS[name]
    exact_file(path,size,digest)
    need(command(["/usr/bin/lipo","-archs",path],home).strip()=="arm64")
    command(["/usr/bin/codesign","--verify","--strict",
             '-R=anchor apple generic and certificate leaf[subject.OU] = "'+TEAM+'" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists',path],home)
    libs=command(["/usr/bin/otool","-L",path],home).splitlines()[1:]
    need(bool(libs) and all(line.strip().split(" (",1)[0].startswith(("/usr/lib/","/System/Library/")) for line in libs))
def version(name,path,home):
    row=command([path,"-version"],home).splitlines()[0]
    need(re.match("^"+name+r" version 9\.1(?:\s|[-+]|$)",row) is not None)
    return row
def capabilities(pair,home):
    # New tiny synthetic dependency capability check, not Montara AV tests.
    ff=pair["ffmpeg"];fp=pair["ffprobe"]
    enc=command([ff,"-hide_banner","-encoders"],home)
    filters=command([ff,"-hide_banner","-filters"],home)
    need(all(re.search(r"\b"+n+r"\b",enc) for n in ("libx264","aac","pcm_s16le")))
    need(all(re.search(r"\b"+n+r"\b",filters) for n in
             ("scale","fps","format","atrim","asetpts","adelay","apad","afade","aresample","concat")))
    with tempfile.TemporaryDirectory(dir=home,prefix="cap-") as tmp:
        target=Path(tmp)/"cap.mp4"
        command([ff,"-nostdin","-hide_banner","-loglevel","error","-f","lavfi","-i","color=c=black:s=64x64:r=30",
                 "-f","lavfi","-i","sine=frequency=440:sample_rate=48000","-t","0.2",
                 "-c:v","libx264","-pix_fmt","yuv420p","-c:a","aac","-ac","2","-ar","48000",
                 "-n",target],home,timeout=20)
        p=json.loads(command([fp,"-v","error","-show_streams","-of","json",target],home))
        v=[x for x in p["streams"] if x["codec_type"]=="video"];a=[x for x in p["streams"] if x["codec_type"]=="audio"]
        need(len(v)==len(a)==1 and v[0]["codec_name"]=="h264" and v[0]["pix_fmt"]=="yuv420p"
             and a[0]["codec_name"]=="aac" and a[0]["sample_rate"]=="48000" and a[0]["channels"]==2)
        command([ff,"-nostdin","-v","error","-xerror","-i",target,"-f","null","-"],home,timeout=20)

def acquire(root,home,versions,*,locations=None):
    media=root/"media";private(media,directory=True)
    need(not list(media.iterdir()))
    pair=local_pair(home,locations)
    local=pair is not None
    with tempfile.TemporaryDirectory(dir=root,prefix="private-media-") as tmp:
        staging=Path(tmp)
        for name in PINS:
            dst=staging/name
            if local:
                # ditto preserves quarantine and xattrs; never mutate source.
                command(["/usr/bin/ditto",pair[name],dst],staging,timeout=60)
                dst.chmod(0o700)
            else:
                archive=staging/(name+".zip")
                download(name,archive)
                extract(name,archive,dst)
                command(["/usr/bin/xattr","-w","com.apple.quarantine",
                         "0081;"+format(int(time.time()),"x")+";Montara Companion;",dst],staging)
            private(dst,directory=False)
            need(len(command(["/bin/ls","-le",dst],staging).splitlines())==1)
            inspect(name,dst,staging)
        selected={name:staging/name for name in PINS}
        for name,p in selected.items():
            need(version(name,p,staging)==versions[name])
        capabilities(selected,staging)
        # Exclusive publication of verified bytes. No overwrite or repair.
        for name,p in selected.items():
            dst=media/name
            os.link(p,dst,follow_symlinks=False);p.unlink()
            private(dst,directory=False)
            exact_file(dst,*PINS[name][:2])
        fd=os.open(media,os.O_RDONLY|os.O_DIRECTORY)
        try:
            try:os.fsync(fd)
            except OSError as e:
                if e.errno!=22:raise
        finally:os.close(fd)
    return "PASS_LOCAL" if local else "PASS_PROVIDER"

def main():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--root",type=Path,required=True)
    parser.add_argument("--home",type=Path,required=True)
    parser.add_argument("--profile-sha256",required=True)
    a=parser.parse_args()
    need(sys.platform=="darwin" and platform.machine()=="arm64" and os.getuid()!=0 and
         sys.flags.isolated and sys.flags.dont_write_bytecode and sys.version_info[:3]==(3,12,10))
    home=Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
    need(a.home==home and a.root==home/"Library/Application Support/MontaraV2Lab")
    private(a.root,directory=True)
    profile=a.root/"mac-profile.json";private(profile,directory=False)
    need(0<profile.stat().st_size<=8*1024**2 and sha(profile)==a.profile_sha256)
    value=json.loads(profile.read_bytes())
    need(value["trees"]["media"]==expected_rows())
    print("MAC_PRIVATE_MEDIA="+acquire(a.root,home,value["tool_versions"]),flush=True)
if __name__=="__main__":
    try:main()
    except Exception:
        print("MAC_PRIVATE_MEDIA=STOP PRESERVE NO_GLOBAL_INSTALL",flush=True)
        raise SystemExit(1) from None
