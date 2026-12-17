"""Native picker and private exact-byte custody for the first 2+2 song.

No browser path, upload, ACL normalization of originals or codec conversion.
The initial picker authorizes local preparation, not registration/AV jobs.
"""
import ctypes
from contextlib import contextmanager, ExitStack
from fractions import Fraction
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import time
import wave

KINDS=("video","video","audio","audio")
MIB=1024**2
MAX_FRAMES=23400
MAX_ENDPOINT=86400*30


def native_picker(kind):
    if kind not in KINDS:raise ValueError("picker kind")
    title="Selecciona una cámara MP4/MOV" if kind=="video" else "Selecciona una pista WAV PCM"
    if sys.platform=="win32":
        from ctypes import wintypes as w
        class OPENFILENAMEW(ctypes.Structure):
            _fields_=[("lStructSize",w.DWORD),("hwndOwner",w.HWND),("hInstance",w.HINSTANCE),
              ("lpstrFilter",w.LPCWSTR),("lpstrCustomFilter",w.LPWSTR),("nMaxCustFilter",w.DWORD),
              ("nFilterIndex",w.DWORD),("lpstrFile",w.LPWSTR),("nMaxFile",w.DWORD),
              ("lpstrFileTitle",w.LPWSTR),("nMaxFileTitle",w.DWORD),("lpstrInitialDir",w.LPCWSTR),
              ("lpstrTitle",w.LPCWSTR),("Flags",w.DWORD),("nFileOffset",w.WORD),("nFileExtension",w.WORD),
              ("lpstrDefExt",w.LPCWSTR),("lCustData",ctypes.c_ssize_t),("lpfnHook",ctypes.c_void_p),
              ("lpTemplateName",w.LPCWSTR),("pvReserved",ctypes.c_void_p),("dwReserved",w.DWORD),("FlagsEx",w.DWORD)]
        buf=ctypes.create_unicode_buffer(32768)
        dialog=OPENFILENAMEW()
        dialog.lStructSize=ctypes.sizeof(dialog)
        dialog.lpstrFilter=("Cámara H264 (*.mp4;*.mov)\0*.mp4;*.mov\0\0" if kind=="video"
                            else "Pista PCM (*.wav)\0*.wav\0\0")
        dialog.nFilterIndex=1;dialog.lpstrFile=ctypes.cast(buf,w.LPWSTR);dialog.nMaxFile=len(buf)
        dialog.lpstrTitle=title
        # EXPLORER, FILEMUSTEXIST, PATHMUSTEXIST, NOCHANGEDIR,
        # DONTADDTORECENT, NOFOLLOWLINKS; no multiple selection.
        dialog.Flags=0x80000|0x1000|0x800|0x8|0x02000000|0x00100000
        dll=ctypes.WinDLL("comdlg32",use_last_error=True)
        dll.GetOpenFileNameW.argtypes=[ctypes.POINTER(OPENFILENAMEW)]
        dll.GetOpenFileNameW.restype=w.BOOL
        if not dll.GetOpenFileNameW(ctypes.byref(dialog)):
            if dll.CommDlgExtendedError():raise OSError("native picker unavailable")
            return None
        return buf.value
    if sys.platform=="darwin":
        script='try\nset f to choose file with prompt "'+title+'"\nreturn POSIX path of f\non error number -128\nreturn ""\nend try'
        proc=subprocess.run(["/usr/bin/osascript","-e",script],capture_output=True,timeout=120,check=True)
        return proc.stdout.decode("utf-8").rstrip("\r\n") or None
    raise OSError("ordinary native picker required")


def choose_four():
    """Isolate the modal picker in a bounded child of the private interpreter."""
    paths=[]
    for kind in KINDS:
        result=subprocess.run([sys.executable,"-I","-B",str(Path(__file__).resolve()),"--pick",kind],
             capture_output=True,timeout=135,check=True,
             **({"creationflags":subprocess.CREATE_NO_WINDOW} if sys.platform=="win32" else {}))
        if len(result.stdout)>131072:raise ValueError("picker response")
        raw=json.loads(result.stdout)
        if raw is None:return None
        if type(raw) is not str or not raw:raise ValueError("picker response")
        paths.append(Path(raw))
    return paths


def selection_budget(sizes):
    """Conservative coexistence: exact custody + staging + largest phase."""
    if len(sizes)!=4 or any(type(n) is not int or n<=0 for n in sizes):raise ValueError("original sizes")
    custody=sum(sizes)
    master=320*MIB
    preview=sum(sizes[:2])+master+128*MIB
    export=sum(sizes[:2])+master+6*2*1024**3+256*MIB+128*MIB
    mix=sum(sizes[2:])+1024**3+8*master+128*MIB
    return custody+max(preview,export,mix)


def phase_margin(frames):
    if type(frames) is not int or not 1<=frames<=MAX_FRAMES:raise ValueError("song frames")
    return (4*frames+29)//30+300+120


@contextmanager
def selected_read(path):
    """Read-only user-selected regular source; do not weaken private scratch ACL.

    Windows denies write/delete sharing while copying; macOS checks the
    selected owner's descriptor and fingerprints. Same-user adversaries
    remain outside the established local trust model.
    """
    from client import check
    from montara_core.adapters.native_engine_process import plain_path
    check(path.is_absolute() and path.resolve(strict=True)==path and plain_path(path),
          "selected source must be canonical, no aliases or reparse")
    before=path.lstat()
    check(stat.S_ISREG(before.st_mode) and before.st_nlink==1,"selected regular original")
    if os.name=="nt":
        import native_fs as nf
        import msvcrt
        check(ctypes.windll.kernel32.GetDriveTypeW(str(path.anchor))==3,"local fixed volume required")
        import win32api
        check(win32api.GetVolumeInformation(str(path.anchor))[4].upper()=="NTFS","local NTFS original")
        h,info=nf._open(path,nf.win32con.GENERIC_READ,nf.win32con.FILE_SHARE_READ,
                    nf.win32con.OPEN_EXISTING,nf.win32con.FILE_ATTRIBUTE_NORMAL)
        try:
            sd=nf.win32security.GetSecurityInfo(h,nf.win32security.SE_FILE_OBJECT,nf.win32security.OWNER_SECURITY_INFORMATION)
            check(nf.sid_text(sd.GetSecurityDescriptorOwner())==nf.sid_text(nf.current_sid()) and
                  info[7]==1 and not info[0]&nf.win32con.FILE_ATTRIBUTE_DIRECTORY,"selected owner/identity")
            fd=msvcrt.open_osfhandle(h.Detach(),os.O_RDONLY|os.O_BINARY)
        except BaseException:
            h.Close();raise
    else:
        check(before.st_uid==os.getuid(),"selected original owner")
        if sys.platform=="darwin":
            import plistlib
            device=subprocess.check_output(["/bin/df","-P",str(path)],text=True,timeout=10).splitlines()[-1].split()[0]
            fs=plistlib.loads(subprocess.check_output(["/usr/sbin/diskutil","info","-plist",device],timeout=10))
            check(fs.get("FilesystemType")=="apfs","local APFS original")
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as stream:
        actual=os.fstat(stream.fileno())
        check(stat.S_ISREG(actual.st_mode) and actual.st_nlink==1 and
              (actual.st_dev,actual.st_ino,actual.st_size)==(before.st_dev,before.st_ino,before.st_size),"selected source changed")
        yield stream
        check(plain_path(path) and path.resolve(strict=True)==path and
              (path.stat().st_dev,path.stat().st_ino)==(actual.st_dev,actual.st_ino),"selected source path changed")


def probe_units(path,kind,adapter):
    """Use pinned AV probe and PCM parser. Exact final used PTS is checked
    again by the existing Engine; metadata is not export authority."""
    from client import check
    if kind=="audio":
        from mix_pcm import pcm_info
        info=pcm_info(path)
        check(info["sample_rate"]==48000 and info["channels"] in (1,2) and
              info["sample_width"] in (2,3) and 1600<=info["frames"]<=48000*86400,"PCM16/24 48k mono/stereo")
        return info["frames"]
    from montara_core.adapters import zucker_engine as av
    check(adapter.admit()=="export.stage-frame-v1","pinned media adapter")
    info=av._probe(path,"-show_streams","-show_format",timeout=30)
    streams=[v for v in info["streams"] if v["codec_type"]=="video"]
    check(len(streams)==1,"one camera stream")
    v=streams[0]
    duration=Fraction(v["duration_ts"])*Fraction(v["time_base"])*30
    check(duration.denominator==1 and 1<=duration<=MAX_ENDPOINT,"integer camera duration")
    # Existing AV eligibility and decoded prefix checks, not a second render.
    av._check_camera(path,0,exact_end_frame=1,song_timeout=30)
    return int(duration)


def select_song_sources(physical,adapter,*,picker=choose_four,probe=probe_units):
    from client import check
    from lifecycle import private,read,write,installation_lock,binding_id,ensure_idle_reservations
    from local import regular,exclusive,mkdir_at,sync_dir,hash_stream,fingerprint,file_identity
    state=private(physical.state);assoc=private(state.path/binding_id(physical.scope))
    directory=assoc.path/"song-inputs"
    allowed=lambda:time.time()<physical.close_at-5 and not physical.stop_event.is_set() and time.monotonic()<physical.mono_until-5
    with installation_lock(state):
        ensure_idle_reservations(state)
        if os.path.lexists(directory):
            scratch=private(directory)
            # If preparation died, do not erase or regenerate selected IDs.
            receipt=read(scratch,"complete.json")
            check(receipt["scope"]==physical.scope and len(receipt["sources"])==4,"retained selection")
            results=[];meta=[]
            for row,kind in zip(receipt["sources"],KINDS,strict=True):
                check(row["kind"]==kind and allowed(),"retained selection scope")
                path=scratch.path/row["filename"]
                with scratch.open() as fd,regular(fd,row["filename"]) as f:
                    check(hash_stream(f,limit=physical.original_budget)==(row["sha256"],row["size_bytes"]),"retained source bytes changed")
                results.append((path,kind,row["sha256"],row["size_bytes"]))
                meta.append({k:row[k] for k in ("name","kind","sha256","size_bytes","units")})
            sizes=[r[3] for r in results]
            check(sum(sizes)<=physical.original_budget and shutil.disk_usage(state.path).free>=selection_budget(sizes)-sum(sizes),"original budget or disk changed")
            return tuple(results),meta
        paths=picker()
        if paths is None:return None
        check(len(paths)==4 and len(set(paths))==4 and allowed(),"four distinct selections")
        with ExitStack() as stack:
            sources=[];identities=set()
            for path,kind in zip(paths,KINDS,strict=True):
                check(path.suffix.lower() in ({".mp4",".mov"} if kind=="video" else {".wav"}),"selected format")
                f=stack.enter_context(selected_read(path))
                identity=tuple(file_identity(f));size=os.fstat(f.fileno()).st_size
                check(identity not in identities and 0<size<=(2**32-1 if kind=="audio" else physical.original_budget),"distinct bounded original")
                identities.add(identity);sources.append((path,kind,f,size,fingerprint(os.fstat(f.fileno()))))
            sizes=[r[3] for r in sources]
            check(sum(sizes)<=physical.original_budget,"original bytes exceed configured budget")
            check(shutil.disk_usage(state.path).free>=selection_budget(sizes),"insufficient disk for custody/MIX/preview/export")
            check(allowed(),"session expired before custody")
            with assoc.open() as fd:mkdir_at(fd,"song-inputs");sync_dir(fd)
            scratch=private(directory)
            write(scratch,"intent.json",{"scope":physical.scope,"sources":[{"name":p.name,"kind":k,"size_bytes":n} for p,k,f,n,fp in sources]})
            rows=[];results=[]
            for i,(path,kind,f,size,fp) in enumerate(sources):
                filename=str(i)+path.suffix.lower()
                h=hashlib.sha256();remaining=size
                with scratch.open() as fd,exclusive(fd,filename) as out:
                    while remaining:
                        check(allowed() and shutil.disk_usage(state.path).free>=128*MIB,"selection interrupted or disk floor")
                        data=f.read(min(1024*1024,remaining))
                        check(bool(data) and out.write(data)==len(data),"short original")
                        h.update(data);remaining-=len(data)
                    check(not f.read(1) and fingerprint(os.fstat(f.fileno()))==fp,"original changed during copy")
                    out.flush();os.fsync(out.fileno())
                with scratch.open() as fd:
                    sync_dir(fd)
                    with regular(fd,filename) as inp:
                        check(hash_stream(inp,limit=size)==(h.hexdigest(),size),"private copy verification")
                units=probe(scratch.path/filename,kind,adapter)
                check(allowed() and type(units) is int and units>0,"source metadata")
                row={"filename":filename,"name":path.name,"kind":kind,"sha256":h.hexdigest(),"size_bytes":size,"units":units}
                rows.append(row);results.append((scratch.path/filename,kind,row["sha256"],size))
            write(scratch,"complete.json",{"scope":physical.scope,"sources":rows})
            return tuple(results),[{k:r[k] for k in ("name","kind","sha256","size_bytes","units")} for r in rows]


if __name__=="__main__":
    if len(sys.argv)!=3 or sys.argv[1]!="--pick":raise SystemExit(2)
    # stdout is private parent/child JSON, never a log or web response.
    sys.stdout.buffer.write(json.dumps(native_picker(sys.argv[2]),ensure_ascii=True).encode("ascii"))
