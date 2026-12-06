"""#91 dependency-only proof. No product package, DSP run or production state."""
import sys,os,subprocess,json,hashlib,platform,tempfile,zipfile,email,urllib.request,re,shutil
from pathlib import Path
BASE="e515ad3585fc11f8c73e3ef85da1acda82b06748"
MIXER="f15ff91c1b80fc5f157099dcd9451d958d553ae6"
VERS={"numpy":"1.26.4","scipy":"1.17.1","soundfile":"0.14.0","pyloudnorm":"0.2.0","future":"1.0.0","cffi":"2.1.1","pycparser":"3.12","flask":"3.1.3","werkzeug":"3.1.9","blinker":"1.9.0","click":"8.5.1","itsdangerous":"2.2.0","jinja2":"3.1.6","markupsafe":"3.0.4","packaging":"26.4","typing-extensions":"4.16.0"}
def require(ok,why):
    if not ok:raise AssertionError(why)
def emit(tag,x):print(tag+"="+json.dumps(x,sort_keys=True,separators=(",",":")),flush=True)
def digest(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def run(*a,**kw):subprocess.run(list(map(str,a)),check=True,**kw)
def git(p,*a):return subprocess.check_output(["git","-C",str(p),*a],text=True).strip()
def norm(s):return re.sub(r"[-_.]+","-",s).lower()
def target():
    require(sys.version_info[:3]==(3,12,10),"Python profile")
    names={("linux","x86_64"):"linux-x64",("win32","amd64"):"win-x64",("darwin","arm64"):"mac-arm64"}
    key=(sys.platform,platform.machine().lower())
    require(key in names,"unapproved ABI");return names[key]
def acquire(source,mixer,root):
    t=target();require(git(source,"rev-parse",BASE+"^{tree}")=="43e0231e1afc060962369875afff2c5987601464","candidate parent")
    require(git(mixer,"rev-parse","HEAD")==MIXER and not git(mixer,"status","--porcelain"),"donor")
    require(git(mixer,"rev-parse","HEAD:jam_mix_pipeline.py")=="b0b7583f20cd56b9e9dae29dc3f3df8bb0d22102","pipeline")
    require(git(mixer,"rev-parse","HEAD:LICENSE")=="f288702d2fa16d3cdf0035b15a9fcbc552cd88e7","license")
    versions=dict(VERS)
    if t=="linux-x64":versions["click"]="8.5.0"
    if t=="win-x64":versions["colorama"]="0.4.6"
    wheelhouse=root/"wheels";wheelhouse.mkdir()
    run(sys.executable,"-m","pip","--isolated","download","--only-binary=:all:","--no-deps","--index-url","https://pypi.org/simple","--dest",wheelhouse,*[k+"=="+v for k,v in versions.items()])
    historical=json.loads((source/"release/companion-h3.10-wan/wheel-lock.json").read_text())["third_party_wheels"]
    rows={};requirements=[]
    for p in sorted(wheelhouse.glob("*.whl")):
        with zipfile.ZipFile(p) as z:
            meta=[x for x in z.namelist() if x.endswith(".dist-info/METADATA")]
            require(len(meta)==1,"metadata")
            m=email.message_from_bytes(z.read(meta[0]));name=norm(m["Name"]);version=m["Version"]
            require(name in versions and versions[name]==version and name not in rows,"exact versions")
            licenses=[x for x in z.namelist() if not x.endswith("/") and any(a in Path(x).name.lower() for a in ("license","copying","notice","copyright"))]
            summary=m.get("License-Expression") or m.get("License") or "; ".join(c for c in m.get_all("Classifier",[]) if c.startswith("License ::")) or "NOT_DECLARED"
            native={x:hashlib.sha256(z.read(x)).hexdigest() for x in z.namelist() if "_soundfile_data/" in x and "sndfile" in Path(x).name.lower() and x.lower().endswith((".dll",".dylib",".so"))}
            row={"name":name,"version":version,"file":p.name,"sha256":digest(p),"bytes":p.stat().st_size,"license":str(summary).splitlines()[0][:180],"license_files":len(licenses),"license_file_sha256":{x:hashlib.sha256(z.read(x)).hexdigest() for x in licenses},"native":native}
        with urllib.request.urlopen("https://pypi.org/pypi/"+name+"/"+version+"/json",timeout=30) as f:index=json.load(f)
        hits=[x for x in index["urls"] if x["filename"]==p.name and not x["yanked"]]
        require(len(hits)==1 and hits[0]["digests"]["sha256"]==row["sha256"] and hits[0]["size"]==row["bytes"],"index digest mismatch")
        if t=="win-x64" and name in historical:
            old=historical[name];require(old["sha256"]==row["sha256"] and old["bytes"]==row["bytes"] and Path(old["file"]).name==p.name,"Windows historic wheel mismatch")
            row["origin"]="historical-win-exact"
        else:row["origin"]="pypi-version-hash-verified"
        rows[name]=row;requirements.append(name+"=="+version+" --hash=sha256:"+row["sha256"])
    require(set(rows)==set(versions),"closure wheel set")
    require(len(rows["soundfile"]["native"])>=1,"no bundled libsndfile")
    (root/"lock.json").write_text(json.dumps(rows,sort_keys=True),encoding="utf-8")
    (root/"requirements.txt").write_text("\n".join(sorted(requirements))+"\n",encoding="ascii")
    run(sys.executable,"-m","venv",root/"venv")
    py=root/"venv"/("Scripts/python.exe" if t=="win-x64" else "bin/python")
    run(py,"-m","pip","--isolated","install","--no-index","--no-deps","--require-hashes","--find-links",wheelhouse,"-r",root/"requirements.txt")
    run(py,"-m","pip","--isolated","check")
    home=root/"home";tmp=root/"tmp";state=root/"mixer-state"
    for p in (home,tmp,state):p.mkdir()
    env={k:v for k,v in os.environ.items() if k in ("PATH","SYSTEMROOT","SystemRoot","WINDIR","COMSPEC","PATHEXT","LANG","LC_ALL")}
    env.update(HOME=str(home),USERPROFILE=str(home),TEMP=str(tmp),TMP=str(tmp),TMPDIR=str(tmp),ZUCKER_MIXER_STATE_ROOT=str(state),PYTHONDONTWRITEBYTECODE="1")
    for row in rows.values():emit("WHEEL_ROW",{"target":t,**row})
    run(py,"-I","-B",Path(__file__).resolve(),"smoke",source,mixer,root,env=env)
    emit("CLOSURE",{"target":t,"wheels":len(rows),"wheel_bytes":sum(x["bytes"] for x in rows.values()),"new_mixer_wheels":["future","pyloudnorm","soundfile","typing-extensions"],"additional_bytes":sum(rows[x]["bytes"] for x in ("future","pyloudnorm","soundfile","typing-extensions")),"historic_win_exact":sum(x["origin"]=="historical-win-exact" for x in rows.values())})
def smoke(source,mixer,root):
    t=target()
    # Import/ABI probe, not an OS sandbox.
    # NumPy testing (imported by SciPy) may use a local CPU feature subprocess.
    # Permit the scientific imports before locking subprocess creation; network
    # audit stays in force throughout, including imports. No product worker runs.
    dependency_imports=True
    def no_network(event,args):
        if event in ("socket.connect","socket.bind","socket.getaddrinfo","socket.gethostbyname","socket.gethostbyname_ex","socket.gethostbyaddr"):raise RuntimeError("network denied in ABI probe")
        if event in ("subprocess.Popen","os.system") and not dependency_imports:raise RuntimeError("process denied after dependency imports")
    sys.addaudithook(no_network)
    import numpy as np, scipy, scipy.signal, scipy.ndimage, soundfile as sf, pyloudnorm, cffi, flask, future, ctypes
    dependency_imports=False
    from importlib.metadata import version
    rows=json.loads((root/"lock.json").read_text())
    for name,row in rows.items():require(version(name)==row["version"],"installed version drift")
    require(Path(np.__file__).resolve().is_relative_to(root/"venv") and Path(sf.__file__).resolve().is_relative_to(root/"venv"),"global import")
    for subtype in ("PCM_24","FLOAT"):
        p=root/"tmp"/(subtype+".wav");data=np.zeros((64,2),dtype=np.float32)
        data[1,0]=.25;sf.write(p,data,48000,subtype=subtype)
        actual,rate=sf.read(p,dtype="float32",always_2d=True)
        require(rate==48000 and sf.info(p).subtype==subtype and np.array_equal(data,actual),"native codec")
    import _soundfile_data
    libroot=Path(_soundfile_data.__file__).resolve().parent
    require(libroot.is_relative_to(root/"venv"),"native package location")
    candidates=[(libroot/Path(n).name,h) for n,h in rows["soundfile"]["native"].items()]
    for p,h in candidates:require(p.is_file() and digest(p)==h,"native file hash")
    if t=="linux-x64":
        mapped={Path(l.split()[-1]).resolve() for l in Path("/proc/self/maps").read_text().splitlines() if "/" in l and "libsndfile" in l.lower()}
    elif t=="mac-arm64":
        dyld=ctypes.CDLL(None);dyld._dyld_image_count.restype=ctypes.c_uint32;dyld._dyld_get_image_name.argtypes=[ctypes.c_uint32];dyld._dyld_get_image_name.restype=ctypes.c_char_p
        mapped={Path(os.fsdecode(dyld._dyld_get_image_name(i))).resolve() for i in range(dyld._dyld_image_count()) if b"libsndfile" in (dyld._dyld_get_image_name(i) or b"").lower()}
    else:
        k=ctypes.WinDLL("kernel32",use_last_error=True);k.GetModuleHandleW.argtypes=[ctypes.c_wchar_p];k.GetModuleHandleW.restype=ctypes.c_void_p;k.GetModuleFileNameW.argtypes=[ctypes.c_void_p,ctypes.c_wchar_p,ctypes.c_uint32];k.GetModuleFileNameW.restype=ctypes.c_uint32
        mapped=set()
        for p,_ in candidates:
            h=k.GetModuleHandleW(p.name)
            if h:
                buf=ctypes.create_unicode_buffer(32768);n=k.GetModuleFileNameW(h,buf,len(buf));require(0<n<len(buf),"mapped native path");mapped.add(Path(buf.value).resolve())
    require(len(mapped)==1 and mapped<={p.resolve() for p,_ in candidates},"libsndfile not loaded from locked wheel")
    sys.path.insert(0,str(mixer))
    import jam_mix_pipeline as pipeline
    require(Path(pipeline.__file__).resolve()==mixer/"jam_mix_pipeline.py","donor import")
    from dsp_imports import signal,ndimage,pyloudnorm as lazy_ln
    require(callable(signal.resample_poly) and callable(ndimage.gaussian_filter1d) and callable(lazy_ln.Meter),"DSP imports")
    import jam_app
    require(Path(jam_app.__file__).resolve()==mixer/"jam_app.py" and Path(jam_app.STATE_ROOT).resolve()==root/"mixer-state","state private")
    require(not any(x in sys.modules for x in ("matchering","librosa","numba","faster_whisper")),"optional dependency loaded")
    emit("ABI_PASS",{"target":t,"python":platform.python_version(),"machine":platform.machine(),"libsndfile":sf.__libsndfile_version__,"loaded_native_sha256":digest(next(iter(mapped))),"PCM24_FLOAT_CODEC_ONLY":True,"DSP_IMPORT_ONLY":True,"MIX_EXECUTED":False,"FFMPEG_PROFILE_NOT_EXECUTED":True})
if __name__=="__main__":
    mode,source,mixer,*rest=sys.argv[1:]
    source,mixer=map(lambda x:Path(x).resolve(),(source,mixer))
    if mode=="acquire":
        require(os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted","runner")
        root=Path(tempfile.mkdtemp(prefix="h42-deps-",dir=os.environ["RUNNER_TEMP"])).resolve()
        try:acquire(source,mixer,root)
        finally:shutil.rmtree(root)
        print("PRIVATE_DEPENDENCY_SCRATCH_RETIRED=PASS INSTALLER_BUILD=0 MIX_RUN=0")
    else:smoke(source,mixer,Path(rest[0]).resolve())
