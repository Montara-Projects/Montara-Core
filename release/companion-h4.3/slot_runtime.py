"""Admission of a private installed H4.3 slot. Preflight has no pairing or AV."""
import hashlib
import importlib
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import shutil
import sys
import sysconfig

HERE=Path(__file__).resolve().parent
APP=HERE.parent
SLOT=APP.parent
ROOT=SLOT.parent.parent
sys.path.insert(0,str(HERE))
import protected_release as protected
import song_release as song_release
CORE,TREE=protected.CORE,protected.TREE
BASE_PY="4d6f5f81a4bca11191c4c7c6b43632694d0a4ce74e068619d8fdc161d469859a"
GIT="177bc8a9af84fa3a400c694c975fda731d048279c074e1a93947ce8b067ebb48"
BASE_SLOT="a4051f60143619869fd80499deddeefcf407825362ab5940f2206068c8a29dc8"
BASE_SEAL="eca3ea4548573a315d67a77836e718e74f7f42e45578c85bd4b9e254427e2595"
def need(ok,msg):
    if not ok:raise RuntimeError(msg)
def sha(path):
    with path.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def read(path):
    need(path.is_file() and path.stat().st_size<=8*1024**2,"bounded metadata")
    def unique(pairs):
        result={}
        for k,v in pairs:
            need(k not in result,"duplicate metadata")
            result[k]=v
        return result
    return json.loads(path.read_bytes(),object_pairs_hook=unique)

def paths():
    need(sys.flags.isolated and sys.flags.dont_write_bytecode and sys.platform=="win32" and
         platform.machine().lower()=="amd64" and sys.version_info[:3]==(3,12,10),
         "private installed Windows x64 interpreter")
    need(ROOT.name=="MontaraV2Lab" and SLOT.parent.name=="slots" and
         Path(sys.prefix).resolve()==SLOT/"venv" and
         Path(sys.executable).resolve()==SLOT/"venv/Scripts/python.exe" and
         Path(sys._base_executable).resolve()==ROOT/"runtime/python.exe" and
         sha(ROOT/"runtime/python.exe")==BASE_PY,"exact private installation")
    sys.path[:0]=[str(APP/"companion_h3_3"),str(APP/"companion_h3_2"),str(APP/"companion_h4_2"),
                  str(APP/"av_h4_2"),str(HERE)]
    import native_fs
    from package_helper import plain,inventory,tools,target
    need(Path(native_fs.__file__).resolve()==APP/"companion_h3_2/native_fs.py","native module origin")
    native_fs.verify_private(ROOT);native_fs.verify_private(SLOT)
    need(sha(ROOT/"slots"/BASE_SLOT/"installed.json")==BASE_SEAL,"historical seal changed")
    git=ROOT/"git/cmd/git.exe"
    native_fs.verify_private(git);need(sha(git)==GIT,"private Git bytes")
    system=Path(os.environ["SystemRoot"])
    for k in tuple(os.environ):
        if k.startswith(("GIT_","PYTHON","PIP_")):del os.environ[k]
    os.environ.update(PATH=os.pathsep.join(map(str,(ROOT/"media",ROOT/"runtime",git.parent,system/"System32",system))),
        HOME=str(ROOT/"home"),USERPROFILE=str(ROOT/"home"),APPDATA=str(ROOT/"appdata"),
        LOCALAPPDATA=str(ROOT/"localdata"),TEMP=str(ROOT/"tmp"),TMP=str(ROOT/"tmp"),
        GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL=os.devnull,GIT_OPTIONAL_LOCKS="0",
        GIT_CONFIG_COUNT="1",GIT_CONFIG_KEY_0="core.autocrlf",GIT_CONFIG_VALUE_0="false",GIT_TERMINAL_PROMPT="0")
    return native_fs,git

def preflight(expected_manifest,*,seal_sha=None,maintenance_only=False):
    macos=sys.platform=="darwin"
    if macos:
        import mac_profile as native
        native.guard_platform()
        need(ROOT.name=="MontaraV2Lab" and SLOT.parent.name=="slots" and
             Path(sys.prefix).resolve()==SLOT/"venv" and
             Path(sys.executable).resolve()==SLOT/"venv/bin/python","exact private Mac interpreter")
        sys.path[:0]=[str(APP/"companion_h3_3"),str(APP/"companion_h3_2"),str(APP/"companion_h4_2"),
                      str(APP/"av_h4_2"),str(HERE)]
        from package_helper import inventory,tools,target
        manifest=SLOT/"manifest.json";native.verify_private(manifest)
        need(sha(manifest)==expected_manifest==SLOT.name,"candidate identity")
        m=read(manifest)
        import package_helper as pkg
        _,runtime,mac_tools=native.admit(ROOT,m["mac_profile_sha256"],pkg)
        git=ROOT/native.TOOLS["git"]
        expected_tools={k:mac_tools[k] for k in ("ffmpeg","ffprobe")}
    else:
        native,git=paths()
        from package_helper import inventory,tools,target
        manifest=SLOT/"manifest.json";native.verify_private(manifest)
        need(sha(manifest)==expected_manifest==SLOT.name,"candidate identity")
        m=read(manifest)
        runtime=target();expected_tools=tools()
    embedded=HERE/song_release.PROVENANCE
    native.verify_private(embedded)
    provenance=song_release.source_manifest(embedded,m["core_manifest_sha256"])
    song_release.verify_slot_manifest(m,provenance)
    song_release.verify_wheel(SLOT/"wheels"/song_release.WHEEL,provenance)
    protected.verify_provenance(HERE/"protected-bundle-manifest.json")
    if not macos:
        prior=ROOT/"slots"/song_release.SLOT08
        native.verify_private(prior/"installed.json")
        need(sha(prior/"installed.json")==song_release.SLOT08_SEAL and
             sha(prior/"manifest.json")==song_release.SLOT08,"accepted slot08 seal")
    need(m["format"]==6 and m["scope"]==(native.SCOPE if macos else "private-synthetic-windows") and
         m["layout"]=="short-v1" and
         m["baseline_seal_sha256"]==(None if macos else song_release.SLOT08_SEAL) and m["runtime"]==runtime and m["tools"]==expected_tools,
         "manifest profile")
    compatibility=m["compatibility"]
    legacy_caps=["lifecycle.v1","mix.pcm.v1","export.stage-frame-v1"]
    song=compatibility["capabilities"]==legacy_caps+["song.full.v1"]
    need(set(compatibility)=={"protocol","capabilities","mix_workspace","owner_journal","owner_assets","local_bundle_sha256"} and
         compatibility["protocol"]==1 and
         compatibility["capabilities"] in (legacy_caps,legacy_caps+["song.full.v1"]) and
         compatibility["mix_workspace"]=="short-v1" and compatibility["owner_journal"]=="intent-v1" and
         set(compatibility["owner_assets"])=={"index.html","owner.js","frame-editor.js","mix-levels.js","montara.css"} and
         all(isinstance(v,str) and len(v)==64 and all(c in "0123456789abcdef" for c in v) for v in compatibility["owner_assets"].values()) and
         compatibility["local_bundle_sha256"]==m["files"]["app/companion_h4_2/local-bundle.js"]["sha256"],
         "installed compatibility manifest")
    if seal_sha is not None:
        p=SLOT/"installed.json";native.verify_private(p);s=read(p)
        need(sha(p)==seal_sha and s["format"]==6 and s["manifest_sha256"]==expected_manifest and
             s["files"]==inventory(SLOT,None if macos else native),"sealed candidate inventory")
        if macos:
            for rel in s["files"]:native.verify_private(SLOT/rel)
    for rel,row in m["files"].items():
        from package_helper import filename
        filename(rel)
        p=SLOT/rel;native.verify_private(p)
        need(p.stat().st_size==row["bytes"] and sha(p)==row["sha256"],"candidate payload changed")
    site=Path(sysconfig.get_path("purelib")).resolve()
    need(site.is_relative_to(SLOT/"venv"),"private site-packages")
    for dist,row in m["wheels"].items():
        need(importlib.metadata.version(dist)==row["version"],"wheel version mismatch")
    if maintenance_only:
        # The same sealed slot/provenance/inventory precedes either path.
        # First leaf rotation has no AV admission/worker/session.
        need(not macos and song and seal_sha is not None and
             "app/h43/renew_leaf.py" in m["files"],"sealed Windows song maintenance")
        for name,folder in (("credentials","companion_h3_3"),("client","companion_h3_3"),
                            ("pairing","companion_h3_3"),("lifecycle","companion_h3_3"),
                            ("local","companion_h3_2"),("renew_leaf","h43")):
            mod=importlib.import_module(name)
            need(Path(mod.__file__).resolve()==APP/folder/(name+".py"),"maintenance import outside slot")
        for name in ("cryptography","montara_core","win32api"):
            mod=importlib.import_module(name)
            need(Path(mod.__file__).resolve().is_relative_to(site),"maintenance dependency outside slot")
        print("H44_LEAF_SLOT=PASS NO_AV NO_SESSION",flush=True)
        return
    for name in ("numpy","scipy","cv2","PIL","cryptography","jwt","soundfile","pyloudnorm",
                 "future","typing_extensions","montara_core")+(() if macos else ("win32api",)):
        mod=importlib.import_module(name)
        need(Path(mod.__file__).resolve().is_relative_to(site),"dependency imported outside slot")
    for name,folder in (("client","companion_h3_3"),("lifecycle","companion_h3_3"),("credentials","companion_h3_3"),
                        ("local","companion_h3_2"),("composition","companion_h4_2"),("local_page","companion_h4_2"),("mix_session","companion_h4_2"),
                        ("mix_pcm","av_h4_2")):
        mod=importlib.import_module(name)
        need(Path(mod.__file__).resolve()==APP/folder/(name+".py"),"client import outside slot")
    if macos:
        from mac_wheel_plan import load_closure
        plan,rows=load_closure(core_row=provenance['wheel'])
        need(m["wheels"]=={k:{f:v[f] for f in ("file","version","bytes","sha256")} for k,v in rows.items()},
             "Mac wheel closure")
        native.mapped_images(ROOT,SLOT,site/"_soundfile_data/libsndfile_arm64.dylib")
    else:
        # Verify the actual mapped libsndfile DLL, not just a filename on disk.
        import ctypes,soundfile
        dll=site/"_soundfile_data/libsndfile_x64.dll"
        k=ctypes.WinDLL("kernel32",use_last_error=True)
        k.GetModuleHandleW.argtypes=[ctypes.c_wchar_p];k.GetModuleHandleW.restype=ctypes.c_void_p
        k.GetModuleFileNameW.argtypes=[ctypes.c_void_p,ctypes.c_wchar_p,ctypes.c_uint32]
        k.GetModuleFileNameW.restype=ctypes.c_uint32
        handle=k.GetModuleHandleW(dll.name);buf=ctypes.create_unicode_buffer(32768)
        length=k.GetModuleFileNameW(handle,buf,len(buf)) if handle else 0
        need(0<length<len(buf) and Path(buf.value).resolve()==dll and
             soundfile.__libsndfile_version__=="1.2.2" and
             sha(dll)=="22518c16f9d13eda5ae5adf999c4740d7d16cc2d6b178b36dd4ac2f759a38559",
             "MIX native DLL identity")
    from physical import MODULE_BLOBS,SONG_MODULE_BLOBS
    if song:
        for name,folder in (("song_range","companion_h4_2"),("song_selection","h43")):
            mod=importlib.import_module(name)
            need(Path(mod.__file__).resolve()==APP/folder/(name+".py") and "app/"+folder+"/"+name+".py" in m["files"],"song sealed module")
    from composition import FrameAdapter,git_blob
    if song:need(git_blob((APP/"av_h4_2/mix_pcm.py").read_bytes())=="4a5955b35ac5bd32fee3365ec4d31dd482e7b435","exact song MIX worker source")
    from mix_session import MixWorker
    renderer=ROOT/"checkouts/renderer";engine=ROOT/"checkouts/engine"
    ffmpeg=ROOT/("media/ffmpeg" if macos else "media/ffmpeg.exe")
    ffprobe=ROOT/("media/ffprobe" if macos else "media/ffprobe.exe")
    hashes={n:v["sha256"] for n,v in m["tools"].items()}
    adapter=FrameAdapter(renderer,engine,ffmpeg,ffprobe,module_blobs=SONG_MODULE_BLOBS if song else MODULE_BLOBS,
                         tool_sha256=hashes,native_platform=sys.platform)
    worker=MixWorker(worker=APP/"av_h4_2/mix_pcm.py",v1=ROOT/"checkouts/mix-wrapper-h43",
        mixer=ROOT/"checkouts/mixer-h43",ffmpeg=ffmpeg,ffprobe=ffprobe,git=git,
        worker_sha256=m["files"]["app/av_h4_2/mix_pcm.py"]["sha256"],
        tool_sha256={**hashes,"git":mac_tools["git"]["sha256"] if macos else GIT},native_platform=sys.platform)
    adapter.admit();worker.admit()
    print("H43_NATIVE_PREFLIGHT=PASS; MIX_ABI=PASS; AV=0",flush=True)
    return adapter,worker

if __name__=="__main__":
    try:preflight(sys.argv[1])
    except (Exception,KeyboardInterrupt) as exc:
        print("H43_PREFLIGHT_STOP="+type(exc).__name__+"; PRESERVE; NO_RETRY",flush=True)
        raise SystemExit(1) from None
