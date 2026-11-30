"""Final package smoke + one installed synthetic lifecycle gate per OS.

The smoke uses no credentials; the separate gate creates temporary lab identities.
No AV or human installation. macOS additionally runs pending exact Engine tests.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile

from package import sha, command, python_at, verify_installed, native_module, private
from types import SimpleNamespace

def call(args,success=True):
    p=subprocess.run([sys.executable,"-I","-B",str(Path(__file__).with_name("package.py")),*map(str,args)],
                     stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=600)
    if (p.returncode==0)!=success:
        print(p.stdout,flush=True)
        raise AssertionError("unexpected package result")
    return p.stdout

def test(source,commit,wheels,renderer,engine,output,build_run):
    root=output.parent
    args=["--renderer",renderer,"--engine",engine]
    build=["build","--source",source,"--commit",commit,"--wheels",wheels,*args]
    print(call([*build,"--output",output,"--build-run",build_run]),end="")
    old=sha(output)
    with tempfile.TemporaryDirectory(prefix="montara-package-smoke-") as t:
        temp=Path(t).resolve()
        with zipfile.ZipFile(output) as z:
            metadata=json.loads(z.read("manifest.json"))
        native=native_module(output,metadata["files"]["app/companion_h3_2/native_fs.py"]["sha256"])
        # Create with the same native custody primitive, not chmod emulation.
        scratch=private(temp/"test",native,create=True)
        separate=private(scratch/"state",native,create=True)
        for n in ("original.marker","receipt.marker","credential.marker"):
            p=separate/n
            p.write_bytes(("synthetic-only-"+n).encode())
            if native: native.own_new(p)
            else: p.chmod(0o600)
        before={p.name:sha(p) for p in separate.iterdir()}
        code=scratch/"code"
        def action(action,archive,digest,success=True):
            return call([action,"--archive",archive,"--sha256",digest,"--root",code,*args],success)
        action("install",output,"0"*64,False)
        assert not code.exists()
        invalid=scratch/"invalid.zip"
        with zipfile.ZipFile(invalid,"x") as z:
            z.writestr("../escape",b"denied")
        action("install",invalid,sha(invalid),False)
        assert not code.exists() and not (scratch/"escape").exists()
        corrupt=scratch/"corrupt.zip"
        with zipfile.ZipFile(output) as original,zipfile.ZipFile(corrupt,"x") as bad:
            for info in original.infolist():
                raw=original.read(info.filename)
                if info.filename=="app/companion_h3_3/client.py": raw+=b"\n# tampered\n"
                bad.writestr(info,raw)
        action("install",corrupt,sha(corrupt),False)
        assert not code.exists()
        # Two separate verified code slots. The second uses identical sources
        # and a distinct build label, not a purported different client version.
        print(action("install",output,old),end="")
        print(action("preflight",output,old),end="")
        action("install",output,old,False)
        other=scratch/"candidate.zip"
        print(call([*build,"--output",other,"--build-run",build_run+"-rollback-probe"]),end="")
        new=sha(other); assert new!=old
        print(action("install",other,new),end="")
        print(action("verify",other,new),end="")
        # No default pointer. Re-select previous verified slot; no state writes.
        print(action("verify",output,old),end="")
        installed=code/old
        assert "usage:" in call(["run","--archive",output,"--sha256",old,"--root",code,*args,"--entry","lifecycle","--","--help"]).lower()
        assert {p.name:sha(p) for p in separate.iterdir()}==before
        victim=code/new/"app/companion_h3_3/client.py"
        with victim.open("ab") as f: f.write(b"\n# test corruption\n")
        action("verify",other,new,False)
        print(action("verify",output,old),end="")
        assert {p.name:sha(p) for p in separate.iterdir()}==before
        print("TAMPER_WRONG_DIGEST_TRAVERSAL_EXISTING_SLOT_REFUSED=PASS")
        print("SAME_CODE_SLOT_RESELECTED_STATE_UNCHANGED=PASS; VERSION_DOWNGRADE_NOT_TESTED")
        print("PACKAGE_SMOKE_NO_PAIRING_NO_RENDER_NO_DATA_DELETION=PASS")
        # One installed gate, same verified slot; child test owns synthetic state.
        gate=Path(__file__).with_name("test_installed_lifecycle.py").resolve()
        print("INSTALLED_LIFECYCLE_GATE_START",flush=True)
        subprocess.run([str(python_at(installed)),"-I","-B",str(gate),"--release",str(installed),"--source",str(source),"--renderer",str(renderer),"--engine",str(engine)],cwd=separate,check=True,timeout=600)
        print(action("verify",output,old),end="")
        assert all(sha(separate/n)==v for n,v in before.items()),"marker state changed"
        if sys.platform=="darwin":
            # Exact pending Engine tests, installed wheel only, no render.
            print("MAC_NATIVE_ENGINE_GATE_START",flush=True)
            subprocess.run([str(python_at(installed)),"-I","-B","-m","unittest","discover","-s",str(source/"tests"),"-p","test_native_engine.py","-v"],cwd=separate,check=True,timeout=180)
            subprocess.run([str(python_at(installed)),"-I","-B","-m","unittest","discover","-s",str(source/"tests"),"-p","test_h3_av_oracle.py","-v"],cwd=separate,check=True,timeout=180)
            print("MAC_NATIVE_ENGINE_AND_ORACLE_TESTS=PASS; RENDERS=0",flush=True)
            print(action("verify",output,old),end="")
    # Digest sidecar is an inventory, not a signature.
    output.with_suffix(".sha256").write_text(old+"\n",encoding="ascii")
    with zipfile.ZipFile(output) as z:
        manifest=output.with_suffix(".manifest.json")
        manifest.write_bytes(z.read("manifest.json"))
    print("FINAL_PACKAGE_SHA256="+old,flush=True)
    print("FINAL_MANIFEST_SHA256="+sha(manifest),flush=True)

if __name__=="__main__":
    # -I drops script directory; workflow bootstraps this module explicitly.
    if len(sys.argv)!=8: raise SystemExit(2)
    test(Path(sys.argv[1]).resolve(),sys.argv[2],Path(sys.argv[3]).resolve(),
         Path(sys.argv[4]).resolve(),Path(sys.argv[5]).resolve(),Path(sys.argv[6]).resolve(),sys.argv[7])
