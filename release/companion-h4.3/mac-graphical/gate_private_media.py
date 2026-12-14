"""New native capability gate, exact upstream bytes; no Montara AV build.
Provider fetched once; local selection and direct acquisition branches use
those same verified archives. No artifact published or user state modified.
"""
import os
from pathlib import Path
import tempfile
from unittest.mock import patch
import private_media as m
import shutil
import json

os.umask(0o077)
with tempfile.TemporaryDirectory(dir=Path.home().resolve(),prefix="montara-media-fixture-") as t:
    root=Path(t).resolve()
    provider=root/"provider";provider.mkdir(mode=0o700)
    # First fetch exact archives, inspect only after fixed byte pins.
    versions={}
    for n in m.PINS:
        archive=provider/(n+".zip")
        m.download(n,archive)
        binary=provider/n
        m.extract(n,archive,binary)
        m.command(["/usr/bin/xattr","-w","com.apple.quarantine","0081;00000000;Montara Fixture;",binary],provider)
        m.inspect(n,binary,provider)
        versions[n]=m.version(n,binary,provider)
    # Direct acquisition logic: avoid a second network fetch, but use the
    # actual verified ZIPs and real extract/quarantine/signature/capabilities.
    first=root/"first";first.mkdir();(first/"media").mkdir()
    with patch.object(m,"download",side_effect=lambda n,p:shutil.copyfile(provider/(n+".zip"),p)):
        assert m.acquire(first,root,versions,locations=[])=="PASS_PROVIDER"
    for n in m.PINS:
        assert m.command(["/usr/bin/xattr","-p","com.apple.quarantine",first/"media"/n],first)
    print("MAC_PRIVATE_MEDIA=PASS_PROVIDER REAL_NATIVE_CAPABILITIES QUARANTINE_PRESERVED",flush=True)
    # Reuse the installed exact pair, no network. No originals modified.
    second=root/"second";second.mkdir();(second/"media").mkdir()
    before={n:m.sha(first/"media"/n) for n in m.PINS}
    with patch.object(m,"download",side_effect=AssertionError("network not needed for compatible pair")):
        assert m.acquire(second,root,versions,locations=[(first,first/"media")])=="PASS_LOCAL"
    assert before=={n:m.sha(first/"media"/n) for n in m.PINS}
    for n in m.PINS:
        assert m.command(["/usr/bin/xattr","-p","com.apple.quarantine",second/"media"/n],second)
    print("MAC_PRIVATE_MEDIA=PASS_LOCAL ZERO_DOWNLOAD ORIGINALS_UNCHANGED REAL_NATIVE_CAPABILITIES",flush=True)
    print("MAC_PRIVATE_MEDIA_VERSIONS="+json.dumps(versions,sort_keys=True),flush=True)
