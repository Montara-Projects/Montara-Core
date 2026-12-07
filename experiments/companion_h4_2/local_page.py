"""Versioned local page. Static script assembled at build, never rewritten at launch.
Only trusted configuration and escaped selected file names fill HTML attributes.
"""
import base64
import hashlib
from html import escape
from pathlib import Path
import sys
from urllib.parse import urlsplit

BUNDLE="local-bundle.js"
TEMPLATE="local-page.html"
SOURCES=("preview-player.js","owner-bridge.js","local-app.js")

def build_local_bundle(folder):
    script="\n".join((Path(folder)/name).read_text(encoding="utf-8") for name in SOURCES).encode("utf-8")
    if b"</script" in script.lower() or b"\r" in script:raise ValueError("invalid local bundle")
    return script

def local_assets(h41_folder,local_folder,origin,*,native_platform=None,source_labels=None):
    from client import check
    from local import locator
    folder=Path(local_folder)
    parsed=urlsplit(origin)
    native=native_platform in ("win32","darwin") and native_platform==sys.platform
    check((native_platform is None or native) and parsed.scheme=="https" and
          (native or parsed.hostname in ("localhost","127.0.0.1","montara.test")) and
          bool(parsed.hostname) and parsed.username is None and parsed.password is None and
          origin=="https://"+parsed.netloc and not parsed.path and not parsed.query and not parsed.fragment,
          "exact synthetic HTTPS owner required")
    # Native installed invocation accepts only the build artifact. Explicit
    # source-tree Linux lab can assemble the same bytes, no runtime substitutions.
    script=(folder/BUNDLE).read_bytes() if native else build_local_bundle(folder)
    check(b"</script" not in script.lower() and b"\r" not in script,"invalid inline assets")
    label={"win32":"Companion Windows","darwin":"Companion Mac"}.get(native_platform,"Companion laboratorio Linux")
    labels=""
    if source_labels is not None:
        check(native and type(source_labels) is tuple and len(source_labels)==4,"local selection labels")
        labels="<ul>"+"".join("<li>"+escape(locator(name))+"</li>" for name in source_labels)+"</ul>"
    template=(folder/TEMPLATE).read_text(encoding="utf-8")
    replacements={"@@PROFILE@@":"native" if native else "lab","@@DEVICE_LABEL@@":escape(label,quote=True),
                  "@@OWNER_ORIGIN@@":escape(origin,quote=True),"@@SOURCE_LABELS@@":labels,
                  "@@LOCAL_SCRIPT@@":"<script>"+script.decode("utf-8")+"</script>"}
    import re
    check(all(template.count(key)==1 for key in replacements),"local template identity")
    raw=re.sub("|".join(map(re.escape,replacements)),lambda m:replacements[m.group()],template).encode("utf-8")
    return {"/":(raw,"text/html; charset=utf-8")},base64.b64encode(hashlib.sha256(script).digest()).decode("ascii")
