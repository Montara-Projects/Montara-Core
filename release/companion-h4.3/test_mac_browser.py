"""Focal Mac browser bridge only. No UI/AV replay and no browser installation."""
import ast
from pathlib import Path
from unittest.mock import patch
import subprocess
import mac_browser

def main():
    key="a"*64;channel="b"*64
    url="http://127.0.0.1:8123/#"+key+"-"+channel
    with patch.object(mac_browser.subprocess,"run",return_value=subprocess.CompletedProcess([],0)) as run:
        assert mac_browser.open_local(url)
        assert run.call_args.args[0]==["/usr/bin/open","-b","com.brave.Browser",url]
        assert run.call_args.kwargs["stdout"]==subprocess.DEVNULL
        for bad in (url.replace("127.0.0.1","example.test"),url.replace("http:","https:"),url.replace("/#","/?x=1#"),url[:-1],url.replace("8123","08123")):
            try:mac_browser.open_local(bad)
            except ValueError:pass
            else:raise AssertionError("unsafe browser URL")
        assert run.call_count==1
    with patch.object(mac_browser.subprocess,"run",return_value=subprocess.CompletedProcess([],1)):
        assert mac_browser.open_local(url) is False
    root=Path(__file__).resolve().parent
    for name in ("physical.py","launch.py","mac_prepare.py","mac_browser.py"):
        ast.parse((root/name).read_bytes())
    print("MAC_BRAVE_LAUNCHSERVICES=PASS EXACT_LOOPBACK NO_FLAGS NO_FALLBACK NO_REAL_BROWSER")
if __name__=="__main__":main()
