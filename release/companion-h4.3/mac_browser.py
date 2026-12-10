"""Native Mac browser selection; no second web session or policy changes."""
import re
import subprocess
from urllib.parse import urlsplit

BRAVE="com.brave.Browser"
def open_local(url,*,new=1):
    # Only the existing private loopback entry and exact fragment schema.
    u=urlsplit(url)
    if not (u.scheme=="http" and u.hostname=="127.0.0.1" and
            u.username is None and u.password is None and u.path=="/" and
            not u.query and u.port and u.netloc=="127.0.0.1:"+str(u.port) and
            re.fullmatch(r"[a-f0-9]{64}-[a-f0-9]{64}",u.fragment)):
        raise ValueError("private loopback browser entry required")
    # Use LaunchServices and the user's existing Brave profile. No arguments
    # to Brave, no new user-data-dir, extension or security bypass. The
    # fragment is not logged; local same-UID process inspection is outside
    # the existing trust boundary, just as in the original launcher.
    return subprocess.run(["/usr/bin/open","-b",BRAVE,url],
                          stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL,timeout=15,check=False).returncode==0
