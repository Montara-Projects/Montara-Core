"""Control seam for the single hosted QA gate and focal transport fixture.

Privileged operations are confined to the named disposable network namespace.
The child runs as a separate uid with no capabilities and no credential env.
"""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import select
import stat
import subprocess
import sys

UPSTREAM=28443
FORBIDDEN=28444
UID=65534

def need(ok):
    if not ok:raise RuntimeError("isolated relay boundary refused")

def lab_environment():
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
        and os.environ.get("RUNNER_OS")=="Linux" and os.geteuid() not in (0,UID))
    ns=os.environ["H39C_NS"];stage=Path(os.environ["H39C_STAGE"])
    need(ns=="h39c-pilot-"+os.environ["GITHUB_RUN_ID"]+"-"+os.environ["GITHUB_RUN_ATTEMPT"]
         and re.fullmatch(r"h39c-pilot-[0-9]+-[0-9]+",ns) is not None)
    need(stage.is_absolute() and stage.parent==Path("/tmp") and stage.name.startswith("h39c-pilot."))
    need(not stage.is_symlink() and stage.stat().st_uid==os.geteuid() and stat.S_IMODE(stage.stat().st_mode)==0o711)
    # Require the caller itself to be in this named namespace, not host netns.
    prefix=["sudo","-n","ip","netns","exec",ns]
    def run(*args):
        return subprocess.check_output(prefix+list(args),text=True,timeout=5).strip()
    need(run("readlink","/proc/self/ns/net")==os.readlink("/proc/self/ns/net"))
    need(len(run("ip","-o","link","show").splitlines())==1 and not run("ip","route","show","default")
         and not run("ip","-6","route","show","default"))
    relay=stage/"relay"
    need(not relay.is_symlink() and relay.stat().st_uid==0 and stat.S_IMODE(relay.stat().st_mode)==0o555)
    return stage,prefix

class IsolatedRelay:
    def __init__(self,*,private_paths,delay_ms=40):
        stage,prefix=lab_environment();self._prefix=prefix;self._blocked=False
        need(type(delay_ms) in (int,float) and 0<=delay_ms<=100)
        paths=[Path(p) for p in private_paths]
        need(len(paths)>=3 and len(paths)<=16)
        for p in paths:
            need(p.is_absolute() and p.resolve()==p and p.is_relative_to(stage/"core") and p.is_file())
        # Read back the exact owner egress filter before launching the child.
        rules=(
            ["-m","owner","--uid-owner",str(UID),"-m","conntrack","--ctstate","ESTABLISHED","-j","ACCEPT"],
            ["-m","owner","--uid-owner",str(UID),"-p","tcp","-d","127.0.0.1","--dport",str(UPSTREAM),
             "-m","conntrack","--ctstate","NEW","-j","ACCEPT"],
            ["-m","owner","--uid-owner",str(UID),"-j","REJECT"])
        for rule in rules:self._run("iptables","-C","OUTPUT",*rule)
        self._run("ip6tables","-C","OUTPUT","-m","owner","--uid-owner",str(UID),"-j","REJECT")
        script=stage/"relay/relay_worker.py"
        self._proc=subprocess.Popen(prefix+["setpriv","--reuid="+str(UID),"--regid="+str(UID),
            "--clear-groups","--no-new-privs","--bounding-set=-all","--inh-caps=-all","--ambient-caps=-all",
            "/usr/bin/env","-i","PATH=/usr/bin:/bin",str(Path(sys.executable).resolve()),"-I","-B",str(script),
            "focal-relay",str(delay_ms),*map(str,paths)],cwd=stage/"relay",stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,bufsize=1,start_new_session=True)
        try:
            ready=self._read()
            need(ready.get("ready") is True and type(ready.get("port")) is int and 1<=ready["port"]<=65535)
            self.address=("127.0.0.1",ready["port"]);self.isolation=ready["isolation"];self.final=None
        except BaseException:
            self._proc.stdin.close()
            try:self._proc.wait(8)
            except subprocess.TimeoutExpired:pass
            raise

    def _run(self,*args):
        subprocess.run(self._prefix+list(args),check=True,timeout=5,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

    def _read(self):
        ready,_,_=select.select([self._proc.stdout],[],[],10)
        need(bool(ready))
        line=self._proc.stdout.readline(8192)
        need(line.endswith("\n") and len(line)<8192)
        return json.loads(line)

    def _command(self,command):
        need(self._proc.poll() is None)
        self._proc.stdin.write(command+"\n");self._proc.stdin.flush()
        return self._read()

    def snapshot(self):return self._command("snapshot")
    def disconnect_all(self):return self._command("cut")["cut"]

    @contextmanager
    def blocked(self):
        """Temporary upstream denial plus a real socket cut, no automatic retry.

        Only the exact relay UID/destination rule is changed, inside the
        disposable namespace. Existing and new upstream packets are denied.
        """
        need(not self._blocked)
        rule=["-m","owner","--uid-owner",str(UID),"-p","tcp","-d","127.0.0.1",
              "--dport",str(UPSTREAM),"-j","REJECT","--reject-with","tcp-reset"]
        self._run("iptables","-I","OUTPUT","1",*rule)
        self._blocked=True
        try:yield self.disconnect_all()
        finally:
            self._run("iptables","-D","OUTPUT",*rule)
            self._blocked=False

    def close(self):
        need(not self._blocked)
        if self.final is None:
            self.final=self._command("close")
            self._proc.stdin.close()
            need(self._proc.wait(10)==0 and self.final.get("closed") is True
                 and self.final["relay"]["active"]==0)
            self._proc.stdout.close()

    def __enter__(self):return self
    def __exit__(self,*exc):self.close()
