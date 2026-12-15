"""H4.3 attended synthetic native profile; explicit pinned WAN or private dial.
Only a private, independently pinned configuration and four locally chosen
synthetic originals. Existing H4.1 Ceremony and H4.2 execution are reused.
"""
import hashlib
import json
import os
from pathlib import Path
import platform
import secrets
import sys
import time
from urllib.parse import urlsplit
from uuid import uuid4
import webbrowser

from client import check,uuid4_value,sha_value,remote_service_option,validate_remote_endpoint
from lifecycle import private,installation_lock,ensure_idle_reservations
from local import regular,hash_stream,mkdir_at,sync_dir,locator,song_budget,SONG_CAPABILITY
from composition import (accepted_bridge,FrameAdapter,IntegratedCeremony,
                         loopback_server,file_sha,git_blob)
from mix_session import MixWorker,check_mix_admission_paths
from montara_core.adapters.native_engine_process import plain_path
from montara_core.adapters.zucker_engine import check_windows_path_budget,check_workspace_path_budget

ENV="h43-physical"
PILOT_NAME="montara-wan-pilot.invalid"
PILOT_PORT=28444
KINDS=("video","video","audio","audio")
MAX_SOURCE=8*1024**2
MAX_TOTAL=16*1024**2
MODULE_BLOBS={"zucker_engine":"69a9763191bea81f29de35e50384e59d053e5b97",
              "frame_export":"83816757b2b1cec93414ad9ad6ffc8df323206a1",
              "pcm_wav":"ce12e039bc7a984b15017df8bd5af13665202058"}
CONFIG_FIELDS={"schema","platform","environment","owner","project","origin","host","port",
               "service_name","service_port","close_at","anchors","sources"}
PERSISTENT="persistent-v1"
SONG_KEYS={"service_mode","leaf_policy","original_budget","service_until"}
SONG_MODULE_BLOBS={**MODULE_BLOBS,"zucker_engine":"87a1a4ef730ede206ce57b05534cf2c332e79745"}

def fields(value,keys):return type(value) is dict and set(value)==set(keys)

def config_shape(value,now,*,target):
    # Legacy schema1 remains the original test fixture. Schema2 names a
    # stable association, not a session/attempt namespace or a caller path.
    schema=value.get("schema")
    mode=value.get("mode","initial")
    expected=CONFIG_FIELDS|({"association_id","mode"} if schema==2 else set())|({"device_id"} if mode=="existing" else set())
    song=value.get("service_mode")==PERSISTENT
    if song:
        expected|=SONG_KEYS
        check(schema==2 and mode=="existing" and value["leaf_policy"]=="leaf-7d-v1" and
              type(value["service_until"]) is int and value["service_until"]>now+360 and
              value["close_at"] is None and value["sources"]==[],"trusted persistent profile")
        song_budget(value["original_budget"])
        check("admission" not in value,"persistent generation supplied only by Core")
    if "admission" in value:
        admission=value["admission"]
        check(target=="darwin" and schema==2 and fields(admission,{"window_id","nonce"}) and
              uuid4_value(admission["window_id"]) and sha_value(admission["nonce"]),"Mac signed admission context")
        expected.add("admission")
    check((fields(value,expected) or fields(value,expected|{"pilot_endpoint"})) and
          type(schema) is int and schema in (1,2) and
          (schema==1 and mode=="initial" or schema==2 and uuid4_value(value["association_id"]) and mode in ("initial","existing")
           and (mode=="initial" or uuid4_value(value["device_id"]))) and
          value["platform"]==target and target in ("win32","darwin") and
          value["environment"]==ENV and uuid4_value(value["owner"]) and uuid4_value(value["project"]),
          "physical synthetic configuration")
    origin=value["origin"];u=urlsplit(origin)
    check(u.scheme=="https" and bool(u.hostname) and u.username is None and u.password is None and
          origin=="https://"+u.netloc and not u.path and not u.query and not u.fragment,
          "exact HTTPS origin")
    if not song:check(type(value["close_at"]) is int and now+360<value["close_at"]<=now+3600,"physical window")
    if "pilot_endpoint" in value:
        check(type(value["pilot_endpoint"]) is str and bool(value["pilot_endpoint"]) and
              value["service_name"]==PILOT_NAME and value["service_port"]==PILOT_PORT and
              value["port"]==PILOT_PORT,"explicit Contabo pilot service profile")
    service=remote_service_option(value["service_name"],value["service_port"],value.get("pilot_endpoint"))
    validate_remote_endpoint(value["host"],value["port"],service=service)
    anchors=value["anchors"]
    check(fields(anchors,{"server-ca.pem","client-ca.pem"}) and
          all(fields(v,{"pem_sha256","der_sha256"}) and all(sha_value(x) for x in v.values()) for v in anchors.values()) and
          anchors["server-ca.pem"]["der_sha256"]!=anchors["client-ca.pem"]["der_sha256"],"distinct CA pins")
    rows=value["sources"]
    if not song:check(type(rows) is list and len(rows)==4 and
          all(fields(r,{"path","kind","sha256","size_bytes"}) and type(r["path"]) is str and
              sha_value(r["sha256"]) and type(r["size_bytes"]) is int and 0<r["size_bytes"]<=MAX_SOURCE for r in rows) and
          tuple(r["kind"] for r in rows)==KINDS and sum(r["size_bytes"] for r in rows)<=MAX_TOTAL,
          "four bounded synthetic originals")
    return service

def private_file(path):
    path=Path(path)
    check(plain_path(path) and path.resolve(strict=True)==path and path.is_file(),"private regular file")
    parent=private(path.parent)
    if os.name=="nt":
        from native_fs import verify_private
        verify_private(path)
    else:
        info=path.lstat()
        check(info.st_uid==os.getuid() and info.st_mode&0o077==0,"private file mode")
    return parent

def checked_sources(rows):
    result=[];identities=set()
    for row in rows:
        path=Path(row["path"])
        check(path.is_absolute() and path.resolve(strict=True)==path and plain_path(path),"local canonical selection")
        check(path.suffix.lower() in ({".mp4",".mov"} if row["kind"]=="video" else {".wav"}),"source type")
        check_windows_path_budget(path)
        root=private(path.parent)
        with root.open() as fd,regular(fd,locator(path.name)) as stream:
            from local import file_identity
            identity=tuple(file_identity(stream))
            check(identity not in identities and os.fstat(stream.fileno()).st_nlink==1,"distinct local originals")
            identities.add(identity)
            check(hash_stream(stream,limit=MAX_SOURCE)==(row["sha256"],row["size_bytes"]),"source pin changed")
        result.append((path,row["kind"],row["sha256"],row["size_bytes"]))
    return tuple(result)

def new_private(parent,name):
    with parent.open() as fd:mkdir_at(fd,name);sync_dir(fd)
    return private(parent.path/name)

def window_anchors(trust,rows,close_at):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from datetime import datetime,timezone,timedelta
    for name,pins in rows.items():
        path=trust/name
        private_file(path)
        check(path.stat().st_size<=4096 and file_sha(path)==pins["pem_sha256"],"CA PEM pin")
        raw=path.read_bytes()
        check(raw.count(b"-----BEGIN CERTIFICATE-----")==raw.count(b"-----END CERTIFICATE-----")==1,
              "single pinned CA required")
        cert=x509.load_pem_x509_certificate(raw)
        check(cert.fingerprint(hashes.SHA256()).hex()==pins["der_sha256"] and
              cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca and
              cert.not_valid_before_utc<=datetime.now(timezone.utc) and
              cert.not_valid_after_utc>datetime.fromtimestamp(close_at,timezone.utc)+timedelta(hours=24),
              "CA DER/role/window")
    return True

class NativePhysical:
    """No historic credential reuse, no web paths, no new authority."""
    def __init__(self,accepted,*,root,config):
        check(sys.platform in ("win32","darwin") and sys.flags.isolated and sys.flags.dont_write_bytecode,
              "native isolated interpreter")
        if sys.platform=="win32":
            import ctypes
            check(platform.machine().lower()=="amd64" and sys.getwindowsversion().build==19045 and
                  not ctypes.windll.shell32.IsUserAnAdmin(),"ordinary Windows x64 profile")
        else:
            check(platform.machine()=="arm64" and os.getuid()!=0,"ordinary Mac ARM64 profile")
        self.service=config_shape(config,int(time.time()),target=sys.platform)
        self.accepted=accepted;self.config=config
        self.root=private(root);self.state=private(root/"state").path
        if sys.platform=="win32":
            import win32api
            check(ctypes.windll.kernel32.GetDriveTypeW(str(root.anchor))==3 and
                  win32api.GetVolumeInformation(str(root.anchor))[4].upper()=="NTFS",
                  "local NTFS required")
        else:
            import plistlib,subprocess
            device=subprocess.check_output(["/bin/df","-P",str(root)],text=True,timeout=10).splitlines()[-1].split()[0]
            fs=plistlib.loads(subprocess.check_output(["/usr/sbin/diskutil","info","-plist",device],timeout=10))
            check(fs.get("FilesystemType")=="apfs","local APFS required")
        self.profiles=private(root/"wan-profiles")
        self.trust=private(root/"h43-trust").path
        self.mode=config.get("mode","initial")
        association=config.get("association_id")
        # No attempt number, overlay or arbitrary destination supplied by web.
        # The explicit association is reused for this device's lifecycle.
        self.folder=self.profiles.path/(association or "h43-physical")
        self.export=root/("export-"+association if association else "h43-export")
        self.environment=config["environment"];self.origin=config["origin"]
        self.song_enabled=config.get("service_mode")==PERSISTENT
        self.original_budget=config.get("original_budget",8*1024**3)
        self.leaf_policy=config.get("leaf_policy","leaf-24h-v1")
        self.host,self.port=config["host"],config["port"]
        self.close_at=min(int(time.time())+900,config["service_until"]) if self.song_enabled else config["close_at"]
        import threading
        self.stop_event=threading.Event()
        self.mono_until=time.monotonic()+self.close_at-time.time()
        self.session_until=None;self.admission_ticket=None;self.source_meta=None
        self.owner,self.project=config["owner"],config["project"]
        self.admission_context=None
        if "admission" in config:
            self.admission_context={"window_id":config["admission"]["window_id"],"owner":self.owner,
                "project":self.project,"association_id":config["association_id"],"mode":self.mode,
                "device_id":config.get("device_id")}
        self.sources=() if self.song_enabled else checked_sources(config["sources"])
        # Stable state/lock, same local volume, no fallback on publication.
        private_file(self.state/"companion.lock")
        check((self.state/"companion.lock").stat().st_size==1 and
              private(self.state).identity[0]==self.root.identity[0],"stable installation state")
        self.scope=None;self.choice=None;self.profile=None;self.invite=None
        with installation_lock(private(self.state)):
            if self.mode=="initial":self.fresh()
            else:self.existing_profile()
        window_anchors(self.trust,config["anchors"],self.close_at)
        check_workspace_path_budget(self.state/"w"/"00000000-0000-4000-8000-000000000000")
        # Same complete MIX admission policy used before assignment.
        check_mix_admission_paths(self.state,self.state/("0"*64),
                                  "00000000-0000-4000-8000-000000000000")
    def existing_profile(self):
        from credentials import CredentialProfile
        from lifecycle import binding_id,read
        check(self.mode=="existing","explicit existing association")
        folder=private(self.folder);export=private(self.export)
        profile=CredentialProfile(folder.path,self.state,self.trust/"server-ca.pem",
                                  self.trust/"client-ca.pem",self.service,leaf_policy=self.leaf_policy)
        selected,scope=profile.selected()
        expected={"owner":self.owner,"project":self.project,"device":self.config["device_id"],
                  "origin":self.origin,"environment":self.environment}
        check(scope==expected,"existing credential scope")
        assoc=private(self.state/binding_id(scope))
        check(read(assoc,"scope.json")==scope and
              read(assoc,"destination.json")=={"root":str(export.path),"identity":list(export.identity)} and
              export.identity[0]==self.root.identity[0],"existing destination identity")
        return profile,selected,scope

    def persistent_context(self):
        check(self.song_enabled,"explicit persistent mode")
        return {"service_mode":PERSISTENT,"owner":self.owner,"project":self.project,
                "association_id":self.config["association_id"],"mode":"existing",
                "device_id":self.config["device_id"]}

    def resume(self,body):
        from integrated_client import IntegratedClient,MIX_CAP
        check(self.close_at-time.time()>360,"existing explicit owner/project/window")
        expected={"owner":self.owner,"project":self.project}
        if self.song_enabled:
            check(fields(body,{"owner","project","admission"}) and
                  {k:body[k] for k in expected}==expected and self.admission_ticket is None,
                  "explicit persistent admission")
            ticket=body["admission"]
            now=int(time.time())
            check(fields(ticket,{"service_mode","window_id","association_id","device_id","challenge","challenge_until","session_until"}) and
                  ticket["service_mode"]==PERSISTENT and uuid4_value(ticket["window_id"]) and
                  ticket["association_id"]==self.config["association_id"] and ticket["device_id"]==self.config["device_id"] and
                  sha_value(ticket["challenge"]) and type(ticket["challenge_until"]) is int and
                  now<ticket["challenge_until"]<=now+300 and type(ticket["session_until"]) is int and
                  now+360<ticket["session_until"]<=min(now+28800,self.config["service_until"]),
                  "persistent ticket scope or horizon")
            self.admission_ticket=dict(ticket)
        else:check(body==expected,"existing explicit owner/project")
        with installation_lock(private(self.state)):
            window_anchors(self.trust,self.config["anchors"],self.close_at)
            profile,folder,scope=self.existing_profile()
            until=self.close_at
            if self.song_enabled:
                from cryptography import x509
                from credentials import trusted_pem
                until=self.admission_ticket["session_until"]
                leaf=x509.load_pem_x509_certificate((folder/"device.crt").read_bytes())
                check(604800<=(leaf.not_valid_after_utc-leaf.not_valid_before_utc).total_seconds()<=604860,
                      "persistent profile requires issued seven-day leaf; maintenance separate")
                bounds=[int(leaf.not_valid_after_utc.timestamp())]
                for name in ("server-ca.pem","client-ca.pem"):
                    ca=x509.load_pem_x509_certificate(trusted_pem(self.trust/name))
                    bounds.append(int(ca.not_valid_after_utc.timestamp()))
                check(until<=min(bounds),"session exceeds selected authority")
            peer=IntegratedClient(self.host,self.port,self.trust/"server-ca.pem",folder/"device.crt",
                                  folder/"device.key",scope,timeout=5,remote_service=self.service,
                                  mix_enabled=True,close_at=until,song_enabled=self.song_enabled,original_budget=self.original_budget)
            check(peer.hello()["scope"]==scope and MIX_CAP in peer.negotiated and
                  (not self.song_enabled or SONG_CAPABILITY in peer.negotiated),"existing device not active")
            self.profile,self.scope=profile,scope
            if self.song_enabled:
                check(time.time()<until-5,"session expired during hello")
                self.close_at=self.session_until=until
                self.mono_until=time.monotonic()+until-time.time()
        return scope

    def select_song(self,adapter):
        check(self.song_enabled and self.scope is not None and self.session_until is not None,"active song session required")
        from song_selection import select_song_sources
        result=select_song_sources(self,adapter)
        if result is None:return None
        self.sources,self.source_meta=result
        return {"sources":self.source_meta,"budget_bytes":self.original_budget}

    def fresh(self):
        check(self.mode=="initial","new association requires initial mode")
        check(not os.path.lexists(self.folder) and not os.path.lexists(self.export),"existing association requires explicit resume")
        ensure_idle_reservations(private(self.state))
    def probe(self,body):
        self.accepted.stop_need(body["owner"]==self.owner and body["project"]==self.project,"SCOPE_MISMATCH")
        self.accepted.stop_need(self.close_at-time.time()>360,"PROBE_WINDOW")
        with installation_lock(private(self.state)):
            self.fresh()
        self.choice=dict(body)
    def begin(self,invite):
        import credentials
        scope=credentials.checked_invitation(invite,int(time.time()))
        check(self.choice and scope["owner"]==self.owner and scope["project"]==self.project and
              scope["origin"]==self.origin and scope["environment"]==self.environment and
              time.time()+330<self.close_at and invite["expires_at"]<self.close_at-30,"physical invitation scope/window")
        with installation_lock(private(self.state)):
            self.fresh()
            check(time.time()+330<self.close_at and credentials.checked_invitation(invite,int(time.time()))==scope,
                  "invitation changed or expired")
            window_anchors(self.trust,self.config["anchors"],self.close_at)
            folder=new_private(self.profiles,self.folder.name)
            new_private(self.root,self.export.name)
            self.profile=credentials.CredentialProfile(folder.path,self.state,self.trust/"server-ca.pem",
                                                       self.trust/"client-ca.pem",self.service)
            packet=self.profile.prepare(invite)
        self.scope,self.invite=scope,invite
        return packet
    def activate(self,bundle):
        import credentials
        check(time.time()+30<self.close_at,"physical window closing")
        with installation_lock(private(self.state)):
            self.accepted.complete(self.profile,self.invite,bundle,self.host,self.port,True,self.profile.now(),credentials)
            _,scope=self.profile.selected()
            check(scope==self.scope,"activated scope changed")
        self.invite=None
        return scope

def run(physical,accepted,adapter,worker,h41_folder,h42_folder,*,browser_open=None):
    from contextlib import nullcontext
    with (installation_lock(private(physical.state),filename="companion-session.lock") if getattr(physical,"song_enabled",False) else nullcontext()):
        return _run(physical,accepted,adapter,worker,h41_folder,h42_folder,browser_open=browser_open)

def _run(physical,accepted,adapter,worker,h41_folder,h42_folder,*,browser_open=None):
    key=secrets.token_bytes(32);channel=secrets.token_hex(32)
    base=accepted.Ceremony(physical,channel)
    ceremony=IntegratedCeremony(accepted,base,sources=physical.sources,frame_adapter=adapter,mix_worker=worker,
                                physical_environment=physical.environment)
    with loopback_server(accepted,ceremony,h41_folder,h42_folder,key=key,origin=physical.origin,
                         native_platform=sys.platform,source_labels=None if getattr(physical,"song_enabled",False) else tuple(row[0].name for row in physical.sources)) as server:
        server.timeout=1
        check((browser_open or webbrowser.open)("http://127.0.0.1:"+str(server.server_port)+"/#"+key.hex()+"-"+channel,new=1),"local browser refused")
        print("H43_LOCAL_READY; autoriza en Montara; no cierres Companion.",flush=True)
        first=time.monotonic()+180;delivery=None
        while not server.rpc.failed and ceremony.phase not in ("stop","delivered","session-closed"):
            if ceremony.waiting_stop(first):break
            if ceremony.phase=="result":
                if delivery is None:delivery=time.monotonic()+20
                if time.monotonic()>delivery:break
            server.handle_request()
        if getattr(physical,"song_enabled",False):
            physical.stop_event.set()
            # Stop admission to new local requests and wait for the bounded
            # control owner before touching a view or its handles.
            with server.control_lock:
                if ceremony.slice is not None and not ceremony.slice.preview.closed:
                    ceremony.slice.preview.close()
        if ceremony.phase=="session-closed":
            print("H44_LOCAL_SESSION_CLOSED=PASS; LINK_PRESERVED",flush=True)
            return
        if ceremony.phase not in ("result","delivered"):
            waiting=ceremony.waiting_stop(first)
            failure=server.rpc.failure or getattr(base,"failure",None) or accepted.stop_body(ceremony.phase,waiting or "UNEXPECTED")
            print("H43_STOP_PHASE="+failure["phase"]+"; CODE="+failure["code"]+"; PRESERVE; NO_RETRY",flush=True)
            raise RuntimeError("physical session stopped; preserve")
        print("H43_LOCAL_RESULT=PASS; recibo y MP4 local; reproduccion humana pendiente.",flush=True)
        if sys.platform=="win32":
            try:os.startfile(str(physical.export))
            except OSError:print("H43_OPEN_FOLDER=NOT_OPENED",flush=True)
        else:
            import subprocess
            subprocess.run(["/usr/bin/open",str(physical.export)],check=False,timeout=15)
