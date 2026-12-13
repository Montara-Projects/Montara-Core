"""Mantenimiento trust-epoch-v1 atendido. Fuera del slot sellado.
Los sobres privados son proyecciones del operador, no un protocolo Core nuevo.
No ejecuta Session, no crea una autoridad ni concede ingreso.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import time

MANIFEST="9745c8b12c7eb442f3432c0d6765eeddba35bca5cf17134c68848f2e1c8c463a"
SEAL="7a096bb358d0dd17678216ee683fd21d23497f65d04210989e994df9e99ef200"
RECIPE="18c462d711ea9d9a8c2a870affbd4c4bf66ef76c"
TREE="c1b43a1345b1fae7c828dd0552f0e7cdc4dea50a"
RUNTIME="4d6f5f81a4bca11191c4c7c6b43632694d0a4ce74e068619d8fdc161d469859a"
NAMES=("server-ca.pem","client-ca.pem")
POLICY="h44-180d-v1"
APPROVAL="FER_APPROVED_H44_TRUST_EPOCH_MAINTENANCE"
HEX=re.compile(r"[a-f0-9]{64}")
SAFE=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}")
LIMIT=1024*1024

class Stop(RuntimeError):
    pass

def need(ok,reason):
    if not ok:
        raise Stop(reason)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def file_sha(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()

def exact(x,keys):
    return type(x) is dict and set(x)==set(keys)

def hex64(x):
    return type(x) is str and HEX.fullmatch(x) is not None

def enc(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")

def unique(rows):
    out={}
    for k,v in rows:
        need(k not in out,"DUPLICATE_KEY")
        out[k]=v
    return out

def decode(raw):
    return json.loads(raw,object_pairs_hook=unique)

def plain(p):
    need(p.is_absolute() and p.resolve(strict=True)==p,"CANONICAL_PATH")
    for x in (*p.parents,p):
        s=x.lstat()
        need(not stat.S_ISLNK(s.st_mode) and not getattr(s,"st_file_attributes",0)&0x400,"REPARSE")
    return p

def bootstrap(root):
    """Authenticate the existing slot before importing its maintenance modules.
    The operator must independently verify this script and the interpreter BEFORE launch.
    No preflight AV, Git, Build or Session.
    """
    import ctypes
    import platform
    need(sys.platform=="win32" and sys.flags.isolated and sys.flags.dont_write_bytecode
         and sys.version_info[:3]==(3,12,10) and platform.machine().lower()=="amd64"
         and sys.getwindowsversion().build==19045 and not ctypes.windll.shell32.IsUserAnAdmin(),
         "ORDINARY_WINDOWS08")
    root=plain(root)
    need(root.name=="MontaraV2Lab","ROOT_IDENTITY")
    slot=plain(root/"slots"/MANIFEST)
    exe=plain(slot/"venv/Scripts/python.exe")
    base=plain(root/"runtime/python.exe")
    need(Path(sys.executable).resolve()==exe and Path(sys.prefix).resolve()==slot/"venv"
         and Path(sys._base_executable).resolve()==base and file_sha(base)==RUNTIME,"INTERPRETER")
    seal=plain(slot/"installed.json")
    manifest=plain(slot/"manifest.json")
    need(file_sha(seal)==SEAL and file_sha(manifest)==MANIFEST,"SLOT_PIN")
    s=decode(seal.read_bytes());m=decode(manifest.read_bytes())
    need(s["format"]==m["format"]==6 and s["manifest_sha256"]==MANIFEST
         and m["recipe_commit"]==RECIPE and m["recipe_tree"]==TREE,"SLOT_RECIPE")
    rows=s["files"];found=set();total=0
    need(type(rows) is dict and 0<len(rows)<=30000,"SLOT_INVENTORY")
    for parent,dirs,files in os.walk(slot,followlinks=False):
        for name in sorted(dirs+files):
            p=plain(Path(parent)/name);rel=p.relative_to(slot).as_posix()
            if rel=="installed.json":
                continue
            need(rel in rows,"SLOT_EXTRA")
            info=p.lstat()
            if stat.S_ISDIR(info.st_mode):
                row={"directory":True}
            else:
                need(stat.S_ISREG(info.st_mode),"SLOT_FILE")
                total+=info.st_size
                need(total<=2*1024**3,"SLOT_SIZE")
                row={"bytes":info.st_size,"sha256":file_sha(p)}
            need(rows[rel]==row,"SLOT_BYTES")
            found.add(rel)
            if len(found)%500==0:
                print("TRUST_EPOCH_SLOT_READBACK="+str(len(found)),flush=True)
    need(found==set(rows),"SLOT_MISSING")
    app=slot/"app"
    sys.path[:0]=[str(app/"companion_h3_3"),str(app/"companion_h3_2")]
    system=plain(Path(os.environ["SystemRoot"]))
    for k in tuple(os.environ):
        if k.startswith(("GIT_","PYTHON","PIP_")):
            del os.environ[k]
    os.environ.update(PATH=os.pathsep.join(map(str,(root/"runtime",system/"System32",system))),
                      HOME=str(root/"home"),USERPROFILE=str(root/"home"),
                      APPDATA=str(root/"appdata"),LOCALAPPDATA=str(root/"localdata"),
                      TEMP=str(root/"tmp"),TMP=str(root/"tmp"))
    import native_fs
    import win32api
    for i,p in enumerate((root,slot,seal,*(slot/k for k in sorted(found))),1):
        native_fs.verify_private(p)
        if i%500==0:
            print("TRUST_EPOCH_SLOT_ACL="+str(i),flush=True)
    import client,credentials,lifecycle,local,pairing
    for mod,folder in ((native_fs,"companion_h3_2"),(local,"companion_h3_2"),
                       (client,"companion_h3_3"),(credentials,"companion_h3_3"),
                       (lifecycle,"companion_h3_3"),(pairing,"companion_h3_3")):
        need(Path(mod.__file__).resolve()==app/folder/(mod.__name__+".py"),"MODULE_ORIGIN")
    import montara_core,cryptography
    for mod in (montara_core,cryptography,win32api):
        need(Path(mod.__file__).resolve().is_relative_to(slot/"venv"),"DEPENDENCY_ORIGIN")
    need(ctypes.windll.kernel32.GetDriveTypeW(str(root.anchor))==3
         and win32api.GetVolumeInformation(str(root.anchor))[4].upper()=="NTFS","LOCAL_NTFS")
    print("TRUST_EPOCH_SLOT=PASS NO_BUILD NO_AV",flush=True)

# Existing native custody primitives are used after bootstrap. Tests import
# the identical source modules from the frozen recipe, not a mock filesystem.
def private(p):
    from lifecycle import private as existing
    return existing(plain(p))

def read_bytes(p,limit=LIMIT):
    from credentials import private_bytes
    p=plain(p)
    s=p.lstat()
    need(stat.S_ISREG(s.st_mode) and s.st_nlink==1,"PRIVATE_FILE")
    return private_bytes(private(p.parent),p.name,limit)

def pinned(p,digest,limit=LIMIT):
    need(hex64(digest),"PIN_FORMAT")
    raw=read_bytes(p,limit)
    need(sha(raw)==digest,"INPUT_PIN")
    return decode(raw)

def put(p,raw):
    from credentials import put as existing
    existing(private(p.parent),p.name,raw)
    need(read_bytes(p,max(LIMIT,len(raw)))==raw,"WRITE_READBACK")

def mkdir(p):
    from local import mkdir_at,sync_dir
    if not os.path.lexists(p):
        with private(p.parent).open() as fd:
            mkdir_at(fd,p.name);sync_dir(fd)
    return private(p)

def file_row(p):
    from local import regular,file_identity
    s=plain(p).lstat()
    need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size<=LIMIT,"PROFILE_FILE")
    with private(p.parent).open() as fd,regular(fd,p.name) as f:
        identity=list(file_identity(f))
        raw=f.read(LIMIT+1)
        need(len(raw)==s.st_size and identity==list(file_identity(f)),"PROFILE_READBACK")
    # Identity and digests are retained only in the private transition journal.
    if os.name!="nt":
        need(s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o600,"PROFILE_MODE")
    return {"identity":identity,"sha256":sha(raw),"bytes":len(raw)}

def snapshot(p):
    if not plain(p).is_dir():
        return {"file":file_row(p)}
    identity=list(private(p).identity)
    rows={};count=0
    for parent,dirs,files in os.walk(p,followlinks=False):
        for name in sorted(dirs+files):
            x=Path(parent)/name
            rel=x.relative_to(p).as_posix()
            count+=1
            need(count<=16000,"PROFILE_CAPACITY")
            if name in dirs:
                rows[rel]={"dir":list(private(x).identity)}
            else:
                rows[rel]=file_row(x)
    return {"directory":identity,"inventory_sha256":sha(enc(rows))}

def same(p,row):
    return os.path.lexists(p) and snapshot(p)==row

def move_exclusive(src,dst,row):
    """Process-restart idempotence; not an atomic multi-path transaction.
    Windows rename refuses an existing target. Handles are closed by snapshot.
    The only production entry is Windows; APFS adapter needs its own gate.
    """
    need(list(private(src.parent).identity)[0]==list(private(dst.parent).identity)[0],"CROSS_VOLUME")
    if os.path.lexists(dst):
        need(not os.path.lexists(src) and same(dst,row),"MOVE_CONFLICT")
        return
    need(same(src,row),"MOVE_SOURCE_CHANGED")
    if os.name=="nt":
        os.rename(src,dst)
    else:
        # Fixture only. No POSIX overwrite semantics in a production entry.
        need(not os.path.lexists(dst),"MOVE_TARGET")
        os.rename(src,dst)
    need(not os.path.lexists(src) and same(dst,row),"MOVE_READBACK")

def ca_rows(folder,pins,*,now=None,cutoff=None):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from credentials import spki
    need(exact(pins,NAMES),"ANCHOR_SET")
    keys=[]
    for name in NAMES:
        p=pins[name]
        need(exact(p,("pem_sha256","der_sha256")) and all(hex64(v) for v in p.values()),"ANCHOR_PIN")
        raw=read_bytes(folder/name,4096)
        certs=x509.load_pem_x509_certificates(raw)
        need(len(certs)==1 and sha(raw)==p["pem_sha256"],"ANCHOR_PEM")
        cert=certs[0]
        need(cert.fingerprint(hashes.SHA256()).hex()==p["der_sha256"]
             and cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca,"ANCHOR_DER")
        cert.verify_directly_issued_by(cert)
        keys.append(spki(cert.public_key()))
        if now is not None:
            start=int(cert.not_valid_before_utc.timestamp());end=int(cert.not_valid_after_utc.timestamp())
            need(start<=now and end>cutoff+86400 and end-start==180*86400+60,"ANCHOR_POLICY_WINDOW")
    need(keys[0]!=keys[1] and pins[NAMES[0]]["der_sha256"]!=pins[NAMES[1]]["der_sha256"],"ANCHOR_ROLE_SEPARATION")
    return keys

class Epoch:
    """All public effect methods invoked with the existing installation lock.
    Operator must hold the external Session/admission fence across invocations.
    """
    def __init__(self,root,folder,plan,plan_sha,*,clock=time.time):
        from client import validate_scope,uuid4_value,remote_service_option,validate_remote_endpoint
        from lifecycle import binding_id,read
        need(exact(plan,("schema","status","policy","epoch_id","window_id","scope","association_id",
                         "predecessor","old_config_name","old_config_sha256","new_anchors",
                         "state_identity","destination_identity","cutoff"))
             and type(plan["schema"]) is int and plan["schema"]==1 and plan["status"]==APPROVAL
             and plan["policy"]==POLICY and all(uuid4_value(plan[k]) for k in ("epoch_id","window_id","association_id"))
             and hex64(plan["predecessor"]) and hex64(plan["old_config_sha256"])
             and type(plan["cutoff"]) is int,"PLAN_SHAPE")
        self.root=private(root).path
        self.folder=private(folder).path
        private(root/"maintenance")
        self.plan=plan;self.plan_sha=plan_sha;self.clock=clock
        need(folder==root/"maintenance"/plan["epoch_id"] and
             private(folder).identity[0]==private(root).identity[0],"EPOCH_PATH")
        self.state=private(root/"state")
        self.profiles=private(root/"wan-profiles").path
        self.trust=private(root/"h43-trust").path
        self.scope=validate_scope(plan["scope"])
        need(self.scope["environment"]=="h43-physical","SCOPE_ENVIRONMENT")
        name=plan["old_config_name"]
        need(type(name) is str and SAFE.fullmatch(name) and name.endswith(".json")
             and not name.endswith(("..json"," .json")),"OLD_CONFIG_NAME")
        self.old_config=pinned(self.trust/name,plan["old_config_sha256"],65536)
        c=self.old_config
        fields={"schema","mode","association_id","device_id","platform","environment","owner","project","origin",
                "host","port","service_name","service_port","close_at","anchors","sources"}
        need((exact(c,fields) or exact(c,fields|{"pilot_endpoint"})) and c["schema"]==2
             and c["mode"]=="existing" and c["platform"]=="win32" and c["association_id"]==plan["association_id"]
             and c["device_id"]==self.scope["device"]
             and all(c[k]==self.scope[k] for k in ("owner","project","origin","environment")),"OLD_CONFIG_SCOPE")
        self.service=remote_service_option(c["service_name"],c["service_port"],c.get("pilot_endpoint"))
        validate_remote_endpoint(c["host"],c["port"],service=self.service)
        self.active=self.profiles/plan["association_id"]
        self.stage_profile=folder/"new-profile"
        self.new_ca=private(folder/"new-ca").path
        self.archive=folder/"archive"
        self.journal=folder/"journal"
        dest=private(root/("export-"+plan["association_id"]))
        assoc=private(self.state.path/binding_id(self.scope))
        need(list(self.state.identity)==plan["state_identity"] and list(dest.identity)==plan["destination_identity"]
             and dest.identity[0]==self.state.identity[0]==private(root).identity[0]
             and read(assoc,"scope.json")==self.scope
             and read(assoc,"destination.json")=={"root":str(dest.path),"identity":list(dest.identity)},"STATE_DESTINATION")
        # No writes inside the state or its permanent lock.
        lock=self.state.path/"companion.lock"
        need(read_bytes(lock,1)==b"0","STABLE_LOCK") if os.name!="nt" else need(
            plain(lock).stat().st_size==1 and lock.stat().st_nlink==1,"STABLE_LOCK")
    def now(self):
        return int(self.clock())
    def window(self):
        need(self.now()+10<self.plan["cutoff"]<=self.now()+3600,"MAINTENANCE_WINDOW")
    def record(self,name,row):
        put(self.journal/(name+".json"),enc(row))
    def get(self,name):
        return decode(read_bytes(self.journal/(name+".json")))
    def has(self,name):
        return os.path.lexists(self.journal/(name+".json"))
    def binding(self):
        return {k:self.plan[k] for k in ("epoch_id","window_id","scope","association_id","predecessor")}
    def check_envelope(self,x,extra):
        common=self.binding()
        need(exact(x,{"schema",*common,*extra}) and type(x["schema"]) is int and x["schema"]==1
             and all(x[k]==v for k,v in common.items()),"OPERATOR_CORRELATION")
    def profile(self,path,ca):
        from credentials import CredentialProfile
        return CredentialProfile(path,self.state.path,ca/NAMES[0],ca/NAMES[1],self.service,clock=self.clock)
    def old_history(self):
        from pairing import load_scope
        p=self.profile(self.active,self.trust)
        previous,pending,_,_,_,resolution=p._history()
        need(previous is not None and pending is None and resolution is None,"OLD_PROFILE_UNCERTAIN")
        folder,req,active=previous
        from lifecycle import read
        bundle=p.installed_bundle(folder,{**req,**read(folder,"ready.json")},allow_expired=True)
        need(bundle["certificate_sha256"]==active["certificate_sha256"]==self.plan["predecessor"]
             and req["scope"]==self.scope and load_scope(folder.path,folder.path/"device.crt")==self.scope,"OLD_PREDECESSOR")
    def stage(self):
        self.window()
        mkdir(self.journal)
        if self.has("prepared"):
            self.prepared();return
        mkdir(self.archive);mkdir(self.stage_profile)
        need(not list(self.archive.iterdir()) and not list(self.stage_profile.iterdir()),"STAGING_NOT_EMPTY")
        self.old_history()
        old_keys=ca_rows(self.trust,self.old_config["anchors"])
        new_keys=ca_rows(self.new_ca,self.plan["new_anchors"],now=self.now(),cutoff=self.plan["cutoff"])
        need(not set(old_keys)&set(new_keys),"CA_KEY_REUSE")
        row={"plan_sha256":self.plan_sha,"old_profile":snapshot(self.active),
             "old_ca":{n:snapshot(self.trust/n) for n in NAMES},
             "new_ca":{n:snapshot(self.new_ca/n) for n in NAMES},
             "stage_identity":list(private(self.stage_profile).identity)}
        self.record("prepared",row)
    def prepared(self):
        r=self.get("prepared")
        need(r["plan_sha256"]==self.plan_sha and same(self.active,r["old_profile"])
             and all(same(self.trust/n,r["old_ca"][n]) and same(self.new_ca/n,r["new_ca"][n]) for n in NAMES)
             and list(private(self.stage_profile).identity)==r["stage_identity"]
             and not self.has("promotion"),"PREPARED_DRIFT")
        return r
    def prepare(self,envelope,input_sha):
        from credentials import checked_invitation
        self.window();self.prepared()
        self.check_envelope(envelope,("invitation",))
        invite=envelope["invitation"]
        need(checked_invitation(invite,self.now())==self.scope and invite["expires_at"]<=self.plan["cutoff"],"INVITE_SCOPE_WINDOW")
        bind={"input_sha256":input_sha,"invitation_sha256":sha(invite["invitation"].encode("ascii"))}
        self.record("invitation",bind)
        p=self.profile(self.stage_profile,self.new_ca)
        packet=p.prepare(invite)
        # Private CSR packet; never print invite, CSR or secrets to logs.
        put(self.folder/"csr-packet.json",enc(packet))
    def selected(self,path,ca):
        from credentials import private_bytes
        p=self.profile(path,ca)
        folder,scope=p.selected()
        need(scope==self.scope,"NEW_SCOPE")
        from lifecycle import read
        g=private(folder)
        issued=read(g,"issued.json");req=read(g,"request.json")
        approved=self.get("approval")
        need(issued["certificate_sha256"]==approved["certificate_sha256"]!=self.plan["predecessor"]
             and issued["expires_at"]==approved["expires_at"]
             and req["invitation_sha256"]==self.get("invitation")["invitation_sha256"]
             and req["previous"] is None and g.path.name=="g00000001","NEW_CREDENTIAL")
        return {"certificate_sha256":issued["certificate_sha256"],"expires_at":issued["expires_at"]}
    def complete(self,envelope,input_sha):
        self.window();self.prepared()
        self.check_envelope(envelope,("invitation_sha256","bundle"))
        bind=self.get("invitation")
        need(envelope["invitation_sha256"]==bind["invitation_sha256"],"APPROVAL_INVITE")
        invitation=pinned(self.folder/"invitation.json",bind["input_sha256"])["invitation"]
        p=self.profile(self.stage_profile,self.new_ca)
        folder,_=p.pending_request()
        need(not os.path.lexists(folder.path/"confirm-intent.json"),"CONFIRM_UNCERTAIN_USE_RECOVER")
        bundle=envelope["bundle"]
        need(type(bundle) is dict and bundle.get("scope")==self.scope
             and hex64(bundle.get("certificate_sha256")) and bundle["certificate_sha256"]!=self.plan["predecessor"],"APPROVAL_SCOPE")
        p.install(bundle)
        self.record("approval",{"input_sha256":input_sha,"certificate_sha256":bundle["certificate_sha256"],
                                "expires_at":bundle["expires_at"]})
        p.confirm(invitation,self.old_config["host"],self.old_config["port"],consent=True)
        self.record("local-confirmed",self.selected(self.stage_profile,self.new_ca))
    def recover(self,proof):
        self.window();self.prepared()
        self.check_envelope(proof,("invitation_sha256","certificate_sha256","state","allow_hello"))
        need(proof["invitation_sha256"]==self.get("invitation")["invitation_sha256"]
             and proof["certificate_sha256"]==self.get("approval")["certificate_sha256"]
             and proof["state"]=="confirmed" and proof["allow_hello"] is True,"RECOVERY_READBACK")
        p=self.profile(self.stage_profile,self.new_ca)
        p.recover(self.old_config["host"],self.old_config["port"])
        self.record("local-confirmed",self.selected(self.stage_profile,self.new_ca))
    def status(self,proof,local):
        # Exact response agreed with Archi: POST renewal-status. The outer
        # closure is separately attested by operator/Efrain, not returned by Core.
        self.check_envelope(proof,("status","closed","no_work","invitation_sha256"))
        expected={"schema":1,"window_id":self.plan["window_id"],"epoch_id":self.plan["epoch_id"],
                  "scope":self.scope,"association_id":self.plan["association_id"],
                  "previous_fingerprint":self.plan["predecessor"],**local,
                  "state":"confirmed","hello_verified":True}
        need(proof["status"]==expected and type(proof["status"]["schema"]) is int
             and proof["status"]["hello_verified"] is True and proof["closed"] is True and proof["no_work"] is True
             and proof["invitation_sha256"]==self.get("invitation")["invitation_sha256"],"REMOTE_READBACK_OR_CLOSURE")
    def finalize(self,proof,input_sha):
        r=self.get("prepared")
        need(r["plan_sha256"]==self.plan_sha,"PLAN_CHANGED")
        local=self.get("local-confirmed")
        self.status(proof,local)
        need(local["expires_at"]>self.now()+300,"PROMOTION_LEAF_MARGIN")
        if not self.has("promotion"):
            self.prepared()
            need(self.selected(self.stage_profile,self.new_ca)==local,"LOCAL_READBACK")
            row={"proof_sha256":input_sha,"new_profile":snapshot(self.stage_profile)}
            self.record("promotion",row)
        move=self.get("promotion")
        need(move["proof_sha256"]==input_sha,"READBACK_CHANGED")
        # A durable promotion intent precedes all moves. No old profile can
        # become selectable again; no overwrite, no rollback, no network here.
        steps=[("archive-profile",self.active,self.archive/"old-profile",r["old_profile"]),
               ("install-profile",self.stage_profile,self.active,move["new_profile"])]
        steps += [("archive-"+n,self.trust/n,self.archive/n,r["old_ca"][n]) for n in NAMES]
        steps += [("install-"+n,self.new_ca/n,self.trust/n,r["new_ca"][n]) for n in NAMES]
        for step,src,dst,row in steps:
            if self.has(step):
                # The destination of an archive step stays historical. The
                # former source may now hold the new profile/anchor.
                need(self.get(step)==row and same(dst,row),"COMPLETED_MOVE_DRIFT")
                continue
            move_exclusive(src,dst,row)
            self.record(step,row)
        need(self.selected(self.active,self.trust)==local,"PROMOTED_PROFILE")
        self.record("complete",{"proof_sha256":input_sha,**local})
    def session_config(self,close_at):
        need(self.has("complete") and type(close_at) is int
             and self.now()+360<close_at<=self.now()+3600,"ORDINARY_WINDOW")
        r=self.get("prepared");move=self.get("promotion")
        need(r["plan_sha256"]==self.plan_sha and same(self.active,move["new_profile"])
             and same(self.archive/"old-profile",r["old_profile"])
             and all(same(self.archive/n,r["old_ca"][n]) and same(self.trust/n,r["new_ca"][n]) for n in NAMES),
             "COMPLETED_TRANSITION_DRIFT")
        current=self.selected(self.active,self.trust)
        done=self.get("complete")
        need(all(done[k]==v for k,v in current.items()) and current["expires_at"]>close_at+300,"ORDINARY_LEAF_MARGIN")
        ca_rows(self.trust,self.plan["new_anchors"],now=self.now(),cutoff=close_at)
        # New config is an unsigned local candidate, not Session authorization.
        # Old config retained; new close_at must be approved independently.
        value={**self.old_config,"anchors":self.plan["new_anchors"],"close_at":close_at}
        name="session-renewal-"+self.plan["epoch_id"]+"-"+str(close_at)+".json"
        put(self.trust/name,enc(value))
        return sha(enc(value))

def parse_attended(line):
    """Fixed local console vocabulary; never shell, arbitrary path or token."""
    parts=line.split()
    need(1<=len(parts)<=2,"ATTENDED_COMMAND")
    action=parts[0]
    if action in ("stage","exit"):
        need(len(parts)==1,"ATTENDED_COMMAND")
        return action,None,None
    if action in ("prepare","complete","recover","finalize"):
        need(len(parts)==2 and hex64(parts[1]),"ATTENDED_PIN")
        return action,parts[1],None
    if action=="session-config":
        need(len(parts)==2 and re.fullmatch(r"[1-9][0-9]{0,11}",parts[1]),"ATTENDED_CUTOFF")
        return action,None,int(parts[1])
    raise Stop("ATTENDED_COMMAND")

def execute(e,folder,action,input_sha,close_at):
    if action=="stage":
        e.stage()
    elif action=="prepare":
        e.prepare(pinned(folder/"invitation.json",input_sha),input_sha)
    elif action=="complete":
        e.complete(pinned(folder/"approval.json",input_sha),input_sha)
    elif action=="recover":
        e.recover(pinned(folder/"recovery.json",input_sha))
    elif action=="finalize":
        e.finalize(pinned(folder/"readback.json",input_sha),input_sha)
    elif action=="session-config":
        print("TRUST_EPOCH_CONFIG_SHA256="+e.session_config(close_at),flush=True)
    else:
        raise Stop("ACTION")
    print("TRUST_EPOCH_"+action.upper().replace("-","_")+"=PASS NO_BUILD NO_AV NO_SESSION",flush=True)

def main():
    a=argparse.ArgumentParser(allow_abbrev=False)
    a.add_argument("--root",type=Path,required=True)
    a.add_argument("--epoch",required=True)
    a.add_argument("--plan-sha256",required=True)
    a.add_argument("--approval",required=True)
    a.add_argument("--input-sha256")
    a.add_argument("--session-close-at",type=int)
    a.add_argument("action",choices=("stage","prepare","complete","recover","finalize","session-config","attended"))
    a=a.parse_args()
    need(a.approval==APPROVAL,"EXPLICIT_APPROVAL")
    bootstrap(a.root)
    from client import uuid4_value
    from lifecycle import installation_lock,ensure_idle_reservations
    import native_fs
    need(uuid4_value(a.epoch),"EPOCH_ID")
    folder=private(a.root/"maintenance"/a.epoch).path
    need(plain(Path(__file__).resolve()).parent==folder,"EXTERNAL_TOOL_LOCATION")
    native_fs.verify_private(Path(__file__).resolve())
    plan=pinned(folder/"plan.json",a.plan_sha256)
    need(plan["epoch_id"]==a.epoch,"EPOCH_ID")
    state=private(a.root/"state")
    lock=plain(state.path/"companion.lock")
    native_fs.verify_private(lock)
    need(lock.stat().st_size==1 and lock.stat().st_nlink==1,"STABLE_LOCK")
    with installation_lock(state):
        ensure_idle_reservations(state)
        if a.action!="attended":
            execute(Epoch(a.root,folder,plan,a.plan_sha256),folder,a.action,a.input_sha256,a.session_close_at)
            return
        need(sys.stdin.isatty() and sys.stdout.isatty()
             and a.input_sha256 is None and a.session_close_at is None,"ATTENDED_TERMINAL")
        print("TRUST_EPOCH_ATTENDED_READY=1 SLOT_CHECKED LOCK_HELD",flush=True)
        # One attended process, no extra listener, daemon or automatic retry.
        # Operator stages each pinned input by the authorized private channel.
        # All failures, Ctrl+C and EOF leave the journal and release the lock.
        # Each phase still checks plan, identity and window; only one costly
        # slot verification. On process loss use standalone recovery.
        while True:
            action,input_sha,close_at=parse_attended(input("Fase de mantenimiento (o exit): "))
            if action=="exit":
                print("TRUST_EPOCH_ATTENDED_EXIT=1",flush=True)
                return
            current=pinned(folder/"plan.json",a.plan_sha256)
            need(current==plan,"PLAN_CHANGED")
            ensure_idle_reservations(state)
            execute(Epoch(a.root,folder,current,a.plan_sha256),folder,action,input_sha,close_at)

if __name__=="__main__":
    try:
        main()
    except (Exception,KeyboardInterrupt) as exc:
        # Only known constant reasons; never untrusted values or tracebacks.
        reason=str(exc) if type(exc) is Stop else type(exc).__name__
        print("TRUST_EPOCH_STOP="+reason+"; PRESERVE; NO_REPLAY",flush=True)
        raise SystemExit(1) from None
