"""First attended same-epoch seven-day leaf rotation, in a sealed song slot.

No new CA, profile, association, listener, Session or media execution.
The operator holds the external closed-release/admission fence; the local
session and installation locks are held for the complete attended operation.
"""
import json
import os
from pathlib import Path
import re
import sys
import time

from client import check,exact_dict,sha_value,uuid4_value,validate_scope,remote_service_option,validate_remote_endpoint,_unique
from credentials import CredentialProfile,checked_invitation,private_bytes,put,sha
from lifecycle import private,read,write,child,binding_id,installation_lock,ensure_idle_reservations
from pairing import load_scope

APPROVAL="FER_APPROVED_H44_LEAF_7D_MAINTENANCE"
POLICY="leaf-7d-v1"
NAMES=("server-ca.pem","client-ca.pem")
PLAN_FIELDS={"schema","status","policy","epoch_id","window_id","scope","association_id",
             "predecessor","old_config_name","old_config_sha256","new_anchors",
             "state_identity","destination_identity","cutoff"}
CONFIG_FIELDS={"schema","mode","association_id","device_id","platform","environment","owner","project","origin",
               "host","port","service_name","service_port","close_at","anchors","sources"}

def enc(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")

def raw_private(root,name,limit=65536):
    if os.name=="nt":
        from native_fs import verify_private
        verify_private(root.path/name)
    return private_bytes(root,name,limit)

def pinned(root,name,digest):
    check(sha_value(digest),"required input pin")
    raw=raw_private(root,name)
    check(sha(raw)==digest,"input pin changed")
    return json.loads(raw,object_pairs_hook=_unique)

def leaf_duration(bundle,now):
    from cryptography import x509
    cert=x509.load_pem_x509_certificate(bundle["certificate"].encode("ascii"))
    start=int(cert.not_valid_before_utc.timestamp())
    end=int(cert.not_valid_after_utc.timestamp())
    check(type(bundle["expires_at"]) is int and end==bundle["expires_at"] and
          604800<=end-start<=604860 and start<=now<end,"exact seven-day leaf required")
    # CredentialProfile separately verifies the key, CSR, role, issuer and scope.

class Rotation:
    def __init__(self,root,folder,plan,plan_sha,slot_binding,*,clock=time.time):
        check(exact_dict(plan,PLAN_FIELDS) and type(plan["schema"]) is int and plan["schema"]==1 and
              plan["policy"]==POLICY and plan["status"]==APPROVAL and
              all(uuid4_value(plan[k]) for k in ("epoch_id","window_id","association_id")) and
              plan["epoch_id"]!=plan["window_id"] and sha_value(plan["predecessor"]) and
              type(plan["cutoff"]) is int and sha_value(plan_sha) and
              exact_dict(slot_binding,{"manifest_sha256","seal_sha256"}) and
              all(sha_value(x) for x in slot_binding.values()),"same-epoch leaf plan")
        self.root=private(root);self.folder=private(folder);self.plan=plan;self.clock=clock
        check(self.folder.path==self.root.path/"maintenance"/plan["window_id"] and
              self.folder.identity[0]==self.root.identity[0],"separate rotation path")
        self.scope=validate_scope(plan["scope"])
        check(self.scope["environment"]=="h43-physical","scope environment")
        self.binding={k:plan[k] for k in ("epoch_id","window_id","scope","association_id","predecessor")}
        self.state=private(root/"state")
        self.trust=private(root/"h43-trust")
        name=plan["old_config_name"]
        check(type(name) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}\.json",name),
              "existing config name")
        c=pinned(self.trust,name,plan["old_config_sha256"])
        check((exact_dict(c,CONFIG_FIELDS) or exact_dict(c,CONFIG_FIELDS|{"pilot_endpoint"})) and
              c["schema"]==2 and c["mode"]=="existing" and c["platform"]=="win32" and
              c["association_id"]==plan["association_id"] and c["device_id"]==self.scope["device"] and
              all(c[k]==self.scope[k] for k in ("owner","project","origin","environment")) and
              c["anchors"]==plan["new_anchors"],"accepted existing config and unchanged anchors")
        self.config=c
        # The accepted historical transition is read-only. This is the FIRST
        # extension of its leaf, not a second trust_epoch or a general renewer.
        epoch=private(root/"maintenance"/plan["epoch_id"])
        epoch_journal=private(epoch.path/"journal")
        epoch_raw=raw_private(epoch,"plan.json")
        done_raw=raw_private(epoch_journal,"complete.json")
        old=json.loads(epoch_raw,object_pairs_hook=_unique)
        done=json.loads(done_raw,object_pairs_hook=_unique)
        check(all(old[k]==plan[k] for k in ("epoch_id","scope","association_id","new_anchors")) and
              done["certificate_sha256"]==plan["predecessor"],"accepted epoch/predecessor")
        self.fixed={"plan_sha256":plan_sha,**slot_binding,"epoch_plan_sha256":sha(epoch_raw),
                    "epoch_complete_sha256":sha(done_raw)}
        dest=private(root/("export-"+plan["association_id"]))
        assoc=private(self.state.path/binding_id(self.scope))
        check(list(self.state.identity)==plan["state_identity"] and list(dest.identity)==plan["destination_identity"] and
              self.root.identity[0]==self.state.identity[0]==dest.identity[0] and
              read(assoc,"scope.json")==self.scope and
              read(assoc,"destination.json")=={"root":str(dest.path),"identity":list(dest.identity)},
              "existing installation and destination")
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        pins=c["anchors"]
        check(exact_dict(pins,set(NAMES)) and pins[NAMES[0]]["der_sha256"]!=pins[NAMES[1]]["der_sha256"],
              "distinct existing CA pins")
        for n in NAMES:
            raw=raw_private(self.trust,n,4096);cert=x509.load_pem_x509_certificate(raw)
            check(exact_dict(pins[n],{"pem_sha256","der_sha256"}) and sha(raw)==pins[n]["pem_sha256"] and
                  cert.fingerprint(hashes.SHA256()).hex()==pins[n]["der_sha256"] and
                  cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca and
                  int(cert.not_valid_before_utc.timestamp())<=self.now() and
                  int(cert.not_valid_after_utc.timestamp())>plan["cutoff"],"same CA bytes, role and validity")
        service=remote_service_option(c["service_name"],c["service_port"],c.get("pilot_endpoint"))
        validate_remote_endpoint(c["host"],c["port"],service=service)
        active=private(root/"wan-profiles"/plan["association_id"])
        self.profile=CredentialProfile(active.path,self.state.path,self.trust.path/NAMES[0],self.trust.path/NAMES[1],
                                       service,clock=clock,leaf_policy=POLICY)
        self.fixed["profile_identity"]=list(active.identity)
        self.profile.configuration() # missing profile must STOP, never initialize
        self.profile.configuration(self.scope)

    def now(self):return int(self.clock())
    def window(self):
        check(self.now()+10<self.plan["cutoff"]<=self.now()+3600,"maintenance window")
    def record(self,name,value):write(private(self.folder.path/"journal"),name+".json",value)
    def get(self,name):return read(private(self.folder.path/"journal"),name+".json")
    def envelope(self,value,extra):
        check(exact_dict(value,{"schema",*self.binding,*extra}) and type(value["schema"]) is int and
              value["schema"]==1 and all(value[k]==v for k,v in self.binding.items()),"operator correlation")
    def stage(self):
        self.window()
        previous,pending,count,anchor,_,resolution=self.profile._history()
        check(previous is not None and pending is None and resolution is None and
              anchor==self.plan["predecessor"],"unambiguous existing predecessor")
        folder,req,active=previous
        bundle=self.profile.installed_bundle(folder,{**req,**read(folder,"ready.json")},allow_expired=True)
        check(bundle["certificate_sha256"]==active["certificate_sha256"]==anchor and
              req["scope"]==self.scope and load_scope(folder.path,folder.path/"device.crt")==self.scope,
              "predecessor identity")
        child(self.folder,"journal") # separate immutable journal from operator envelopes
        self.record("prepared",{**self.fixed,"generation_count":count})
    def prepared(self):
        row=self.get("prepared")
        check(exact_dict(row,{*self.fixed,"generation_count"}) and all(row[k]==v for k,v in self.fixed.items()) and
              type(row["generation_count"]) is int and row["generation_count"]>0,"prepared drift")
        return row["generation_count"]
    def pending(self):
        n=self.prepared()
        previous,pending,count,anchor,_,resolution=self.profile._history()
        check(previous is not None and pending is not None and count==n+1 and resolution is None and
              anchor==self.plan["predecessor"],"exact successor pending")
        folder,req=self.profile.pending_request()
        check(req["previous"]==anchor and req["scope"]==self.scope and
              req["invitation_sha256"]==self.get("invitation")["invitation_sha256"],"pending successor binding")
        return folder,req
    def prepare(self,envelope,input_sha):
        self.window();n=self.prepared();self.envelope(envelope,{"invitation"})
        invite=envelope["invitation"]
        check(checked_invitation(invite,self.now())==self.scope and invite["expires_at"]<=self.plan["cutoff"],"invite scope/window")
        previous,pending,count,anchor,_,resolution=self.profile._history()
        check(previous is not None and anchor==self.plan["predecessor"] and resolution is None and
              ((pending is None and count==n) or (pending is not None and count==n+1)),
              "generation changed before prepare")
        self.record("invitation",{"input_sha256":input_sha,"invitation_sha256":sha(invite["invitation"].encode("ascii"))})
        packet=self.profile.prepare(invite)
        self.pending()
        put(self.folder,"csr-packet.json",enc(packet))
    def selected(self):
        n=self.prepared()
        _,pending,count,_,_,resolution=self.profile._history()
        check(count==n+1 and pending is None and resolution is None,"one complete successor")
        path,scope=self.profile.selected()
        g=private(path);issued=read(g,"issued.json");req=read(g,"request.json");approved=self.get("approval")
        check(scope==self.scope and req["previous"]==self.plan["predecessor"] and
              req["invitation_sha256"]==self.get("invitation")["invitation_sha256"] and
              issued["certificate_sha256"]==approved["certificate_sha256"]!=req["previous"] and
              issued["expires_at"]==approved["expires_at"],"selected successor correlation")
        leaf_duration({**issued,"certificate":raw_private(g,"device.crt",8192).decode("ascii")},self.now())
        return {"certificate_sha256":issued["certificate_sha256"],"expires_at":issued["expires_at"]}
    def complete(self,envelope,input_sha):
        self.window();self.envelope(envelope,{"invitation_sha256","bundle"});self.pending()
        bind=self.get("invitation")
        check(envelope["invitation_sha256"]==bind["invitation_sha256"],"approval invitation")
        invite=pinned(self.folder,"invitation.json",bind["input_sha256"])["invitation"]
        bundle=envelope["bundle"]
        check(exact_dict(bundle,{"certificate","certificate_sha256","expires_at","scope"}) and
              bundle["scope"]==self.scope and sha_value(bundle["certificate_sha256"]) and
              bundle["certificate_sha256"]!=self.plan["predecessor"],"approval scope")
        leaf_duration(bundle,self.now()) # reject LAB24h before credential writes
        self.profile.install(bundle)
        self.record("approval",{"input_sha256":input_sha,"certificate_sha256":bundle["certificate_sha256"],
                                "expires_at":bundle["expires_at"]})
        self.profile.confirm(invite,self.config["host"],self.config["port"],consent=True)
        self.record("local-confirmed",self.selected())
    def recover(self,proof):
        self.window();self.prepared()
        self.envelope(proof,{"invitation_sha256","certificate_sha256","state","allow_hello"})
        check(proof["invitation_sha256"]==self.get("invitation")["invitation_sha256"] and
              proof["certificate_sha256"]==self.get("approval")["certificate_sha256"] and
              proof["state"]=="confirmed" and proof["allow_hello"] is True,"authorized recovery readback")
        # Correlate the actual pending/active generation BEFORE any hello.
        if self.profile.generations()[1] is not None:
            folder,_=self.pending()
            issued=read(folder,"issued.json");approved=self.get("approval")
            check(issued["certificate_sha256"]==approved["certificate_sha256"] and
                  issued["expires_at"]==approved["expires_at"],"recover exact approved successor")
        else:
            self.selected()
        # No pair-confirm replay; CredentialProfile only performs authenticated hello.
        self.profile.recover(self.config["host"],self.config["port"])
        self.record("local-confirmed",self.selected())
    def finalize(self,proof,input_sha):
        self.prepared();self.envelope(proof,{"status","closed","no_work","invitation_sha256"})
        local=self.get("local-confirmed")
        expected={"schema":1,"window_id":self.plan["window_id"],"epoch_id":self.plan["epoch_id"],
                  "scope":self.scope,"association_id":self.plan["association_id"],
                  "previous_fingerprint":self.plan["predecessor"],**local,"state":"confirmed","hello_verified":True}
        check(proof["status"]==expected and type(proof["status"]["schema"]) is int and
              proof["status"]["hello_verified"] is True and proof["closed"] is True and proof["no_work"] is True and
              proof["invitation_sha256"]==self.get("invitation")["invitation_sha256"] and
              local["expires_at"]>self.now()+300 and self.selected()==local,"remote status/closure/leaf")
        # New receipt only, no CA/profile/epoch or prior receipt replacement.
        row={**self.fixed,**self.binding,**local,"readback_sha256":input_sha,
             "status_sha256":sha(enc(proof["status"]))}
        self.record("complete",row)
        return sha(enc(row))

def attended(root,plan_path,plan_sha,slot_binding):
    check(sys.platform=="win32" and sys.flags.isolated and sys.flags.dont_write_bytecode and
          sys.stdin.isatty() and sys.stdout.isatty(),"attended installed Windows slot")
    import ctypes,win32api
    from native_fs import verify_private
    check(sys.getwindowsversion().build==19045 and not ctypes.windll.shell32.IsUserAnAdmin() and
          ctypes.windll.kernel32.GetDriveTypeW(str(root.anchor))==3 and
          win32api.GetVolumeInformation(str(root.anchor))[4].upper()=="NTFS",
          "ordinary Windows 19045 and local NTFS required")
    plan_path=Path(plan_path)
    folder=private(plan_path.parent)
    check(plan_path.name=="plan.json" and folder.path.parent==root/"maintenance","private operation plan")
    plan=pinned(folder,"plan.json",plan_sha);state=private(root/"state")
    lock=state.path/"companion.lock";verify_private(lock)
    check(lock.stat().st_size==1 and lock.stat().st_nlink==1,"stable installation lock")
    with installation_lock(state,filename="companion-session.lock"),installation_lock(state):
        print("LEAF7D_ATTENDED_READY=1 SLOT_CHECKED LOCKS_HELD",flush=True)
        while True:
            parts=input("Fase de mantenimiento (o exit): ").split()
            check(1<=len(parts)<=2,"maintenance command")
            action=parts[0]
            if action=="exit" and len(parts)==1:return
            check(pinned(folder,"plan.json",plan_sha)==plan,"plan changed")
            ensure_idle_reservations(state)
            r=Rotation(root,folder.path,plan,plan_sha,slot_binding)
            if action=="stage" and len(parts)==1:r.stage()
            elif len(parts)==2 and sha_value(parts[1]) and action in ("prepare","complete","recover","finalize"):
                name={"prepare":"invitation","complete":"approval","recover":"recovery","finalize":"readback"}[action]
                value=pinned(folder,name+".json",parts[1])
                if action=="recover":r.recover(value)
                else:
                    result=getattr(r,action)(value,parts[1])
                    if action=="finalize":print("LEAF7D_RECEIPT_SHA256="+result,flush=True)
            else:raise RuntimeError("maintenance action")
            print("LEAF7D_"+action.upper()+"=PASS NO_AV NO_SESSION",flush=True)
