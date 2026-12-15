"""H3.9b opt-in credential profile; browser OIDC owns invitation/approval.

No unauthenticated device listener, browser token, network discovery, or
automatic replay of a possibly committed confirmation. The installation
lock serializes local selection/rotation with execution. Only private
profile roots selected by the operator are admitted.
"""
import argparse
from getpass import getpass
import hashlib
import json
import os
from pathlib import Path
import secrets
import stat
import sys
import time
from uuid import uuid4

from client import (ChannelError, LifecycleClient, RemoteService, ALL_CAPS,
                    LIFECYCLE, check, exact_dict, sha_value, validate_scope,
                    validate_remote_endpoint, remote_service_option, private_key, _unique)
from pairing import PairingClient, load_scope, persist_scope, secret
from lifecycle import private, installation_lock, read, write
from local import exclusive, regular, link_at, unlink_at, mkdir_at, sync_dir

MAX_PEM=8192
MAX_BUNDLE=32768
MAX_GENERATIONS=1024
PROFILE="profile.json"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def optional(root, name):
    try:
        value=read(root,name)
        check(isinstance(value,dict),"invalid credential journal")
        return value
    except FileNotFoundError:
        return None


def private_bytes(root,name,limit):
    with root.open() as fd,regular(fd,name) as stream:
        info=os.fstat(stream.fileno())
        check(0<info.st_size<=limit,"private file size")
        if os.name!="nt":
            check(info.st_uid==os.getuid() and stat.S_IMODE(info.st_mode)==0o600,
                  "private file custody")
        data=stream.read(limit+1)
        check(len(data)==info.st_size,"private file changed")
        return data


def put(root,name,data):
    """Atomic no-overwrite publication; exact existing bytes are idempotent."""
    temp="cred-"+uuid4().hex+".partial"
    with root.open() as fd:
        with exclusive(fd,temp) as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        try:
            try:
                link_at(fd,temp,fd,name)
                sync_dir(fd)
            except FileExistsError:
                check(private_bytes(root,name,len(data))==data,"credential file conflict")
        finally:
            unlink_at(fd,temp)
            sync_dir(fd)


def erase_confirmation(root):
    # Only the temporary one-time local secret, after a durable outcome.
    # No key, certificate, journal or previous generation is removed.
    with root.open() as fd:
        try:
            unlink_at(fd,"confirmation.secret")
        except FileNotFoundError:
            pass
        sync_dir(fd)


def trusted_pem(path):
    path=Path(path)
    check(path.is_absolute() and path.resolve()==path and path.is_file() and
          0<path.stat().st_size<=MAX_PEM,"trusted CA file required")
    raw=path.read_bytes()
    check(len(raw)<=MAX_PEM,"trusted CA size")
    return raw


def pem_text(value):
    check(isinstance(value,str) and value.isascii() and 0<len(value)<=MAX_PEM,
          "invalid certificate PEM")
    return value.encode("ascii")


def spki(key):
    from cryptography.hazmat.primitives import serialization
    return key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)


def checked_invitation(bundle,now):
    check(exact_dict(bundle,{"invitation","expires_at","scope"}) and secret(bundle["invitation"]) and
          type(bundle["expires_at"]) is int and now<bundle["expires_at"]<=now+305,
          "invitation unavailable or expired")
    return validate_scope(bundle["scope"])


def key_and_csr(root,*,create=False):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes,serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    try:
        raw=private_bytes(root,"device.key",MAX_PEM)
    except FileNotFoundError:
        check(create,"missing device key")
        key=ec.generate_private_key(ec.SECP256R1())
        raw=key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption())
        put(root,"device.key",raw)
    key=serialization.load_pem_private_key(raw,password=None)
    check(isinstance(key,ec.EllipticCurvePrivateKey) and isinstance(key.curve,ec.SECP256R1),
          "unexpected local key")
    private_key(root.path/"device.key")
    try:
        csr=private_bytes(root,"request.pem",MAX_PEM)
    except FileNotFoundError:
        check(create,"missing CSR")
        csr=(x509.CertificateSigningRequestBuilder().subject_name(x509.Name([]))
             .sign(key,hashes.SHA256()).public_bytes(serialization.Encoding.PEM))
        put(root,"request.pem",csr)
    request=x509.load_pem_x509_csr(csr)
    check(request.is_signature_valid and isinstance(request.signature_hash_algorithm,hashes.SHA256) and
          not len(request.extensions) and spki(request.public_key())==spki(key.public_key()),
          "CSR does not match local key")
    return key,csr


def leaf_validity_limit(policy):
    check(policy in ("leaf-24h-v1","leaf-7d-v1"),"trusted leaf policy")
    return (604800 if policy=="leaf-7d-v1" else 86400)+60


def verified_certificate(root,bundle,request,issuer_ca,now,*,allow_expired=False,leaf_policy="leaf-24h-v1"):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes,serialization
    from cryptography.x509.oid import ExtendedKeyUsageOID,ExtensionOID
    check(exact_dict(bundle,{"certificate","certificate_sha256","expires_at","scope"}) and
          bundle["scope"]==request["scope"] and sha_value(bundle["certificate_sha256"]) and
          type(bundle["expires_at"]) is int,"issued credential scope or format")
    raw=pem_text(bundle["certificate"])
    certificates=x509.load_pem_x509_certificates(raw)
    issuers=x509.load_pem_x509_certificates(issuer_ca)
    check(len(certificates)==len(issuers)==1,"single certificate and client CA required")
    cert,issuer=certificates[0],issuers[0]
    check(cert.public_bytes(serialization.Encoding.PEM)==raw,"noncanonical issued PEM")
    key,csr=key_and_csr(root)
    check(sha(csr)==request["csr_sha256"] and spki(cert.public_key())==spki(key.public_key()) and
          cert.fingerprint(hashes.SHA256()).hex()==bundle["certificate_sha256"],
          "certificate does not match CSR or fingerprint")
    check(issuer.extensions.get_extension_for_class(x509.BasicConstraints).value.ca,
          "invalid client CA")
    cert.verify_directly_issued_by(issuer)
    constraints=cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    usage=cert.extensions.get_extension_for_class(x509.KeyUsage).value
    eku=cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    check(not constraints.ca and usage.digital_signature and not usage.key_cert_sign and
          not usage.crl_sign and list(eku)==[ExtendedKeyUsageOID.CLIENT_AUTH] and
          all(e.oid!=ExtensionOID.SUBJECT_ALTERNATIVE_NAME for e in cert.extensions),
          "unexpected issued certificate usage")
    start=int(cert.not_valid_before_utc.timestamp())
    end=int(cert.not_valid_after_utc.timestamp())
    check(end==bundle["expires_at"] and 0<end-start<=leaf_validity_limit(leaf_policy) and
          int(issuer.not_valid_before_utc.timestamp())<=start and
          end<=int(issuer.not_valid_after_utc.timestamp()) and
          (allow_expired or start<=now<end),"issued certificate validity")
    return raw


class CredentialProfile:
    """Append-only generations. All public methods run under installation lock.

    No mutable pointer or fallback to an older generation after ambiguous
    confirmation. A generation with no confirmation intent can be abandoned
    explicitly; an uncertain one needs authenticated hello or owner resolution.
    """
    def __init__(self,root,state,ca,issuer_ca,service,*,clock=time.time,leaf_policy="leaf-24h-v1"):
        check(type(service) is RemoteService,"explicit remote service required")
        self.root=private(root)
        self.state=private(state)
        self.ca=Path(ca)
        self.issuer_ca=trusted_pem(issuer_ca)
        self.service=service
        self.clock=clock
        leaf_validity_limit(leaf_policy)
        self.leaf_policy=leaf_policy # trusted launcher policy; do not rewrite historical profile.json
        self.config={"schema":1,"state_identity":list(self.state.identity),
                     "service":{"name":service.name,"port":service.port},
                     "server_ca_sha256":sha(trusted_pem(ca)),
                     "client_ca_sha256":sha(self.issuer_ca)}
        check(self.root.path!=self.state.path and not self.state.path.is_relative_to(self.root.path),
              "separate credential profile required")

    def now(self):
        return int(self.clock())

    def configuration(self,scope=None):
        config=optional(self.root,PROFILE)
        if config is None:
            check(scope is not None and not list(self.root.path.iterdir()),"uninitialized credential profile")
            config={**self.config,"owner_context":{k:scope[k] for k in ("owner","project","origin","environment")}}
            write(self.root,PROFILE,config)
        check(exact_dict(config,set(self.config)|{"owner_context"}) and
              all(config[k]==v for k,v in self.config.items()),"profile trust or installation changed")
        if scope is not None:
            check(config["owner_context"]=={k:scope[k] for k in ("owner","project","origin","environment")},
                  "invitation owner/project context changed")
        return config

    @staticmethod
    def check_resolution(status,req,issued):
        check(exact_dict(status,{"scope","certificate_sha256","previous_fingerprint","state","expires_at"})
              and status["scope"]==req["scope"] and
              status["certificate_sha256"]==issued["certificate_sha256"] and
              status["previous_fingerprint"]==req["previous"] and
              type(status["expires_at"]) is int and status["expires_at"]==issued["expires_at"] and
              status["state"] in ("confirmed","unconfirmed"),"recovery status does not match local intent")
        return status["certificate_sha256"] if status["state"]=="confirmed" else req["previous"]

    def _history(self):
        """Read the entire append-only chain without treating a resolution as active.

        The anchor is correlation for the next owner-authorized invitation,
        never a selectable credential. A recovery fence survives interruption
        and abandonment of subsequent unconfirmed generations.
        """
        cfg=self.configuration()
        entries=sorted(p.name for p in self.root.path.iterdir() if p.name!=PROFILE)
        check(len(entries)<=MAX_GENERATIONS and
              entries==[f"g{i:08d}" for i in range(1,len(entries)+1)],"credential generation sequence")
        previous=None
        pending=None
        anchor=None
        required_scope=None
        resolution=None
        for index,name in enumerate(entries):
            folder=private(self.root.path/name)
            req=optional(folder,"request.json")
            active=optional(folder,"active.json")
            abandoned=optional(folder,"abandoned.json")
            resolved=optional(folder,"recovery.json")
            check(sum(x is not None for x in (active,abandoned,resolved))<=1 and pending is None,
                  "credential history conflict")
            if req is None:
                check(index==len(entries)-1 and not list(folder.path.iterdir()),"incomplete credential generation")
                pending=(folder,None)
                continue
            check(exact_dict(req,{"schema","invitation_sha256","invitation_expires_at","scope","previous"}) and
                  req["schema"]==1 and sha_value(req["invitation_sha256"]) and
                  type(req["invitation_expires_at"]) is int,"invalid generation request")
            scope=validate_scope(req["scope"])
            check(cfg["owner_context"]=={k:scope[k] for k in ("owner","project","origin","environment")} and
                  req["previous"]==anchor and (required_scope is None or scope==required_scope),
                  "credential predecessor or scope changed")
            if abandoned is not None:
                check(abandoned=={"reason":"never-confirmed"} and optional(folder,"confirm-intent.json") is None,
                      "ambiguous abandoned credential")
            elif resolved is not None:
                issued=read(folder,"issued.json")
                check(exact_dict(issued,{"certificate_sha256","expires_at","scope"}) and
                      issued["scope"]==scope and sha_value(issued["certificate_sha256"]) and
                      read(folder,"confirm-intent.json")=={"certificate_sha256":issued["certificate_sha256"]},
                      "invalid resolved intent")
                check(exact_dict(resolved,{"schema","invitation_sha256","status"}) and
                      type(resolved["schema"]) is int and resolved["schema"]==1 and
                      resolved["invitation_sha256"]==req["invitation_sha256"],"invalid recovery marker")
                anchor=self.check_resolution(resolved["status"],req,issued)
                required_scope=scope
                resolution=(folder,req,resolved["status"])
            elif active is not None:
                issued=read(folder,"issued.json")
                check(exact_dict(active,{"certificate_sha256","scope"}) and
                      active=={"certificate_sha256":issued["certificate_sha256"],"scope":scope} and
                      read(folder,"confirm-intent.json")=={"certificate_sha256":active["certificate_sha256"]},
                      "invalid activation record")
                previous=(folder,req,active)
                anchor=active["certificate_sha256"]
                required_scope=scope
                resolution=None
            else:
                pending=(folder,req)
        return previous,pending,len(entries),anchor,required_scope,resolution

    def generations(self):
        return self._history()[:3]

    def prepare(self,invitation):
        scope=checked_invitation(invitation,self.now())
        self.configuration(scope)
        previous,pending,count,anchor,required_scope,resolution=self._history()
        check(required_scope is None or scope==required_scope,"recovery or renewal changes device or scope")
        if previous is not None:
            old_folder,old_req,old_active=previous
            check(scope==old_req["scope"],"renewal changes device or scope")
            old_ready=read(old_folder,"ready.json")
            old_bundle=self.installed_bundle(old_folder,{**old_req,**old_ready},allow_expired=True)
            check(old_bundle["certificate_sha256"]==old_active["certificate_sha256"] and
                  load_scope(old_folder.path,old_folder.path/"device.crt")==scope,
                  "previous credential changed")
        req={"schema":1,"invitation_sha256":sha(invitation["invitation"].encode("ascii")),
             "invitation_expires_at":invitation["expires_at"],"scope":scope,
             "previous":anchor}
        if pending is None:
            # Never reuse an earlier invitation with a different key.
            for i in range(1,count+1):
                old=read(private(self.root.path/f"g{i:08d}"),"request.json")
                check(old["invitation_sha256"]!=req["invitation_sha256"],"invitation already used locally")
            check(count<MAX_GENERATIONS,"credential generation capacity")
            name=f"g{count+1:08d}"
            with self.root.open() as fd:
                mkdir_at(fd,name)
                sync_dir(fd)
            folder=private(self.root.path/name)
            write(folder,"request.json",req)
        else:
            folder,old=pending
            if old is None:
                write(folder,"request.json",req)
            else:
                check(old==req,"different invitation pending; resolve first")
        check(optional(folder,"confirm-intent.json") is None,"confirmation uncertain; recover instead")
        _,csr=key_and_csr(folder,create=optional(folder,"ready.json") is None)
        try:
            token=private_bytes(folder,"confirmation.secret",43).decode("ascii")
        except FileNotFoundError:
            check(optional(folder,"ready.json") is None,"missing pending confirmation")
            token=secrets.token_urlsafe(32)
            put(folder,"confirmation.secret",token.encode("ascii"))
        check(secret(token),"invalid local confirmation")
        ready={"csr_sha256":sha(csr),"confirmation_sha256":sha(token.encode("ascii"))}
        write(folder,"ready.json",ready)
        return {"invitation":invitation["invitation"],"csr":csr.decode("ascii"),**ready}

    def pending_request(self):
        previous,pending,_=self.generations()
        check(pending is not None and pending[1] is not None,"no prepared credential")
        folder,req=pending
        ready=read(folder,"ready.json")
        check(exact_dict(ready,{"csr_sha256","confirmation_sha256"}) and
              all(sha_value(v) for v in ready.values()),"invalid CSR journal")
        return folder,{**req,**ready}

    def install(self,bundle):
        folder,req=self.pending_request()
        check(optional(folder,"confirm-intent.json") is None,"confirmation uncertain; recover instead")
        check(self.now()<req["invitation_expires_at"],"invitation expired")
        raw=verified_certificate(folder,bundle,req,self.issuer_ca,self.now(),leaf_policy=self.leaf_policy)
        put(folder,"device.crt",raw)
        write(folder,"issued.json",{k:bundle[k] for k in ("certificate_sha256","expires_at","scope")})
        return folder

    def installed_bundle(self,folder,req,*,allow_expired=False):
        issued=read(folder,"issued.json")
        check(exact_dict(issued,{"certificate_sha256","expires_at","scope"}),"invalid issued journal")
        bundle={**issued,"certificate":private_bytes(folder,"device.crt",MAX_PEM).decode("ascii")}
        verified_certificate(folder,bundle,req,self.issuer_ca,self.now(),allow_expired=allow_expired,leaf_policy=self.leaf_policy)
        return bundle

    def hello(self,folder,scope,host,port):
        validate_remote_endpoint(host,port,service=self.service)
        self.configuration(scope)
        check(sha(trusted_pem(self.ca))==self.config["server_ca_sha256"],"server CA changed")
        client=LifecycleClient(host,port,self.ca,folder.path/"device.crt",folder.path/"device.key",
                               scope,timeout=5,remote_service=self.service)
        response=client.hello()
        check(response["scope"]==scope and set(ALL_CAPS+(LIFECYCLE,))<=client.negotiated,
              "credential scope or capabilities unavailable")

    def activate(self,folder,req,bundle,host,port):
        # Hello authenticates actual Core with the NEW credential; no
        # assumption of success from an HTTP ACK or a locally valid cert.
        self.hello(folder,req["scope"],host,port)
        if os.path.lexists(folder.path/"paired-scope.json"):
            check(load_scope(folder.path,folder.path/"device.crt")==req["scope"],"scope record conflict")
        else:
            persist_scope(folder.path,req["scope"],bundle["certificate_sha256"])
        write(folder,"active.json",{"scope":req["scope"],"certificate_sha256":bundle["certificate_sha256"]})
        erase_confirmation(folder)
        return folder.path

    def confirm(self,invitation,host,port,*,consent):
        check(consent is True,"local consent required")
        folder,req=self.pending_request()
        check(optional(folder,"confirm-intent.json") is None,"confirmation uncertain; recover instead")
        scope=checked_invitation(invitation,self.now())
        check(scope==req["scope"] and invitation["expires_at"]==req["invitation_expires_at"] and
              sha(invitation["invitation"].encode("ascii"))==req["invitation_sha256"],"invitation mismatch")
        bundle=self.installed_bundle(folder,req)
        token=private_bytes(folder,"confirmation.secret",43).decode("ascii")
        check(secret(token) and sha(token.encode("ascii"))==req["confirmation_sha256"],"confirmation mismatch")
        # Construct/authenticate configuration before journaling the possible
        # effect. After intent, ANY failure is uncertain until new hello.
        check(sha(trusted_pem(self.ca))==self.config["server_ca_sha256"],"server CA changed")
        pair=PairingClient(host,port,self.ca,folder.path/"device.crt",folder.path/"device.key",
                           remote_service=self.service)
        write(folder,"confirm-intent.json",{"certificate_sha256":bundle["certificate_sha256"]})
        # Same pair-confirm operation, no pair-start. Core's invitation ledger
        # authorizes and consumes it. Never replay after the intent marker.
        result=pair._exchange("pair-confirm",{"code":invitation["invitation"],"confirmation":token})
        check(exact_dict(result,{"scope"}) and result["scope"]==scope,"confirmed scope mismatch")
        return self.activate(folder,req,bundle,host,port)

    def recover(self,host,port):
        previous,pending,_=self.generations()
        if pending is None:
            folder,scope=self.selected()
            self.hello(private(folder),scope,host,port)
            erase_confirmation(private(folder))
            return folder
        folder,req=self.pending_request()
        bundle=self.installed_bundle(folder,req)
        check(optional(folder,"confirm-intent.json")=={"certificate_sha256":bundle["certificate_sha256"]},
              "no confirmation attempted; use complete")
        return self.activate(folder,req,bundle,host,port)

    def abandon_unconfirmed(self,*,consent):
        check(consent is True,"local consent required")
        _,pending,_=self.generations()
        check(pending is not None and pending[1] is not None,"no pending credential")
        folder,_=pending
        check(optional(folder,"confirm-intent.json") is None,"uncertain confirmation cannot be abandoned")
        write(folder,"abandoned.json",{"reason":"never-confirmed"})
        erase_confirmation(folder)

    def _recovery_source(self):
        """Current uncertain intent, or last resolution awaiting continuation."""
        _,pending,_,_,_,resolution=self._history()
        if pending is not None and pending[1] is not None:
            folder,req=pending
            if optional(folder,"confirm-intent.json") is not None:
                return folder,req,None
        check(resolution is not None,"no uncertain confirmation to resolve")
        return resolution

    def _recovery_evidence(self):
        folder,req,existing=self._recovery_source()
        ready=read(folder,"ready.json")
        check(exact_dict(ready,{"csr_sha256","confirmation_sha256"}) and
              all(sha_value(v) for v in ready.values()),"invalid CSR journal")
        # Expired candidate still must match its original private key, CSR,
        # explicit CA and issuance journal. Expiration is not an outcome.
        bundle=self.installed_bundle(folder,{**req,**ready},allow_expired=True)
        check(read(folder,"confirm-intent.json")=={"certificate_sha256":bundle["certificate_sha256"]},
              "recovery requires exact confirmation intent")
        return folder,req,bundle,existing

    def recovery_request(self):
        _,req,bundle,_=self._recovery_evidence()
        return {"invitation_sha256":req["invitation_sha256"],
                "certificate_sha256":bundle["certificate_sha256"],"scope":req["scope"],"consent":True}

    def resolve_recovery(self,status,invitation,*,consent):
        """Consume explicit owner-supplied correlation; NEVER activate from it.

        Core alone determines whether the old invitation can be recovered
        and whether a successor confirmation is authorized. A copied status
        is not signed proof; even a forged status cannot select old keys.
        """
        check(consent is True,"local recovery consent required")
        folder,req,bundle,existing=self._recovery_evidence()
        self.check_resolution(status,req,bundle)
        check(self.now()>=req["invitation_expires_at"],"original invitation still within TTL")
        scope=checked_invitation(invitation,self.now())
        check(scope==req["scope"] and
              sha(invitation["invitation"].encode("ascii"))!=req["invitation_sha256"],
              "recovery requires new invitation for the same device")
        # Before recording resolution, reject reuse of any historical invite
        # and a competing partially prepared generation. Same fresh invite
        # resumes after interruption without generating another key.
        _,pending,count,_,_,_=self._history()
        digest=sha(invitation["invitation"].encode("ascii"))
        for index in range(1,count+1):
            entry=private(self.root.path/f"g{index:08d}")
            old=optional(entry,"request.json")
            if old is not None and old["invitation_sha256"]==digest:
                check(existing is not None and pending is not None and entry.path==pending[0].path and
                      old["scope"]==scope and old["invitation_expires_at"]==invitation["expires_at"] and
                      optional(entry,"confirm-intent.json") is None,"recovery invitation already used")
        if existing is None:
            write(folder,"recovery.json",{"schema":1,"invitation_sha256":req["invitation_sha256"],"status":status})
        else:
            check(existing==status,"recovery status conflict; preserve history")
        # No deletion, no active marker, no old scope adoption. A crash here
        # leaves an explicit fence, and prepare/resolve may continue later.
        return self.prepare(invitation)

    def selected(self):
        previous,pending,_,_,_,resolution=self._history()
        check(previous is not None and pending is None and resolution is None,
              "no unambiguous active credential; complete or recover")
        folder,req,active=previous
        ready=read(folder,"ready.json")
        bundle=self.installed_bundle(folder,{**req,**ready})
        check(active["certificate_sha256"]==bundle["certificate_sha256"] and
              load_scope(folder.path,folder.path/"device.crt")==req["scope"],"active credential changed")
        return folder.path,req["scope"]


def get_bundle(label):
    raw=getpass(label)
    check(len(raw)<=MAX_BUNDLE,"bundle too large")
    result=json.loads(raw,object_pairs_hook=_unique)
    check(isinstance(result,dict),"invalid bundle")
    return result


def ask(prompt):
    check(input(prompt+" [s/N] ").strip().lower()=="s","local consent refused")


def main():
    parser=argparse.ArgumentParser(description="Vincular o renovar Companion remoto (laboratorio H3.9b)")
    parser.add_argument("--state",required=True,type=Path)
    parser.add_argument("--credential-profile",required=True,type=Path)
    parser.add_argument("--ca",required=True,type=Path)
    parser.add_argument("--issuer-ca",required=True,type=Path)
    parser.add_argument("--service-name",required=True)
    parser.add_argument("--service-port",type=int,default=443)
    parser.add_argument("--pilot-endpoint",help="explicit fixed public IPv4:port, future authorized pilot only")
    parser.add_argument("--host",required=True)
    parser.add_argument("--port",required=True,type=int)
    parser.add_argument("action",choices=("prepare","complete","recover","abandon","recovery-request","resolve"))
    args=parser.parse_args()
    check(sys.stdin.isatty() and sys.stdout.isatty(),"interactive terminal required")
    service=remote_service_option(args.service_name,args.service_port,args.pilot_endpoint)
    validate_remote_endpoint(args.host,args.port,service=service)
    profile=CredentialProfile(args.credential_profile,args.state,args.ca,args.issuer_ca,service)
    with installation_lock(profile.state):
        if args.action=="prepare":
            invite=get_bundle("Pega la invitación JSON del navegador de Montara (oculta): ")
            scope=checked_invitation(invite,profile.now())
            print("Comprueba el usuario, proyecto y dispositivo autorizados en Montara:")
            print(json.dumps(scope,sort_keys=True,ensure_ascii=True))
            ask("¿Generar o continuar la solicitud local para este vínculo?")
            packet=profile.prepare(invite)
            print("Copia únicamente este paquete al navegador de Montara; no lo guardes en logs.")
            print(json.dumps(packet,sort_keys=True,ensure_ascii=True))
            print("Comprueba la huella CSR completa y aprueba en el navegador.")
        elif args.action=="complete":
            invite=get_bundle("Pega la misma invitación JSON (oculta): ")
            bundle=get_bundle("Pega el certificado aprobado JSON (oculto): ")
            _,request=profile.pending_request()
            scope=checked_invitation(invite,profile.now())
            check(scope==request["scope"] and
                  sha(invite["invitation"].encode("ascii"))==request["invitation_sha256"] and
                  invite["expires_at"]==request["invitation_expires_at"],"invitation mismatch")
            ask("¿Activar esta credencial para el vínculo aprobado?")
            profile.install(bundle)
            profile.confirm(invite,args.host,args.port,consent=True)
            print("Vínculo activo y verificado. No se han autorizado archivos ni trabajos.")
        elif args.action=="recover":
            ask("¿Consultar la credencial sin repetir la confirmación?")
            profile.recover(args.host,args.port)
            print("Vínculo verificado; credencial seleccionada.")
        elif args.action=="recovery-request":
            ask("¿Preparar la consulta de recuperación para el propietario en Montara?")
            print("Copia esta consulta al navegador de Montara autenticado; no contiene claves.")
            print(json.dumps(profile.recovery_request(),sort_keys=True,ensure_ascii=True))
        elif args.action=="resolve":
            status=get_bundle("Pega el estado de recuperación devuelto por Montara (oculto): ")
            invite=get_bundle("Pega la nueva invitación de recuperación de Montara (oculta): ")
            ask("¿Continuar la recuperación del mismo dispositivo con una clave nueva?")
            packet=profile.resolve_recovery(status,invite,consent=True)
            print("Copia este paquete al navegador de Montara; no guardes la invitación en logs.")
            print(json.dumps(packet,sort_keys=True,ensure_ascii=True))
            print("Aprueba la nueva solicitud y utiliza complete. La credencial anterior no se seleccionará.")
        else:
            ask("¿Abandonar sólo la solicitud nunca confirmada? Se conserva el historial.")
            profile.abandon_unconfirmed(consent=True)
            print("Solicitud local retirada sin modificar Core.")


if __name__=="__main__":
    try:
        main()
    except (Exception,KeyboardInterrupt):
        print("Operación de credencial detenida; conservar perfil. Si hubo confirmación, usar recover; "
              "si caducó, consultar recovery-request/resolve en Montara; no repetir alta ni rotación automáticamente.",file=sys.stderr)
        raise SystemExit(1) from None
