"""H3.5 native pairing ceremony (lab certificate pre-issued, no browser token).

The operator pastes the owner-approved scope and confirmation explicitly into
the local terminal. The device never logs or persists either one-time code.
The private directory and certificate are provisioned separately by the lab.
"""
import argparse
from getpass import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import sys
import stat

from client import (TLSMetadataTransport, ChannelClient, ChannelError, check,
                    exact_dict, sha_value, validate_scope, private_key, READ_CAPS, remote_service_option)
_LOCAL_DIR=str(Path(__file__).resolve().parent.parent/"companion_h3_2")
if _LOCAL_DIR not in sys.path:
    sys.path.insert(1,_LOCAL_DIR)
from local import Root, exclusive, regular, link_at, sync_dir, unlink_at
from uuid import uuid4

SCOPE_FILE = "paired-scope.json"


def secret(value):
    return isinstance(value,str) and re.fullmatch(r"[A-Za-z0-9_-]{43}",value) is not None


def cert_fingerprint(path):
    try:
        pem=Path(path).read_text(encoding="ascii")
        der=ssl.PEM_cert_to_DER_cert(pem)
        return hashlib.sha256(der).hexdigest()
    except (ValueError,OSError,UnicodeError):
        raise ChannelError("invalid device certificate") from None


class PairingClient(TLSMetadataTransport):
    operations=frozenset({"pair-start","pair-confirm"})

    def __init__(self,host,port,ca,cert,key,*,remote_lab=False,remote_service=None):
        super().__init__(host,port,ca,cert,key,remote_lab=remote_lab,remote_service=remote_service)
        self.ca,self.cert,self.key=map(Path,(ca,cert,key))
        self.remote_lab=remote_lab
        self.fingerprint=cert_fingerprint(cert)
        self.pending=None

    def start(self):
        check(self.pending is None,"pairing already pending")
        result=self._exchange("pair-start",{})
        check(exact_dict(result,{"code","fingerprint","expires_at"})
              and secret(result["code"]) and result["fingerprint"]==self.fingerprint
              and type(result["expires_at"]) is int and result["expires_at"]>0,
              "invalid pairing challenge")
        self.pending=result["code"]
        return result

    def confirm(self,approval,*,expected_project,expected_origin,expected_environment):
        check(self.pending is not None,"pairing not started")
        check(exact_dict(approval,{"confirmation","scope"}) and secret(approval["confirmation"]),
              "invalid local approval")
        scope=validate_scope(approval["scope"])
        check((scope["project"],scope["origin"],scope["environment"])==
              (expected_project,expected_origin,expected_environment),"approval context mismatch")
        code=self.pending
        # Any attempted confirmation is ambiguous on disconnect; never retry
        # automatically or silently persist an unverified association.
        self.pending=None
        result=self._exchange("pair-confirm",{"code":code,"confirmation":approval["confirmation"]})
        check(exact_dict(result,{"scope"}) and result["scope"]==scope,"confirmed scope mismatch")
        return self.reconcile(scope)

    def reconcile(self,scope):
        """Recover ambiguous confirmation by authenticated hello, never retry."""
        scope=validate_scope(scope)
        options={"remote_lab":self.remote_lab}
        if self.remote_service is not None:
            options["remote_service"]=self.remote_service
        client=ChannelClient(self.host,self.port,self.ca,self.cert,self.key,scope,**options)
        client.hello(READ_CAPS)
        check(set(READ_CAPS).issubset(client.negotiated),"receipt capability unavailable")
        return scope


def private_root(path):
    root=Root(path)
    if os.name!="nt":
        info=root.path.lstat()
        check(info.st_uid==os.getuid() and stat.S_IMODE(info.st_mode)==0o700,
              "private association directory required")
    return root


def persist_scope(root,scope,fingerprint):
    root=private_root(root)
    scope=validate_scope(scope)
    check(sha_value(fingerprint),"invalid certificate fingerprint")
    record={"schema":1,"scope":scope,"fingerprint":fingerprint}
    temp="pair-"+uuid4().hex+".partial"
    with root.open() as fd:
        with exclusive(fd,temp) as stream:
            stream.write(json.dumps(record,separators=(",",":"),sort_keys=True).encode("ascii"))
            stream.flush()
            os.fsync(stream.fileno())
        try:
            link_at(fd,temp,fd,SCOPE_FILE)
            sync_dir(fd)
        finally:
            unlink_at(fd,temp)
            sync_dir(fd)


def load_scope(root,cert):
    with private_root(root).open() as fd,regular(fd,SCOPE_FILE) as stream:
        check(os.fstat(stream.fileno()).st_size<=4096,"invalid scope record")
        record=json.loads(stream.read())
    check(exact_dict(record,{"schema","scope","fingerprint"}) and type(record["schema"]) is int and record["schema"]==1
          and record["fingerprint"]==cert_fingerprint(cert),"credential scope mismatch")
    return validate_scope(record["scope"])


def main():
    p=argparse.ArgumentParser(description="Emparejar Companion V2 (laboratorio)")
    p.add_argument("--host",required=True)
    p.add_argument("--port",required=True,type=int)
    p.add_argument("--ca",required=True,type=Path)
    p.add_argument("--credential-dir",required=True,type=Path)
    p.add_argument("--project",required=True)
    p.add_argument("--origin",required=True)
    p.add_argument("--environment",default="isolated")
    p.add_argument("--remote-lab",action="store_true")
    p.add_argument("--service-name",help="explicit laboratory DNS service identity")
    p.add_argument("--service-port",type=int,help="logical HTTPS service port (default 443)")
    a=p.parse_args()
    service=remote_service_option(a.service_name,a.service_port)
    check(service is None or not a.remote_lab,"conflicting laboratory profiles")
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ChannelError("interactive terminal required")
    root=private_root(a.credential_dir)
    if (root.path/SCOPE_FILE).exists():
        raise ChannelError("association already exists; use separate rotation directory")
    pair=PairingClient(a.host,a.port,a.ca,root.path/"device.crt",root.path/"device.key",
                       remote_lab=a.remote_lab,remote_service=service)
    result=pair.start()
    print("Aprueba este dispositivo en la sesión de Montara del propietario.")
    print("Código:",result["code"])
    print("Huella del certificado:",result["fingerprint"])
    print("Vence (UTC epoch):",result["expires_at"])
    print("Comprueba proyecto y huella. No pegues contraseñas ni cookies.")
    approval=json.loads(getpass("Pega únicamente la aprobación JSON (entrada oculta): "))
    if input("¿Confirmar asociación local? [s/N] ").strip().lower()!="s":
        return
    try:
        scope=pair.confirm(approval,expected_project=a.project,expected_origin=a.origin,
                           expected_environment=a.environment)
    except ChannelError:
        # A failed local validation must never be bypassed by reconciliation.
        if pair.pending is not None:
            raise
        if input("Confirmación incierta. ¿Consultar asociación sin repetirla? [s/N] ").strip().lower()!="s":
            raise
        scope=pair.reconcile(approval["scope"])
    persist_scope(root.path,scope,pair.fingerprint)
    print("Dispositivo asociado. La selección de originales y destino requiere autorización local separada.")


if __name__=="__main__":
    try:
        main()
    except (ChannelError,OSError,ValueError,RuntimeError):
        print("Asociación no completada. Comprueba el estado en Montara; no reintentes automáticamente.",
              file=sys.stderr)
        raise SystemExit(1)
