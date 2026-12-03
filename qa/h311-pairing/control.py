"""H3.11 attended first control only. Reuses installed credential API, no render."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time
from urllib.parse import urlsplit

CANDIDATE = 'a4051f60143619869fd80499deddeefcf407825362ab5940f2206068c8a29dc8'
SEAL = 'eca3ea4548573a315d67a77836e718e74f7f42e45578c85bd4b9e254427e2595'
RECIPE = 'fb3300667e01f54742ccc1f0d41cbcfa9fbc1ec4'
ENV = 'montara-wan-h310b'
NAME = 'montara-wan-pilot.invalid'
PORT = 28444
PINS = {
    'client-ca.pem': ('0f96d768765736bfa7938d2f0d3f92fd2ed92e2b883554f29c4cd15c2a2c1234',
                      '3ce96bc147b379c7189adcd6c1f32507d190530e0bcd2e3b68b2cd5440b3c14a'),
    'server-ca.pem': ('48219b3db704f6b2bd69eb6bc9ce48cf10e5a8295de03dde9eddaf6c5c3cc4e0',
                      '42787d0a2d4cae0482bc06115e43a3406b53889418ddffae6fdb9a385ed6cee4'),
}


def need(ok, label):
    if not ok:
        raise ValueError(label)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def binding_configuration(config, now):
    need(set(config) == {'endpoint','origin','close_at'}, 'private config fields')
    endpoint, origin, close_at = (config[k] for k in ('endpoint','origin','close_at'))
    need(isinstance(endpoint,str) and endpoint.endswith(':28444'), 'fixed port')
    u = urlsplit(origin)
    need(u.scheme=='https' and bool(u.hostname) and u.netloc==u.hostname and
         origin=='https://'+u.hostname and not u.path and not u.query and not u.fragment,
         'exact private HTTPS origin')
    need(type(close_at) is int and now+360 < close_at <= now+3600, 'window margin')
    return endpoint, origin, close_at


def complete(profile, invite, bundle, host, port, consent, now, creds):
    """Same checks/order as installed credentials main; no second local prompt."""
    need(consent is True, 'explicit scoped local consent required')
    _, request = profile.pending_request()
    scope = creds.checked_invitation(invite, now)
    need(scope == request['scope'] and
         creds.sha(invite['invitation'].encode('ascii')) == request['invitation_sha256'] and
         invite['expires_at'] == request['invitation_expires_at'], 'invitation mismatch')
    profile.install(bundle)
    profile.confirm(invite, host, port, consent=True)
    return scope


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--root',required=True,type=Path)
    parser.add_argument('--approval',required=True)
    args=parser.parse_args()
    need(args.approval=='FER_APPROVED_H311_CONTROL' and sys.platform=='win32' and
         sys.flags.isolated and sys.flags.dont_write_bytecode and sys.stdin.isatty() and sys.stdout.isatty(),
         'separate attended physical GO required')
    root=args.root
    slot=root/'slots'/CANDIDATE
    need(root.is_absolute() and root.resolve()==root and root.name=='MontaraV2Lab' and
         Path(sys.prefix).resolve()==slot/'venv' and Path(sys.executable).resolve()==slot/'venv/Scripts/python.exe',
         'physical slot')
    sealpath=slot/'installed.json'
    need(sealpath.stat().st_size<=8*1024*1024 and sha(sealpath)==SEAL,'physical seal')
    seal=json.loads(sealpath.read_bytes())
    # Focal custody checks: do not run the old selector, preflight AV, rebuild,
    # or touch historical states. Interpreter is pinned by outer loader too.
    paths=['venv/Scripts/python.exe','app/launch.py','app/companion_h3_2/native_fs.py',
           'app/companion_h3_2/local.py','app/companion_h3_3/client.py','app/companion_h3_3/credentials.py',
           'app/companion_h3_3/lifecycle.py','app/companion_h3_3/pairing.py']
    for p in paths:
        need(sha(slot/p)==seal['files'][p]['sha256'],'sealed entry changed')
    sys.path[:0]=[str(slot/'app/companion_h3_3'),str(slot/'app/companion_h3_2')]
    import native_fs
    import credentials as creds
    from lifecycle import private, installation_lock
    from client import remote_service_option, validate_remote_endpoint
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from datetime import datetime, timezone, timedelta
    need(Path(native_fs.__file__).resolve()==slot/'app/companion_h3_2/native_fs.py' and
         Path(creds.__file__).resolve()==slot/'app/companion_h3_3/credentials.py','module origin')
    trust=root/'wan-trust/h310b'
    state=root/'state'
    for p in [root,slot,state,sealpath,root/'wan-trust',trust,trust/'profile.json',state/'companion.lock',
              *(slot/p for p in paths),*(trust/p for p in PINS)]:
        native_fs.verify_private(p)
    need((state/'companion.lock').stat().st_size==1,'historical lock missing')
    profile_meta=json.loads((trust/'profile.json').read_bytes())
    need(profile_meta=={'format':1,'environment':ENV,'service_name':NAME,'service_port':PORT,
                       'recipe_commit':RECIPE,'candidate_sha256':CANDIDATE,
                       'anchors_sha256_der':{k:v[1] for k,v in PINS.items()}},'physical trust metadata')
    endpoint,origin,close_at=binding_configuration(
        creds.get_bundle('Pega la configuracion privada READY de Alfred (oculta): '),int(time.time()))
    host,port=endpoint.split(':')
    service=remote_service_option(NAME,PORT,endpoint)
    validate_remote_endpoint(host,int(port),service=service)
    for p,(pem,der) in PINS.items():
        path=trust/p
        need(path.stat().st_size<=4096 and sha(path)==pem,'PEM pin')
        cert=x509.load_pem_x509_certificate(path.read_bytes())
        need(cert.fingerprint(hashes.SHA256()).hex()==der and
             cert.not_valid_before_utc<=datetime.now(timezone.utc) and
             cert.not_valid_after_utc>datetime.fromtimestamp(close_at,timezone.utc)+timedelta(hours=24),
             'CA pin or window')
    profiles=root/'wan-profiles'
    need(not profiles.exists() and not profiles.is_symlink(),'profile already exists; preserve')
    print('H311_LOCAL_READY=PASS; Crea la invitacion en el navegador ahora.',flush=True)
    invite=creds.get_bundle('Pega la invitacion JSON (oculta): ')
    scope=creds.checked_invitation(invite,int(time.time()))
    need(scope['environment']==ENV and scope['origin']==origin and invite['expires_at']<close_at-30,
         'invitation outside approved environment/window')
    print('Comprueba cuenta, proyecto y dispositivo en el navegador:')
    print(json.dumps(scope,sort_keys=True,ensure_ascii=True),flush=True)
    # This one meaningful consent covers prepare AND activate the same
    # approved scope after exact CSR/cert/intent checks. Not a default yes.
    creds.ask('Autorizar generar la clave y activar SOLO este vinculo tras aprobar su CSR')
    consent=True
    with installation_lock(private(state)):
        native_fs.make_private(profiles)
        folder=profiles/'h311-fer'
        native_fs.make_private(folder)
        profile=creds.CredentialProfile(folder,state,trust/'server-ca.pem',trust/'client-ca.pem',service)
        packet=profile.prepare(invite)
    print('Copia SOLO el siguiente paquete al navegador; coteja la huella CSR completa:')
    print(json.dumps(packet,sort_keys=True,ensure_ascii=True),flush=True)
    bundle=creds.get_bundle('Pega el certificado aprobado JSON (oculto): ')
    need(int(time.time())+30<close_at,'window closing')
    with installation_lock(private(state)):
        complete(profile,invite,bundle,host,int(port),consent,profile.now(),creds)
        _,selected=profile.selected()
        need(selected==scope,'selected scope mismatch')
    del invite,bundle,packet
    print('H311_ACTIVE_HELLO=PASS',flush=True)
    command=[sys.executable,'-I','-B',str(slot/'app/launch.py'),'lifecycle',
             '--state',str(state),'--credential-profile',str(folder),
             '--ca',str(trust/'server-ca.pem'),'--issuer-ca',str(trust/'client-ca.pem'),
             '--service-name',NAME,'--service-port',str(PORT),'--host',host,'--port',port,
             '--pilot-endpoint',endpoint,'discover']
    # Each new process performs fresh authenticated hello + discover. No
    # continuous polling, no run-once, no retry if assignment is unexpected.
    for index in (1,2):
        need(int(time.time())+30<close_at,'window closing')
        start=time.monotonic()
        result=subprocess.run(command,capture_output=True,text=True,timeout=25,check=False)
        need(result.returncode==0 and not result.stdout.strip() and not result.stderr.strip(),
             'discover rejected or unexpected work; preserve')
        with installation_lock(private(state)):
            _,selected=profile.selected()
            need(selected==scope,'reconnected scope mismatch')
        print('H311_DISCOVER_'+str(index)+'=EMPTY; ELAPSED_MS='+str(round((time.monotonic()-start)*1000)),flush=True)
        if index==1:
            time.sleep(2)
    print('H311_CONTROL=PASS; SAME_SCOPE; NO_AV; Revoca este dispositivo en el navegador antes del cierre.',flush=True)


if __name__=='__main__':
    try:
        main()
    except (Exception,KeyboardInterrupt) as exc:
        # Never print raw input, stack, secrets, endpoint or scope on failure.
        print('H311_STOP='+type(exc).__name__+'; PRESERVE; NO_RETRY; CONSULT_OWNER',file=sys.stderr,flush=True)
        raise SystemExit(1) from None
