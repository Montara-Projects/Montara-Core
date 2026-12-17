"""Private attended H4.3a physical synthetic composition; no public bind or automatic initialization."""
import argparse
from contextlib import ExitStack
from dataclasses import replace
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import signal
import stat
import sys
import threading
import time

# The pinned recipe preserves these two sibling directories. Never import from cwd.
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "remote_h39_credentials")]
from persistent_issuer import PersistentIssuer, LEGACY_POLICY, EPOCH_POLICY, LEAF_LAB_POLICY, LEAF_BETA_POLICY
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtendedKeyUsageOID
from montara_core.adapters.oidc import OIDCProvider, read_client_secret
from montara_core.adapters.admission_ipc import SupervisorIPC
from montara_core.application.network_admission import NetworkAdmission, parse_profile, uuid4_value, digest
from montara_core.api.authenticated import create_authenticated_server
from montara_core.application.identity import AuthenticationService
from montara_core.application.ports import StorageError
from montara_core.bootstrap.config import load_config
from montara_core.bootstrap.core import build_core
from montara_core.bootstrap.channel import create_remote_channel_server, RemoteLimits
from montara_core.domain.channel import validate_origin_environment

KEYS = {"environment", "allowed_subjects", "authority_dir", "ca_sha256",
        "client_ca", "server_cert", "server_key", "service_name", "service_port",
        "remote_port", "db_identity", "close_at"}


def require(ok):
    if not ok:
        raise StorageError("pilot composition refused")


def canonical(value):
    require(isinstance(value, str))
    p = Path(value)
    require(p.is_absolute() and p.resolve() == p)
    return p


def private_file(p):
    p = canonical(str(p))
    info = p.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1)
    return p


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


BETA_MODE = "private-beta-v1"
PERSISTENT_MODE = "persistent-v1"
RENEWAL_MODE = "renewal-7d-v1"
PERSISTENT_KEYS = {"service_mode","session_seconds","leaf_policy","song_scopes","song_original_bytes"}


def persistent_options(profile):
    """Trusted composition only; never infer persistent from a missing cutoff."""
    mode=profile.get("service_mode")
    if mode not in (PERSISTENT_MODE,RENEWAL_MODE):
        require(not (set(profile) & (PERSISTENT_KEYS|{"service_until"})))
        return None
    require(PERSISTENT_KEYS <= set(profile) and profile.get("authority_mode")==BETA_MODE
            and profile.get("leaf_policy")==LEAF_BETA_POLICY and "trust_epoch" in profile)
    require(type(profile["session_seconds"]) is int and 300<profile["session_seconds"]<=28800
            and type(profile["song_original_bytes"]) is int and profile["song_original_bytes"]>0)
    scopes=profile["song_scopes"]
    require(type(scopes) is list and 1<=len(scopes)<=2)
    rows=[]
    for q in scopes:
        require(type(q) is dict and set(q)=={"owner","project","device","historical_bytes"}
                and all(uuid4_value(q[k]) for k in ("owner","project","device"))
                and type(q["historical_bytes"]) is int and q["historical_bytes"]>=0)
        rows.append((q["owner"],q["project"],q["device"],q["historical_bytes"]))
    require(all(len({r[i] for r in rows})==len(rows) for i in range(3)))
    if mode==RENEWAL_MODE:
        # Same promoted scope, current predecessor (possibly expired), same epoch.
        # Only the existing finite renewal-v1 wire/IPC path is enabled.
        require(type(profile["close_at"]) is int and profile["close_at"]>0 and
                "service_until" not in profile and "admission" in profile and len(rows)==1)
        plans=parse_profile(profile["admission"])
        require(len(plans)==1)
        p=next(iter(plans.values()))
        require(p["mode"]=="renewal" and p["epoch_id"]==profile["trust_epoch"].get("epoch_id") and
                (p["owner"],p["project"],p["device_id"])==rows[0][:3])
    elif profile["close_at"] is None:
        require(type(profile.get("service_until")) is int and "admission" in profile)
        plans=parse_profile(profile["admission"])
        require(all(p["mode"]=="existing" for p in plans.values()))
        require({(p["owner"],p["project"],p["device_id"]) for p in plans.values()}=={r[:3] for r in rows})
    else:
        require(type(profile["close_at"]) is int and profile["close_at"]==0 and
                "service_until" not in profile and "admission" not in profile)
    return {"song_scopes":tuple(rows),"song_original_bytes":profile["song_original_bytes"]}


def authority_subjects(profile):
    """Exact legacy profile or explicit two-subject beta; no implicit upgrade."""
    require(type(profile) is dict)
    song=persistent_options(profile)
    beta_keys = KEYS | {"authority_mode"} | (PERSISTENT_KEYS if song is not None else set())
    beta = set(profile)-{"admission","trust_epoch","service_until"} == beta_keys and profile["authority_mode"] == BETA_MODE
    require(beta or set(profile) == KEYS)
    if "admission" in profile:
        require(beta)
        plans = parse_profile(profile["admission"])
        for plan in plans.values():
            if plan["mode"]=="renewal":
                require("trust_epoch" in profile and
                        plan["epoch_id"]==profile["trust_epoch"].get("epoch_id"))
    if "trust_epoch" in profile:
        e=profile["trust_epoch"]
        require(beta and type(e) is dict and set(e)=={"schema","epoch_id","policy","server_ca","server_ca_sha256"}
                and type(e["schema"]) is int and e["schema"]==1 and uuid4_value(e["epoch_id"])
                and e["policy"]==EPOCH_POLICY and digest(e["server_ca_sha256"]))
        canonical(e["server_ca"])
    subjects = profile["allowed_subjects"]
    require(type(subjects) is list and len(subjects) == (2 if beta else 1)
            and all(type(s) is str and 1 <= len(s) <= 255
                    and all(33 <= ord(c) <= 126 for c in s) for s in subjects)
            and len(set(subjects)) == len(subjects))
    # Promotion is an explicit reopen of the protected authority. Never
    # create a second database or infer a new pin in beta mode.
    require(not beta or profile["db_identity"] is not None)
    return beta, tuple(subjects)


def settings(config_path, profile_path):
    require(os.name == "posix" and os.geteuid() != 0)
    config = load_config(private_file(config_path))
    require(config.sqlite_path is not None and config.oidc is not None
            and config.pilot is None)
    path = canonical(str(config.sqlite_path))
    parent = path.parent.stat()
    require(parent.st_uid == os.geteuid() and stat.S_IMODE(parent.st_mode) == 0o700)
    profile = json.loads(private_file(profile_path).read_text(), object_pairs_hook=unique)
    authority_subjects(profile)
    require(profile["environment"] == "h43-physical")
    validate_origin_environment(config.oidc.public_origin, profile["environment"])
    require(all(type(profile[k]) is int and 1 <= profile[k] <= 65535
                for k in ("service_port", "remote_port")))
    require(1 <= config.port <= 65535 and config.port != profile["remote_port"])
    identity = profile["db_identity"]
    require(identity is None or (type(identity) is list and len(identity) == 2
                                  and all(type(n) is int and n >= 0 for n in identity)))
    require(type(profile["close_at"]) is int or (profile.get("service_mode")==PERSISTENT_MODE and profile["close_at"] is None))
    return config, profile


def compose(config, profile, *, initialize=False, for_cancel=False):
    beta, subjects = authority_subjects(profile)
    require(not beta or not initialize)
    admitted = frozenset((config.oidc.issuer, s) for s in subjects)
    now = int(time.time())
    song=persistent_options(profile)
    close = profile["close_at"]
    # Persistent service validity is a certificate/Edge authority bound,
    # not an admission/session deadline. Closed profile never serves.
    if song is not None and profile.get("service_mode")==PERSISTENT_MODE and not for_cancel:
        require(close is None and type(profile["service_until"]) is int and now+8<profile["service_until"])
        close=profile["service_until"]
    elif not for_cancel:
        require(type(close) is int and now < close <= now + 3600)
    issuer = PersistentIssuer.load(canonical(profile["authority_dir"]),
                                   expected_ca_sha256=profile["ca_sha256"], now=now,
                                   policy=profile.get("trust_epoch",{}).get("policy",LEGACY_POLICY),
                                   leaf_policy=profile.get("leaf_policy",LEAF_LAB_POLICY))
    if not for_cancel:
        margin=7*86400 if profile.get("service_mode")==RENEWAL_MODE else 86400
        require(issuer.ca_expires_at >= close + margin)
    cafile = canonical(profile["client_ca"])
    require(cafile.read_bytes() == issuer.ca_pem.encode("ascii"))
    certfile = canonical(profile["server_cert"])
    keyfile = private_file(profile["server_key"])
    if not for_cancel:
        cert = x509.load_pem_x509_certificate(certfile.read_bytes())
        require(cert.not_valid_before_utc <= datetime.fromtimestamp(now, timezone.utc)
                and cert.not_valid_after_utc >= datetime.fromtimestamp(close + 300, timezone.utc))
    if "trust_epoch" in profile:
        verify_epoch_service(profile,issuer,certfile,keyfile,now,close if not for_cancel else now)
    provider = OIDCProvider(config.oidc, read_client_secret(config.oidc.client_secret_file),
                            force_account_selection=not beta)
    options = dict(enable_companion=True, enable_channel=True, enable_lifecycle=True,
                   pairing_environment=profile["environment"], certificate_issuer=issuer,
                   enable_frame_recipes=True, enable_mix=True)
    if song is not None:
        from montara_core.application.pairing import SONG_CREDENTIAL_TTL
        options.update(song,credential_ttl=SONG_CREDENTIAL_TTL)
    path = config.sqlite_path
    if initialize:
        require(profile["db_identity"] is None)
        # Exclusive explicit creation. Preserve partial state on any failure.
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        try:
            created = os.fstat(fd)
            identity = [created.st_dev, created.st_ino]
            before = private_file(path).lstat()
            require([before.st_dev, before.st_ino] == identity)
            build_core(config, **options)
            info = private_file(path).lstat()
            require([info.st_dev, info.st_ino] == identity and info.st_size > 0)
            return identity
        finally:
            os.close(fd)
    require(profile["db_identity"] is not None)
    core = build_core(config, reopen_identity=tuple(profile["db_identity"]), **options)
    # The protected store has already validated schema, scope and inode.
    # Check persisted identities for BOTH modes, before constructing listeners.
    # In particular, never silently downgrade a populated two-owner DB.
    core.identity.validate_identity_cohort(admitted)
    # A maintenance window cannot provision a second identity.
    if "admission" in profile:
        plans=parse_profile(profile["admission"])
        if any(p["mode"]=="renewal" for p in plans.values()):
            plan=next(iter(plans.values()))
            identity=core.identity.renewal_identity(plan["owner"],plan["project"],plan["device_id"],plan["predecessor"])
            require(identity in admitted)
            admitted=frozenset((identity,))
    auth = AuthenticationService(core.identity, provider, admitted=admitted)
    return core, auth, certfile, keyfile, cafile


def verify_epoch_service(profile,issuer,certfile,keyfile,now,close):
    """Validate the explicitly pinned service chain before listeners; no issuance."""
    e=profile["trust_epoch"]
    roots=x509.load_pem_x509_certificates(canonical(e["server_ca"]).read_bytes())
    leaves=x509.load_pem_x509_certificates(certfile.read_bytes())
    require(len(roots)==len(leaves)==1)
    ca,leaf=roots[0],leaves[0]
    client=x509.load_pem_x509_certificate(issuer.ca_pem.encode("ascii"))
    key=serialization.load_pem_private_key(keyfile.read_bytes(),password=None)
    def spki(k):
        return k.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    require(ca.fingerprint(hashes.SHA256()).hex()==e["server_ca_sha256"] and
            spki(ca.public_key())!=spki(client.public_key()) and ca.subject==ca.issuer)
    ca.verify_directly_issued_by(ca)
    leaf.verify_directly_issued_by(ca)
    bc=ca.extensions.get_extension_for_class(x509.BasicConstraints)
    ku=ca.extensions.get_extension_for_class(x509.KeyUsage)
    require(bc.critical and bc.value.ca and bc.value.path_length==0 and ku.critical and
            ku.value.key_cert_sign and ku.value.crl_sign and not ku.value.digital_signature)
    require(not leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca and
            list(leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)==[ExtendedKeyUsageOID.SERVER_AUTH] and
            list(leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)==[x509.DNSName(profile["service_name"])] and
            spki(leaf.public_key())==spki(key.public_key()) and
            spki(leaf.public_key()) not in (spki(ca.public_key()),spki(client.public_key())))
    at=datetime.fromtimestamp(now,timezone.utc)
    require((ca.not_valid_after_utc-ca.not_valid_before_utc).total_seconds()==180*86400+60 and
            (leaf.not_valid_after_utc-leaf.not_valid_before_utc).total_seconds()==30*86400+60 and
            ca.not_valid_before_utc<=leaf.not_valid_before_utc<=at<leaf.not_valid_after_utc<=ca.not_valid_after_utc and
            ca.not_valid_after_utc>datetime.fromtimestamp(close+86400,timezone.utc) and
            leaf.not_valid_after_utc>=datetime.fromtimestamp(close+300,timezone.utc))


def inspect_admission_leaf(pem: str) -> tuple[str, float, int]:
    """Trusted local X.509 parser; only DER SHA256 and UTC bounds cross the port.

    TLS still verifies the actual peer; application checks ledger, fingerprint,
    validity, registry and CA bounds exactly as before.
    """
    leaf = x509.load_pem_x509_certificate(pem.encode("ascii"))
    return (leaf.fingerprint(hashes.SHA256()).hex(),
            leaf.not_valid_before_utc.timestamp(),
            int(leaf.not_valid_after_utc.timestamp()))


def serve(config, profile):
    core, auth, cert, key, ca = compose(config, profile)
    admission = None
    remote_core = core
    if "admission" in profile:
        # The root window supervisor owns the socket and the matching plan.
        # The launcher is selected only after the external ingress isolation
        # gate; loopback alone is NOT proof of exclusive Edge provenance.
        transport = SupervisorIPC()
        ca_until = int(x509.load_pem_x509_certificate(ca.read_bytes()).not_valid_after_utc.timestamp())
        mode={}
        if profile.get("service_mode")==PERSISTENT_MODE:
            # compose already verified real leaf/CA margins against the sealed
            # root authority bound, which includes external Edge validity.
            server_until=int(x509.load_pem_x509_certificate(cert.read_bytes()).not_valid_after_utc.timestamp())
            mode={"service_mode":PERSISTENT_MODE,"session_seconds":profile["session_seconds"],
                  "server_until":min(server_until,profile["service_until"])}
        elif profile.get("service_mode")==RENEWAL_MODE:
            mode={"service_mode":"window-v1"}
        admission = NetworkAdmission(core, profile["admission"], close_at=profile["close_at"],
                                     ca_until=ca_until, transport=transport,
                                     inspect_leaf=inspect_admission_leaf,**mode)
        remote_core = replace(core, channel=admission)
    with ExitStack() as stack:
        # Both factories bind loopback only. No listener is constructed before
        # DB/schema/scope/CA checks. If second bind fails, close first.
        remote = stack.enter_context(create_remote_channel_server(remote_core, cert, key, ca,
            service_name=profile["service_name"], service_port=profile["service_port"],
            bind_host="127.0.0.1", port=profile["remote_port"],
            limits=RemoteLimits(dispatch_wait=1)))
        browser = stack.enter_context(create_authenticated_server(config.port,
            config.oidc.public_origin, core, auth, network_admission=admission))
        stop = threading.Event()
        previous = {sig: signal.signal(sig, lambda *_: stop.set())
                    for sig in (signal.SIGINT, signal.SIGTERM)}
        threads = [threading.Thread(target=s.serve_forever, kwargs={"poll_interval": .1})
                   for s in (remote, browser)]
        for t in threads:
            t.start()
        try:
            print("H43_CORE_READY", flush=True)
            end=profile["service_until"] if profile.get("service_mode")==PERSISTENT_MODE else profile["close_at"]
            # The root supervisor also uses a monotonic bound; never extend
            # availability on wall-clock regression or by HTTP traffic.
            mono_end=time.monotonic()+max(0,end-time.time())
            while not stop.wait(.2) and time.time()<end and time.monotonic()<mono_end:
                if admission is not None and admission.stopped:
                    raise StorageError("admission stopped; preserve window")
                if not all(t.is_alive() for t in threads):
                    raise StorageError("pilot listener stopped")
        finally:
            for s in (remote, browser):
                s.shutdown()
            for t in threads:
                t.join()
            for sig, handler in previous.items():
                signal.signal(sig, handler)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="Private attended H4.3a Core")
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--profile", type=Path, required=True)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("initialize")
    commands.add_parser("serve")
    cancel = commands.add_parser("cancel")
    cancel.add_argument("--owner", required=True)
    cancel.add_argument("--job", required=True)
    cancel.add_argument("--generation", type=int, required=True)
    cancel.add_argument("--attempt", required=True)
    cancel.add_argument("--consent", action="store_true", required=True)
    args = parser.parse_args(argv)
    try:
        # Files and directory are private to the dedicated non-root Core UID.
        os.umask(0o077)
        config, profile = settings(args.config, args.profile)
        if args.command == "initialize":
            identity = compose(config, profile, initialize=True)
            print(json.dumps({"db_identity": identity}), flush=True)
            return 0
        if args.command == "cancel":
            # Trusted local operator, NOT a new browser authentication scheme.
            # Owner UUID comes from the current admitted owner's /api/me.
            core, *_ = compose(config, profile, for_cancel=True)
            job = core.jobs.cancel(args.owner, args.job, args.generation, args.attempt)
            print(json.dumps({"state": job.state.value}), flush=True)
            return 0
        return serve(config, profile)
    except Exception:
        # No private paths, subjects, credentials or tracebacks in service logs.
        print("H43_CORE_STOP", file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
