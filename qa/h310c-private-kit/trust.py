"""H3.10c: verify the two public roots and stage trust only. No sockets or pairing."""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

RECIPE = "fb3300667e01f54742ccc1f0d41cbcfa9fbc1ec4"
ENVIRONMENT = "montara-wan-h310b"
SERVICE_NAME = "montara-wan-pilot.invalid"
SERVICE_PORT = 28444
PINS = {
    "server-ca.pem": "42787d0a2d4cae0482bc06115e43a3406b53889418ddffae6fdb9a385ed6cee4",
    "client-ca.pem": "3ce96bc147b379c7189adcd6c1f32507d190530e0bcd2e3b68b2cd5440b3c14a",
}
PEM_HASHES = {
    "server-ca.pem": "48219b3db704f6b2bd69eb6bc9ce48cf10e5a8295de03dde9eddaf6c5c3cc4e0",
    "client-ca.pem": "0f96d768765736bfa7938d2f0d3f92fd2ed92e2b883554f29c4cd15c2a2c1234",
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def verify(folder, now):
    """Strictly verify bytes, distinct roles, self-signed CA, and minimum window."""
    certificates = {}
    for name, pin in PINS.items():
        path = folder / name
        require(path.is_file() and path.stat().st_size <= 4096, "CA bounds")
        raw = path.read_bytes()
        require(hashlib.sha256(raw).hexdigest() == PEM_HASHES[name], "PEM mismatch")
        ca = x509.load_pem_x509_certificate(raw)
        require(ca.public_bytes(serialization.Encoding.PEM) == raw, "single canonical PEM required")
        require(ca.fingerprint(hashes.SHA256()).hex() == pin, "DER mismatch")
        ca.verify_directly_issued_by(ca)
        bc = ca.extensions.get_extension_for_class(x509.BasicConstraints).value
        ku = ca.extensions.get_extension_for_class(x509.KeyUsage).value
        require(bc.ca and bc.path_length == 0 and ku.key_cert_sign, "not approved root")
        # Conservative installation preflight; actual pilot must check close_at
        # +24h on both CAs and server leaf +5min separately at activation.
        require(ca.not_valid_before_utc <= now and now + timedelta(hours=25, minutes=30) < ca.not_valid_after_utc,
                "insufficient CA validity")
        certificates[name] = raw
    require(PINS["server-ca.pem"] != PINS["client-ca.pem"], "distinct anchors required")
    return certificates


def stage(folder, root, candidate):
    import re
    require(sys.platform == "win32" and sys.flags.isolated and sys.flags.dont_write_bytecode,
            "isolated Windows interpreter required")
    require(re.fullmatch(r"[0-9a-f]{64}", candidate) is not None, "candidate digest")
    root = root.absolute()
    slot = root / "slots" / candidate
    require(root.resolve() == root and root.name == "MontaraV2Lab", "installation root")
    require(Path(sys.prefix).resolve() == slot / "venv" and
            Path(sys.executable).resolve() == slot / "venv/Scripts/python.exe", "verified slot interpreter")
    sys.path.insert(0, str(slot / "app/companion_h3_2"))
    import native_fs
    require(Path(native_fs.__file__).resolve() == slot / "app/companion_h3_2/native_fs.py", "native helper origin")
    for path in (root, slot, folder):
        native_fs.verify_private(path)
    for name in PINS:
        native_fs.verify_private(folder / name)
    raw = verify(folder, datetime.now(timezone.utc))
    parent = root / "wan-trust"
    require(not os.path.lexists(parent), "trust already present; preserve")
    native_fs.make_private(parent)
    dest = parent / "h310b"
    native_fs.make_private(dest)
    profile = {"format": 1, "environment": ENVIRONMENT, "service_name": SERVICE_NAME,
               "service_port": SERVICE_PORT, "recipe_commit": RECIPE,
               "candidate_sha256": candidate, "anchors_sha256_der": PINS}
    for name, data in {**raw, "profile.json": (json.dumps(profile, sort_keys=True) + "\n").encode("ascii")}.items():
        path = dest / name
        with path.open("xb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        native_fs.own_new(path)
        native_fs.verify_private(path)
        require(path.read_bytes() == data, "trust readback mismatch")
    verify(dest, datetime.now(timezone.utc))
    print("H310C_TRUST_STAGED=PASS; PROFILES_CREATED=0; PAIRING=0; PUBLIC_DIALS=0")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=("check", "stage"))
    p.add_argument("--root", type=Path)
    p.add_argument("--candidate")
    a = p.parse_args()
    folder = Path(__file__).resolve().parent
    if a.mode == "check":
        verify(folder, datetime.now(timezone.utc))
        print("H310C_PUBLIC_ANCHORS=PASS; NO_NETWORK")
    else:
        require(a.root is not None and a.candidate is not None, "explicit slot required")
        stage(folder, a.root, a.candidate)


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:
        print("H310C_TRUST_STOP=" + type(exc).__name__ + "; PRESERVE; NO_RETRY", file=sys.stderr)
        raise SystemExit(1) from None
