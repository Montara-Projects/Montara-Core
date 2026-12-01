"""H3.8: explicit first physical Windows experiment; never called by installer.

Run only after approved recipe, local candidate verification and human consent.
Reuse installed app/Core and frozen authority/oracle fixtures; no CI gate, no
fault injection, no automatic retry, no cleanup of state on failure.
"""
import argparse
from contextlib import ExitStack, closing, redirect_stdout
import ctypes
from ctypes import wintypes
from datetime import datetime, timedelta, timezone
import hashlib
import io
import ipaddress
import json
import multiprocessing
import os
from pathlib import Path
import platform
import re
import runpy
import shutil
import socket
import sqlite3
import ssl
import stat
import subprocess
import sys
import threading
import time
from types import SimpleNamespace
from unittest.mock import patch
from uuid import UUID, uuid4

HERE = Path(__file__).resolve().parent
CORE = "8acd735d5699cdbfa1917437bb158bbec8bae2f5"
TREE = "b529cf5e5b6e3b630fff3f7104250a0cb0e4b516"
RENDERER = "1fb15f87eb8df9e1ac08123fb7a8e79ffad1c24d"
RENDERER_TREE = "08d1f8698f105b3dd5d972880a15b810b751f55f"
ENGINE = "9af275b18535005e36bd289a68ceb4a1d2f6c506"
ENGINE_TREE = "6f128e48e8691b613e8694ef9de14386bbcb7cda"
GIT_EXE = "177bc8a9af84fa3a400c694c975fda731d048279c074e1a93947ce8b067ebb48"
GIT_ZIP = "4a92850b6e917da4fd010669b614b55dccf5b0ec333a534cc4be4700dfefdafd"
RUNTIME_TREE = "b878bbedc91c97430f5e97323f6b81fc366d83799a9426999db05c6b7274e5eb"
APPROVAL = "FER_APPROVED_H38_EXPERIMENT"


def need(ok, message):
    if not ok:
        raise RuntimeError(message)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def plain(path):
    need(path.is_absolute() and path.resolve() == path, "noncanonical path")
    for p in (*reversed(path.parents), path):
        st = p.lstat()
        need(not stat.S_ISLNK(st.st_mode) and not getattr(st, "st_file_attributes", 0) & 0x400,
             "reparse path")
    return path


def json_read(path, limit=8 * 1024**2):
    plain(path)
    need(path.is_file() and path.stat().st_size <= limit, "invalid record size")
    return json.loads(path.read_bytes())


def consent(message):
    need(sys.stdin.isatty(), "interactive TTY required")
    need(input(message + " [s/N] ").strip().lower() == "s", "consent refused")


def private_dir(path):
    from native_fs import make_private
    make_private(path)
    return path


def private_bytes(path, value):
    from local import Root, exclusive
    with Root(path.parent).open() as fd, exclusive(fd, path.name) as stream:
        stream.write(value)
        stream.flush()
        os.fsync(stream.fileno())
    return path


def command(git, directory, *args):
    return subprocess.check_output([str(git), "-C", str(directory), *args],
        executable=str(git), cwd=directory, text=True, encoding="utf-8",
        stderr=subprocess.STDOUT, timeout=30).strip()


def checkout(git, path, commit, tree):
    plain(path)
    need(re.fullmatch(r"[a-f0-9]{40}", commit) and re.fullmatch(r"[a-f0-9]{40}", tree),
         "checkout identity")
    need(command(git, path, "rev-parse", "HEAD") == commit and
         command(git, path, "rev-parse", "HEAD^{tree}") == tree and
         not command(git, path, "status", "--porcelain", "--untracked-files=all"),
         "checkout mismatch")


def environment(root, run=None):
    """Process-only environment; no inherited Git/Python/user cache settings."""
    system = Path(os.environ["SystemRoot"])
    plain(system)
    base = run if run is not None else root
    home, temp = base / "home", base / "tmp"
    plain(home); plain(temp)
    old = dict(os.environ)
    env = {"SystemRoot": str(system), "WINDIR": str(system),
           "ComSpec": str(system / "System32/cmd.exe"),
           "PATH": os.pathsep.join(map(str, (root / "media", root / "runtime",
                    root / "git/cmd", system / "System32", system))),
           "PATHEXT": ".COM;.EXE;.BAT;.CMD",
           "HOME": str(home), "USERPROFILE": str(home),
           "APPDATA": str(home), "LOCALAPPDATA": str(home),
           "TEMP": str(temp), "TMP": str(temp),
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
           "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.autocrlf",
           "GIT_CONFIG_VALUE_0": "false", "GIT_OPTIONAL_LOCKS": "0",
           "GIT_TERMINAL_PROMPT": "0", "PIP_CONFIG_FILE": os.devnull,
           "PIP_NO_INDEX": "1", "PIP_DISABLE_PIP_VERSION_CHECK": "1"}
    for key in ("NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "PROCESSOR_IDENTIFIER",
                "PROCESSOR_LEVEL", "PROCESSOR_REVISION", "SYSTEMDRIVE"):
        if key in old:
            env[key] = old[key]
    os.environ.clear()
    os.environ.update(env)


def admit(root, expected):
    need(sys.platform == "win32" and sys.flags.isolated and sys.flags.dont_write_bytecode,
         "Windows isolated slot required")
    need(sys.version_info[:3] == (3, 12, 10) and platform.machine().lower() == "amd64",
         "profile mismatch")
    version = sys.getwindowsversion()
    need(version.major == 10 and version.build == 19045 and version.product_type == 1,
         "Windows 10 workstation required")
    need(not ctypes.windll.shell32.IsUserAnAdmin(), "non-elevated user required")
    need(sys.stdin.isatty(), "interactive console required")
    need(root.name == "MontaraV2Lab" and re.fullmatch(r"[a-f0-9]{64}", expected), "candidate identity")
    plain(root)
    need(ctypes.windll.kernel32.GetDriveTypeW(str(root.anchor)) == 3, "local fixed volume")
    filesystem = ctypes.create_unicode_buffer(32)
    need(ctypes.windll.kernel32.GetVolumeInformationW(str(root.anchor), None, 0, None, None, None,
                                                     filesystem, len(filesystem)) and
         filesystem.value.upper() == "NTFS", "NTFS required")
    record = json_read(root / "candidate.json")
    slot = plain(root / "slots" / expected)
    need(record["format"] == 1 and record["scope"] == "FER-synthetic-laboratory-only" and
         record["archive_sha256"] == expected and record["slot_relative_path"] == "slots/" + expected and
         record["profile"] == "h37-windows-x64-lab" and record["preflight"] == "installed-no-render" and
         (record["runtime"], record["state"], record["experiment"]) == ("runtime", "state", "experiment"),
         "candidate record mismatch")
    need(Path(sys.executable).resolve() == slot / "venv/Scripts/python.exe" and
         Path(sys.prefix).resolve() == slot / "venv" and
         Path(sys._base_executable).resolve() == root / "runtime/python.exe", "wrong interpreter")
    need((record["core_commit"], record["core_tree"], record["renderer_commit"], record["renderer_tree"],
          record["engine_commit"], record["engine_tree"]) ==
         (CORE, TREE, RENDERER, RENDERER_TREE, ENGINE, ENGINE_TREE), "candidate pins")
    recipe = root / "checkouts/recipe"
    need(HERE == recipe / "release/companion-h3.8", "unapproved recipe path")
    git = plain(root / "git/cmd/git.exe")
    need(sha(git) == GIT_EXE and record["git_exe_sha256"] == GIT_EXE, "private Git identity")
    git_zip = plain(root / "mingit.zip")
    need(git_zip.stat().st_size == 39849768 and sha(git_zip) == record["git_archive_sha256"] == GIT_ZIP,
         "private Git archive identity")
    environment(root)
    os.chdir(plain(root / "experiment"))
    need(Path(shutil.which("git") or "").resolve() == git, "private Git resolution")
    source, renderer, engine = (root / "checkouts" / name for name in ("core", "renderer", "engine"))
    for directory, commit, tree in ((recipe, record["recipe_commit"], record["recipe_tree"]),
                                     (source, CORE, TREE), (renderer, RENDERER, RENDERER_TREE),
                                     (engine, ENGINE, ENGINE_TREE)):
        checkout(git, directory, commit, tree)
    for name in ("prepare-fer.ps1", "provision.py", "wheel-lock.json", "experiment.py", "ENSAYO-FER.md", "README.md"):
        need(record["recipe_files"].get(name) == sha(plain(HERE / name)), "recipe file mismatch")
    # Only tooling from the verified recipe; no Core source on sys.path.
    sys.path.insert(0, str(HERE.parent / "companion-h3.7"))
    import package as pkg
    import successor
    import test_installed_lifecycle as installed_gate
    need(Path(pkg.__file__).resolve() == HERE.parent / "companion-h3.7/package.py", "package origin")
    archive = plain(root / "companion-local.zip")
    need(archive.stat().st_size == record["archive_bytes"] and sha(archive) == expected and
         sha(plain(root / "candidate-manifest.json")) == record["manifest_sha256"] and
         sha(plain(slot / "manifest.json")) == record["manifest_sha256"] and
         sha(plain(slot / "installed.json")) == record["installed_seal_sha256"], "candidate hashes")
    args = SimpleNamespace(archive=archive, sha256=expected, root=root / "slots",
                           renderer=renderer, engine=engine)
    need(pkg.verify_installed(args) == slot, "installed slot seal")
    launch = installed_gate.installed(slot)
    installed_gate.profile(slot, full=True)
    from native_fs import verify_private
    for p in (root, root / "candidate.json", root / "candidate-manifest.json", archive,
              root / "runtime", root / "media", root / "git", git_zip, root / "state",
              root / "experiment", root / "home", root / "tmp", recipe, source, renderer, engine):
        verify_private(p)
    runtime = successor.inventory(root / "runtime")
    need(len(runtime) == 1322 and successor.tree_hash(runtime) == record["runtime_tree_sha256"] == RUNTIME_TREE,
         "runtime tree")
    need(successor.tree_hash(successor.inventory(root / "git")) == record["git_tree_sha256"], "private Git tree")
    need(not list((root / "state").iterdir()) and not list((root / "experiment").iterdir()),
         "prior experimental state; preserve and stop")
    need(shutil.disk_usage(root).free >= 2 * 1024**3, "insufficient initial space")
    return record, slot, launch, source, renderer, engine, pkg, args


def idp_certificate(root):
    """Only replaces the fixture's openssl req invocation, not TLS/OIDC."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
    import test_oidc_http as module
    cert, key = root / "test-ca.pem", root / "test-key.pem"
    expected = ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key), "-out", str(cert), "-days", "1",
                "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost"]
    created = []

    def fixture_run(argv, **kwargs):
        need(list(argv) == expected and kwargs == {"check": True, "capture_output": True, "timeout": 30}
             and not created, "unexpected fixture certificate request")
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = datetime.now(timezone.utc)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        signed = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                  .public_key(private.public_key()).serial_number(x509.random_serial_number())
                  .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=1))
                  .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                  .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                                                            x509.DNSName("localhost")]), critical=False)
                  .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                      key_encipherment=True, data_encipherment=False, key_agreement=False,
                      key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
                  .add_extension(x509.SubjectKeyIdentifier.from_public_key(private.public_key()), critical=False)
                  .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(private.public_key()), critical=False)
                  .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                  .sign(private, hashes.SHA256()))
        private_bytes(key, private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                 serialization.NoEncryption()))
        private_bytes(cert, signed.public_bytes(serialization.Encoding.PEM))
        created.append(True)
        # Constructor only needs the two real certificate files, not stdout.
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    # Replace module binding, never subprocess.run globally or SSL verification.
    with patch.object(module, "subprocess", SimpleNamespace(run=fixture_run)):
        idp = module.TestIdP(root)
    try:
        need(created == [True] and idp.server.server_address[0] == "127.0.0.1", "fixture IdP admission")
    except BaseException:
        idp.close()
        raise
    idp.browser_enabled = True
    return idp


_getfqdn = socket.getfqdn


def loopback_fqdn(name=""):
    return "localhost" if name in ("127.0.0.1", "localhost") else _getfqdn(name)


def serve_loopback(*args):
    from test_companion_lifecycle import serve
    with patch.object(socket, "getfqdn", loopback_fqdn):
        serve(*args)


def authority(run, stack, source):
    sys.path.append(str(source / "tests"))
    import test_companion_lifecycle as fixture
    import test_companion_channel as certs
    from native_fs import own_new
    from montara_core.adapters.oidc import OIDCProvider
    from montara_core.api.authenticated import create_authenticated_server
    from montara_core.application.identity import AuthenticationService
    from montara_core.bootstrap.config import Config
    from montara_core.bootstrap.core import build_core
    need(Path(fixture.__file__).resolve() == source / "tests/test_companion_lifecycle.py",
         "authority fixture origin")
    lab = fixture.LifecycleTests("runTest")
    lab.root = private_dir(run / "core")
    pki = private_dir(run / "pki")
    ca = certs.make_ca(pki, "h38-ca")
    lab.ca = ca[2]
    lab.server_cert = certs.make_cert(pki, "server", ca, server=True)
    lab.a = certs.make_cert(pki, "device-a", ca)
    lab.b = certs.make_cert(pki, "device-b", ca)
    for p in pki.iterdir():
        own_new(p)
    lab.idp = idp_certificate(private_dir(run / "idp"))
    stack.callback(lab.idp.close)
    lab.settings = lab.idp.settings(private_bytes(lab.root / "secret", lab.idp.secret.encode()))
    lab.config = Config(sqlite_path=lab.root / "core.db", oidc=lab.settings)
    need(all(getattr(lab.config, key) is None for key in ("media_root", "workspace_root", "artifact_root")),
         "Core must not have media roots")
    lab.core = build_core(lab.config, enable_companion=True, enable_channel=True,
                          pairing_environment="isolated", enable_lifecycle=True)
    lab.provider = OIDCProvider(lab.settings, lab.idp.secret, ssl_context=lab.idp.context)
    lab.auth = AuthenticationService(lab.core.identity, lab.provider,
              admitted={(lab.idp.issuer, subject) for subject in ("owner-a", "owner-b")})
    lab.browser = create_authenticated_server(0, lab.settings.public_origin, lab.core, lab.auth)
    stack.callback(lab.browser.server_close)
    need(lab.browser.server_address[0] == "127.0.0.1", "browser listener must be loopback")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(*lab.server_cert[:2])
    lab.browser.socket = tls.wrap_socket(lab.browser.socket, server_side=True)
    lab.browser_thread = threading.Thread(target=lab.browser.serve_forever, daemon=True)
    lab.browser_thread.start()
    stack.callback(lab.close_browser)
    # Use frozen channel server with only the existing loopback DNS workaround.
    ctx = multiprocessing.get_context("spawn")
    parent, child = ctx.Pipe(duplex=False)
    lab.stop = ctx.Event()
    lab.process = ctx.Process(target=serve_loopback,
        args=(lab.config, *lab.server_cert[:2], lab.ca, child, lab.stop))
    try:
        lab.process.start()
        stack.callback(lab.stop_channel)
        child.close()
        need(parent.poll(15), "Core loopback readiness")
        lab.channel_port = parent.recv()
    finally:
        parent.close()
        child.close()
    lab.cookie_a, lab.owner_a, lab.context_a = lab.login("owner-a")
    lab.cookie_b, lab.owner_b, lab.context_b = lab.login("owner-b")
    lab.project_a = lab.core.projects.create_project(lab.owner_a, "H38-A").id
    lab.project_b = lab.core.projects.create_project(lab.owner_b, "H38-B").id
    return lab


def pair(lab, run, cert, project, cookie, context, label):
    from pairing import PairingClient, persist_scope
    folder = private_dir(run / ("credential-" + label))
    for src, name in zip(cert[:2], ("device.crt", "device.key")):
        private_bytes(folder / name, src.read_bytes())
    client = PairingClient("127.0.0.1", lab.channel_port, lab.ca, folder / "device.crt", folder / "device.key")
    challenge = client.start()
    kwargs = dict(cookie=cookie, context=context)
    need(lab.preview(challenge, **kwargs)["fingerprint"] == challenge["fingerprint"], "fingerprint mismatch")
    approved = lab.approve(challenge, project=project, **kwargs)
    scope = client.confirm(approved, expected_project=project,
                           expected_origin=lab.settings.public_origin, expected_environment="isolated")
    persist_scope(folder, scope, client.fingerprint)
    return folder, scope


def host_sample(root):
    """Host-wide observations, not the Engine's exclusive CPU/RAM."""
    class Memory(ctypes.Structure):
        _fields_ = [("length", wintypes.DWORD), ("load", wintypes.DWORD)] + [
            (name, ctypes.c_ulonglong) for name in ("total", "available", "page_total",
                                                    "page_available", "virtual_total", "virtual_available",
                                                    "extended_available")]
    m = Memory(); m.length = ctypes.sizeof(m)
    idle, kernel, user = wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME()
    k = ctypes.windll.kernel32
    need(k.GlobalMemoryStatusEx(ctypes.byref(m)) and
         k.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)), "host sample")
    ticks = lambda f: (f.dwHighDateTime << 32) | f.dwLowDateTime
    return {"idle": ticks(idle), "total": ticks(kernel) + ticks(user),
            "ram_total": m.total, "ram_available": m.available, "disk_free": shutil.disk_usage(root).free}


class Monitor:
    def __init__(self, root):
        self.root = root
        self.rows = []
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.sample, daemon=True)
        self.cpu_start = time.process_time()

    def sample(self):
        while not self.stop.is_set():
            try:
                self.rows.append(host_sample(self.root))
            except Exception:
                pass  # optional, never fabricate a measurement
            self.stop.wait(1)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.thread.join(3)

    def summary(self):
        rows = list(self.rows)
        result = {"scope": "host-wide sampled ~1s; not exclusive Engine or tree peak",
                  "samples": len(rows), "own_process_cpu_sec": time.process_time() - self.cpu_start,
                  "tree_cpu": "NOT MEASURED", "tree_peak_ram": "NOT MEASURED"}
        if not rows:
            return {**result, "status": "NOT MEASURED"}
        first, last = rows[0], rows[-1]
        total, idle = last["total"] - first["total"], last["idle"] - first["idle"]
        result.update(status="MEASURED", ram_total_bytes=first["ram_total"],
            ram_available_start_bytes=first["ram_available"], ram_available_last_bytes=last["ram_available"],
            ram_available_min_sample_bytes=min(x["ram_available"] for x in rows),
            disk_free_min_sample_bytes=min(x["disk_free"] for x in rows),
            host_cpu_busy_pct=100 * (total - idle) / total if total > 0 and 0 <= idle <= total else None)
        return result


def bytes_in(root):
    # Only our synthetic fixture/workspace, logical byte checkpoints.
    try:
        return sum(p.stat().st_size for p in root.rglob("*") if p.is_file())
    except OSError:
        return None


def flow(root, run, launch, source, renderer, engine, lab, report):
    from h3_av_oracle import load_fixture, verify_candidate
    from client import LifecycleClient, ChannelRejected
    from lifecycle import State, read, budget_for
    from local import Registry, Publication, verify_portable_receipt
    from native_fs import own_new
    from montara_core.adapters import zucker_engine as av
    base = root / "state"
    metrics = report["metrics"]
    report["phase"] = "pair"
    start = time.perf_counter()
    ca, a = pair(lab, run, lab.a, lab.project_a, lab.cookie_a, lab.context_a, "a")
    cb, b = pair(lab, run, lab.b, lab.project_b, lab.cookie_b, lab.context_b, "b")
    need(all(a[k] != b[k] for k in ("owner", "project", "device")), "independent links")
    metrics["pair_wall_sec"] = time.perf_counter() - start

    def peer(cred, scope):
        c = LifecycleClient("127.0.0.1", lab.channel_port, lab.ca, cred / "device.crt", cred / "device.key", scope)
        c.hello()
        return c

    pa, pb = peer(ca, a), peer(cb, b)

    def invoke(cred, *args, prompt=None):
        # Actual installed CLI, no consent or transport substitution.
        # Show explicit local prompt before capturing the CLI's opaque IDs.
        if prompt:
            print(prompt + " Escribe s y pulsa Enter (N para detener).", flush=True)
        saved_argv, saved_path = sys.argv, list(sys.path)
        sys.argv = [str(launch), "lifecycle", "--state", str(base), "--credential-dir", str(cred),
                    "--ca", str(lab.ca), "--host", "127.0.0.1", "--port", str(lab.channel_port), *map(str, args)]
        try:
            with redirect_stdout(io.StringIO()) as capture:
                runpy.run_path(str(launch), run_name="__main__")
            return capture.getvalue().strip()
        finally:
            sys.argv = saved_argv
            sys.path[:] = saved_path

    need(not invoke(ca, "discover") and not invoke(cb, "discover"), "unexpected initial work")
    sa, sb = State(base, a), State(base, b)
    need(sa.root.path != sb.root.path and sa.install.path == sb.install.path, "link state layout")
    b_before = {p.relative_to(sb.root.path): sha(p) for p in sb.root.path.rglob("*") if p.is_file()}
    report["links"] = 2
    report["phase"] = "fixture"
    bank = run / "originals"
    start = time.perf_counter()
    media = load_fixture(renderer, bank)
    own_new(bank)
    for p in bank.iterdir():
        own_new(p)
    metrics["fixture_generation_wall_sec"] = time.perf_counter() - start
    export = private_dir(run / "export")
    originals = [(bank / "camera-a.mp4", "video"), (bank / "camera-b.mp4", "video"),
                 (bank / "master.wav", "audio")]
    original_hashes = {p: sha(p) for p, _ in originals}
    metrics["input_bytes"] = sum(p.stat().st_size for p, _ in originals)
    ids = []
    report["phase"] = "selection"
    for p, kind in originals:
        result = invoke(ca, "select", p, kind, prompt="Autorizar original sintético: " + str(p))
        selection = str(UUID(result[-36:]))
        t = time.perf_counter()
        row = json.loads(invoke(ca, "register", selection))
        metrics["register_wall_sec"] = metrics.get("register_wall_sec", 0) + time.perf_counter() - t
        need(row["sha256"] == original_hashes[p], "registration digest")
        ids.append(row["representation_id"])
    invoke(ca, "destination", export, prompt="Autorizar destino sintético vacío: " + str(export))
    consent("¿Ejecutar ahora el único montaje sintético de 6 segundos?")
    report["phase"] = "assignment"
    recipe = lab.browser_post("save-recipe", {"project_id": lab.project_a, "expected_revision": None,
        "master": ids[2], "shots": [{"representation_id": ids[0], "start_ms": 0, "end_ms": 2000},
        {"representation_id": ids[1], "start_ms": 2000, "end_ms": 4000},
        {"representation_id": ids[0], "start_ms": 4000, "end_ms": 6000}], "consent": True})
    request = "h38-" + uuid4().hex
    job = lab.browser_post("create-job", {"project_id": lab.project_a, "key": request,
                                         "recipe_id": recipe["id"], "consent": True})
    ref = lab.browser_post("claim", {"job_id": job["id"], "consent": True})
    lab.browser_post("assign", {"device_id": a["device"], "ref": ref, "request_id": request, "consent": True})
    need(invoke(ca, "discover") == ref["id"] and not invoke(cb, "discover"), "discovery isolation")
    try:
        pb.status(ref)
    except ChannelRejected as exc:
        need(exc.status == 403, "cross-link denial")
    else:
        raise RuntimeError("cross-link status admitted")
    report["isolation"] = "PASS"
    record = read(sa.attempts, ref["id"] + ".json")
    metrics["logical_reservation_budget_bytes"] = budget_for(record["envelope"])
    need(shutil.disk_usage(root).free >= metrics["logical_reservation_budget_bytes"],
         "insufficient attempt headroom")

    original_execute = av.ZuckerEngineAdapter.execute
    original_preflight = av.ZuckerEngineAdapter.preflight_native
    original_stage = Registry.stage
    original_commit = LifecycleClient.commit
    original_reconcile = Publication.reconcile
    saved = {}

    def disk(key, workspace=None):
        try:
            metrics[key] = {"free_bytes": shutil.disk_usage(root).free,
                            "workspace_logical_bytes": bytes_in(workspace) if workspace else None}
        except OSError:
            metrics[key] = "NOT MEASURED"

    def stage(registry, *args, **kwargs):
        spec, values = original_stage(registry, *args, **kwargs)
        metrics.update({k: v for k, v in values.items() if k in ("stage_sec", "staged_bytes")})
        disk("after_stage", spec.workspace)
        return spec, values

    def preflight(adapter):
        t = time.perf_counter()
        try:
            return original_preflight(adapter)
        finally:
            metrics["native_preflight_wall_sec"] = time.perf_counter() - t

    def execute(adapter, spec, *, stop_requested=None):
        need(report["render_calls"] == 0 and callable(stop_requested), "second render or missing Watch")
        report["render_calls"] = 1
        report["phase"] = "engine"
        t = time.perf_counter()
        phases = {"staged_verify_wall_sec": 0.0, "media_preflight_wall_sec": 0.0}
        def timed(fn, name):
            def call(*args, **kwargs):
                start = time.perf_counter()
                try:
                    return fn(*args, **kwargs)
                finally:
                    phases[name] += time.perf_counter() - start
            return call
        with ExitStack() as stack:
            for fn, key in (("_verify_staged_input", "staged_verify_wall_sec"),
                            ("_check_master", "media_preflight_wall_sec"), ("_check_camera", "media_preflight_wall_sec")):
                stack.enter_context(patch.object(av, fn, timed(getattr(av, fn), key)))
            # The exact real adapter and original callback, never a renderer double.
            candidate = original_execute(adapter, spec, stop_requested=stop_requested)
        metrics["adapter_wall_sec"] = time.perf_counter() - t
        metrics.update(phases)
        saved.update(spec=spec, candidate=candidate)
        # Telemetry cannot discard a verified return from Engine.
        try:
            perf = json_read(spec.workspace / "engine/work/edit.zuckervid/artifacts/export_manifest.json")["performance"]
            metrics.update(segment_render_wall_sec=perf["wall_sec"], export_total_wall_sec=perf["total_wall_sec"],
                           export_phases_sec={k: v for k, v in perf["phases"].items() if type(v) in (int, float)},
                           segment_workers=perf["segment_workers"], stream_copy_count=perf["stream_copy_count"])
        except (OSError, ValueError, KeyError, TypeError, RuntimeError):
            metrics["engine_manifest_metrics"] = "NOT MEASURED"
        disk("before_cleanup", spec.workspace)
        return candidate

    def commit(client, *args, **kwargs):
        # Lifecycle has now recorded the verified candidate and intent.
        # Oracle reads that existing candidate before the single real commit.
        need(report["render_calls"] == 1 and not report.get("oracle"), "unexpected commit/replay")
        report["phase"] = "oracle"
        t = time.perf_counter()
        report["oracle"] = verify_candidate(media, saved["spec"], saved["candidate"])
        metrics["oracle_wall_sec"] = time.perf_counter() - t
        need(report["oracle"]["status"] == "PASS", "oracle")
        report["phase"] = "commit"
        t = time.perf_counter()
        try:
            return original_commit(client, *args, **kwargs)
        finally:
            metrics["commit_wall_sec"] = time.perf_counter() - t

    def reconcile(publication, *args, **kwargs):
        t = time.perf_counter()
        try:
            return original_reconcile(publication, *args, **kwargs)
        finally:
            metrics["publication_wall_sec"] = time.perf_counter() - t

    print("Ejecutando un único montaje sintético; no cierres la consola.", flush=True)
    disk("before_stage")
    report["phase"] = "run-once"
    monitor = Monitor(root)
    t = time.perf_counter()
    try:
        with monitor, patch.object(Registry, "stage", stage), patch.object(av.ZuckerEngineAdapter, "preflight_native", preflight), \
             patch.object(av.ZuckerEngineAdapter, "execute", execute), patch.object(LifecycleClient, "commit", commit), \
             patch.object(Publication, "reconcile", reconcile):
            need("Resultado local reconciliado." in invoke(ca, "run-once", "--renderer", renderer, "--engine", engine),
                 "run-once did not reconcile")
    finally:
        metrics["run_once_wall_sec"] = time.perf_counter() - t
        metrics["host_observations"] = monitor.summary()
        disk("final")
    report["phase"] = "verify"
    candidate = saved["candidate"]
    need(report["render_calls"] == 1 and report["oracle"]["status"] == "PASS", "missing render/oracle")
    status = pa.status(ref)
    need((status["ref"], status["request_id"], status["state"]) == (ref, request, "succeeded"), "Core terminal identity")
    final, = list(export.glob("*.mp4"))
    need(sha(final) == candidate.sha256 and final.stat().st_size == candidate.size_bytes, "final bytes")
    need(read(sa.reservations, ref["id"] + ".released") == {"reason": "published"} and
         not (sa.work.path / ref["id"]).exists(), "reservation/workspace")
    grant = pa.issue_receipt(ref, request)
    receipt = pa.read_receipt(ref, grant)
    intent = sa.publication(record["envelope"]["max_candidate_bytes"]).read_intent(ref["id"])
    need(verify_portable_receipt(intent, receipt), "receipt identity")
    with closing(sqlite3.connect(lab.config.sqlite_path)) as db:
        for query, count in (("SELECT count(*) FROM companion_deliveries WHERE receipt IS NOT NULL", 1),
                             ("SELECT count(*) FROM lifecycle_originals", 3),
                             ("SELECT count(*) FROM media_locations", 0),
                             ("SELECT count(*) FROM artifact_publications", 0)):
            need(db.execute(query).fetchone() == (count,), "Core metadata count")
    need(all(sha(p) == h for p, h in original_hashes.items()) and media.verify_inputs(bank) == media.h3_manifest,
         "originals changed")
    need(b_before == {p.relative_to(sb.root.path): sha(p) for p in sb.root.path.rglob("*") if p.is_file()},
         "other link state changed")
    # Fresh installed CLI, no second run-once or forced recovery.
    need(not invoke(ca, "discover") and not invoke(cb, "discover") and sha(final) == candidate.sha256,
         "persistent final/discovery")
    report.update(receipts=1, local_exports=1, reexecutions=0, originals_unchanged=True,
                  other_link_unchanged=True, reservation_released=True, media_publications=0,
                  output_sha256=candidate.sha256, output_bytes=candidate.size_bytes,
                  av_quality="PASS", playback="PENDING")
    print("MP4 sintético local: " + str(final), flush=True)
    report["phase"] = "human_playback"
    reply = input("Reproduce ese MP4. ¿Imagen, cortes y audio correctos? [s/N/no comprobado] ").strip().lower()
    report["playback"] = "PASS" if reply == "s" else "FAIL" if reply == "n" else "NOT MEASURED"
    return report["playback"] == "PASS"


def main():
    parser = argparse.ArgumentParser(description="H3.8 laboratorio humano; no instalación ni autoarranque")
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--approve", required=True)
    args = parser.parse_args()
    need(args.approve == APPROVAL, "explicit FER approval required")
    root = args.root.absolute()
    record, slot, launch, source, renderer, engine, pkg, pkg_args = admit(root, args.candidate)
    consent("Candidato verificado. ¿Preparar exclusivamente el laboratorio sintético local?")
    private_bytes(root / "experiment" / "first-run.marker", b"one authorized experiment; do not remove to retry")
    run = private_dir(root / "experiment" / uuid4().hex)
    private_dir(run / "home"); private_dir(run / "tmp")
    environment(root, run)
    os.chdir(run)
    report = {"scope": "FER Windows synthetic local only", "status": "STOP",
              "candidate_sha256": args.candidate, "manifest_sha256": record["manifest_sha256"],
              "recipe_commit": record["recipe_commit"], "core": CORE, "renderer": RENDERER, "engine": ENGINE,
              "windows_build": sys.getwindowsversion().build, "cpu_model": platform.processor(),
              "logical_cpus": os.cpu_count(), "render_calls": 0, "metrics": {}, "phase": "authority"}
    lab = None
    start = time.perf_counter()
    try:
        with ExitStack() as stack, patch.object(socket, "getfqdn", loopback_fqdn):
            lab = authority(run, stack, source)
            report["metrics"]["authority_start_wall_sec"] = time.perf_counter() - start
            ok = flow(root, run, launch, source, renderer, engine, lab, report)
        need(not lab.process.is_alive() and lab.process.exitcode == 0 and
             not lab.browser_thread.is_alive() and not lab.idp.thread.is_alive(), "fixture shutdown")
        report["teardown"] = "PASS"
        report["phase"] = "post_verify"
        need(pkg.verify_installed(pkg_args) == slot and sha(slot / "installed.json") == record["installed_seal_sha256"],
             "post-run slot integrity")
        import successor
        need(successor.tree_hash(successor.inventory(root / "runtime")) == RUNTIME_TREE and
             successor.tree_hash(successor.inventory(root / "git")) == record["git_tree_sha256"],
             "post-run runtime/Git tree")
        git = root / "git/cmd/git.exe"
        for directory, commit, tree in ((root / "checkouts/recipe", record["recipe_commit"], record["recipe_tree"]),
                                         (source, CORE, TREE), (renderer, RENDERER, RENDERER_TREE),
                                         (engine, ENGINE, ENGINE_TREE)):
            checkout(git, directory, commit, tree)
        report["slot_integrity"] = "PASS"
        report["runtime_git_av_and_pins_integrity"] = "PASS"
        report["status"] = "PASS" if ok else "PLAYBACK_PENDING_OR_FAIL"
        report["phase"] = "complete"
    except (Exception, KeyboardInterrupt, SystemExit) as exc:
        report["error_type"] = type(exc).__name__
        report["status"] = "STOP"
        # Preserve state, journal, candidate, DB and all synthetic bytes.
        # No retry, cancellation guess, workspace cleanup or release override.
        print("STOP: conservar laboratorio y estado; no repetir ejecución.", file=sys.stderr, flush=True)
    finally:
        if lab is not None:
            # Close process handle only after ExitStack has stopped its own server.
            if not lab.process.is_alive():
                lab.process.close()
        private_bytes(run / "report.json", json.dumps(report, sort_keys=True, indent=2).encode("utf-8"))
        print("H38_REPORT_JSON=" + json.dumps(report, sort_keys=True, ensure_ascii=True), flush=True)
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (Exception, KeyboardInterrupt) as exc:
        print("H38_ADMISSION_STOP=" + type(exc).__name__, file=sys.stderr, flush=True)
        raise SystemExit(1) from None
