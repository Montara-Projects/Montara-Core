"""One H3.3 AV gate over the actual Core mTLS server in another process.

Only an isolated synthetic fixture. Operator provisioning is out of band.
No DB access by client code, no media in HTTP, no persisted execution token.
"""
from dataclasses import asdict
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import select
import threading
import queue
from unittest.mock import patch
import sqlite3
import subprocess
import sys
import time
from uuid import uuid4

from client import (ChannelClient, ChannelError, ResponseLost, ALL_CAPS,
                    EXPORT_CAPS, READ_CAPS)
# Reuse H3.2 directly, not a duplicate renderer or local publication.
from local import Registry, Publication, require, validate_envelope, verify_portable_receipt
from montara_core.domain.companion import envelope_digest
from montara_core.domain.execution import canonical_json, Shot


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def setup_private(path):
    if os.name == "nt":
        from native_fs import make_private
        make_private(path)
    else:
        path.mkdir(mode=0o700)


def config(root):
    from montara_core.bootstrap.config import Config
    return Config(sqlite_path=root/"core.db", media_root=root/"catalog",
                  workspace_root=root/"work", artifact_root=root/"artifacts")


def core_open(root):
    from montara_core.bootstrap.core import build_core
    return build_core(config(root),enable_companion=True,enable_channel=True)


def client_for(root, port, scope, credential="active", ca=None, host="127.0.0.1"):
    directory=root/credential
    return ChannelClient(host,port,ca or root/"ca.pem",directory/"device.crt",
                         directory/"device.key",scope)


def read_settings(root):
    return json.loads((root/"settings.json").read_text())


def scope_for(settings):
    return {**settings["scope"],"job":settings["ref"]["job_id"],
            "task":settings["ref"]["task_id"],"attempt":settings["ref"]["id"],
            "generation":settings["ref"]["generation"],"operation":"export"}


def existing_fixture(jm, originals):
    # Same JM fixture/oracle, no regeneration or additional montage.
    loader=importlib.util.spec_from_file_location("jm_fixture",jm/"tools/core_v2_media_fixture.py")
    media=importlib.util.module_from_spec(loader)
    loader.loader.exec_module(media)
    media.h3_bank=originals
    media.h3_manifest=media.verify_inputs(originals)
    return media


def execute_local(root,port,jm,engine):
    from h3_av_oracle import execute_measured, verify_candidate
    from montara_core.adapters.zucker_engine import ZuckerEngineAdapter
    settings=read_settings(root)
    scope=scope_for(settings)
    adapter=ZuckerEngineAdapter(jm,engine)
    native = adapter.preflight_native() if sys.platform in {"win32","darwin"} else None
    client=client_for(root,port,settings["scope"])
    client.hello(EXPORT_CAPS)
    ref,request_id=settings["ref"],settings["request_id"]
    grant,issued=client.issue_execution(ref,request_id)
    fp=envelope_digest(issued)
    envelope=client.authorize_execution(ref,grant,fp)
    require(envelope==issued,"authorized envelope changed")
    validate_envelope(envelope,fp,scope,request_id)
    registry=Registry()
    originals=root/"originals"
    media=existing_fixture(jm,originals)
    context=(scope["environment"],scope["owner"],scope["project"],scope["device"])
    start=time.monotonic()
    for source in envelope["sources"]:
        # Explicit local picker map provisioned by the operator, not remote path.
        registry.register(context,source,originals,settings["files"][source["representation_id"]])
    registration=time.monotonic()-start
    spec,staging=registry.stage(context,envelope["sources"],envelope["snapshot"],
                                envelope["snapshot_sha256"],scope,root/"work")
    require(client.authorize_execution(ref,grant,fp)==envelope,"authorization changed")
    print("H3_3_RENDER_START=1",file=sys.stderr,flush=True)
    candidate,metrics=execute_measured(adapter,spec)
    print("H3_3_RENDER_FINISHED=1",file=sys.stderr,flush=True)
    oracle=verify_candidate(media,spec,candidate)
    manifest=json.loads((spec.workspace/"engine/candidate-manifest.json").read_text())
    if os.name == "nt":
        # Newly created engine outputs in the private attempt inherit the DACL.
        from native_fs import own_new
        own_new(spec.workspace/"engine")
        own_new(candidate.path)
    require(candidate.size_bytes<=envelope["max_candidate_bytes"],"candidate limit")
    pub=Publication(root/"exports")
    location=str(uuid4())
    pub.prepare(scope=scope,envelope_sha256=fp,request_id=request_id,manifest=manifest,
                workspace=spec.workspace,location_id=location)
    require(not list((root/"exports").glob("*.mp4")),"publication before commit")
    start=time.monotonic()
    try:
        client.commit(ref,grant,fp,manifest,location,discard_response=True)
    except ResponseLost:
        pass
    else:
        raise AssertionError("lost response was not simulated")
    require(not list((root/"exports").glob("*.mp4")),"publication before receipt")
    require(media.verify_inputs(originals)==media.h3_manifest,"originals changed")
    return {"render_calls":1,"oracle":oracle,"traffic":client.traffic,
            "registration_wall_sec":registration,**staging,"engine":metrics,
            "commit_headers_wall_sec":time.monotonic()-start,"native_preflight":native}


def recover_local(root,port,credential="rotated"):
    settings=read_settings(root)
    scope=scope_for(settings)
    ref,request_id=settings["ref"],settings["request_id"]
    pub=Publication(root/"exports")
    intent=pub.read_intent(scope["attempt"])
    require(intent["scope"]==scope and intent["request_id"]==request_id,"intent scope")
    client=client_for(root,port,settings["scope"],credential)
    client.hello(READ_CAPS)
    grant=client.issue_receipt(ref,request_id)
    receipt=client.read_receipt(ref,grant)
    require(verify_portable_receipt(intent,receipt),"receipt mismatch")
    workspace=root/"work"/scope["attempt"]
    final=pub.reconcile(attempt=scope["attempt"],workspace=workspace,
                       receipt=receipt,verify_receipt=verify_portable_receipt)
    require(digest(final)==receipt["sha256"],"recovered bytes mismatch")
    return {"render_calls":0,"receipt_sha256":hashlib.sha256(canonical_json(receipt).encode()).hexdigest(),
            "output_sha256":digest(final),"traffic":client.traffic}


def expect_denied(fn):
    try:
        fn()
    except ChannelError:
        return
    raise AssertionError("unauthorized operation accepted")


def command(*args):
    # Fresh interpreter, only test modules inserted; installed Core package.
    here=Path(__file__).resolve().parent
    old=here.parent/"companion_h3_2"
    tests=here.parents[1]/"tests"
    return [sys.executable,"-I","-c",
            "import runpy,sys; sys.path[:0]=sys.argv[1:4]; del sys.argv[1:4]; runpy.run_path(sys.argv.pop(1),run_name='__main__')",
            str(here),str(old),str(tests),str(Path(__file__).resolve()),*map(str,args)]


def child(*args):
    result=subprocess.run(command(*args),capture_output=True,text=True,timeout=240)
    # Only fixed markers, no raw subprocess output or tokens.
    for line in result.stderr.splitlines():
        if line in {"H3_3_RENDER_START=1","H3_3_RENDER_FINISHED=1"}:
            print(line,flush=True)
    if result.returncode:
        # Last exception type/line is enough to locate failed stage without paths.
        last=result.stderr.splitlines()[-1:] or ["child failed"]
        safe=last[0].split(":",1)[0]
        print("CHILD_FAILURE="+safe[:120],flush=True)
        raise RuntimeError("isolated child failed")
    return json.loads(result.stdout)


def ready_file(root,value):
    # Only a disposable private QA directory. Atomic marker, no secret.
    temporary=root/"server-ready.tmp"
    temporary.write_text(value,encoding="ascii")
    temporary.replace(root/"server-ready")


def serve(root, *, file_ready=False):
    if file_ready:
        ready_file(root,"core_open")
    phase="core_open"
    try:
        from montara_core.bootstrap.channel import create_channel_server
        core=core_open(root)
        phase="tls_bind"
        if file_ready:
            ready_file(root,phase)
        if file_ready:
            # HTTPServer.server_bind asks getfqdn solely for its display name.
            # The isolated fixture already binds an exact numeric loopback IP;
            # no external resolver needed. Do NOT change TLS peer/Host checks.
            observed=[]
            def fixture_fqdn(address=""):
                require(address=="127.0.0.1","unexpected reverse lookup")
                observed.append(address)
                ready_file(root,"loopback_name")
                return address
            with patch("socket.getfqdn",side_effect=fixture_fqdn):
                server=create_channel_server(core,root/"server/device.crt",root/"server/device.key",
                                             root/"ca.pem")
            require(observed==["127.0.0.1"],"loopback name not observed")
        else:
            server=create_channel_server(core,root/"server/device.crt",root/"server/device.key",
                                         root/"ca.pem")
    except Exception as exc:
        message="SERVER_START_FAILURE="+phase+":"+type(exc).__name__
        if file_ready:
            ready_file(root,message)
        else:
            print(message,flush=True)
        return
    if file_ready:
        ready_file(root,str(server.server_port))
    else:
        print(server.server_port,flush=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()


def start_server_mac(root):
    # macOS runner: both select and reader-thread pipe readiness timed out.
    # Bypass pipe transport entirely and record bounded startup phases.
    here=Path(__file__).resolve().parent
    marker=root/"server-ready"
    require(not marker.exists(),"stale readiness marker")
    launch=[sys.executable,"-I","-u","-c",
            "import pathlib,sys; root=pathlib.Path(sys.argv[1]); (root/'server-ready').write_text('interpreter',encoding='ascii'); sys.path[:0]=sys.argv[2:4]; import gate; gate.serve(root,file_ready=True)",
            str(root),str(here),str(here.parent/"companion_h3_2")]
    server=subprocess.Popen(launch,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                            start_new_session=True)
    try:
        deadline=time.monotonic()+35
        phase="not_started"
        while time.monotonic()<deadline:
            if marker.exists():
                value=marker.read_text(encoding="ascii").strip()
                if value.isdecimal():
                    port=int(value)
                    require(0<port<65536 and server.poll() is None,"invalid server readiness")
                    return server,port
                if re.fullmatch(r"SERVER_START_FAILURE=(core_open|tls_bind):[A-Za-z_][A-Za-z0-9_]*",value):
                    raise RuntimeError(value)
                if value in {"interpreter","core_open","tls_bind","loopback_name"}:
                    phase=value
            if server.poll() is not None:
                raise RuntimeError("server exited before readiness: "+phase)
            time.sleep(.05)
        raise RuntimeError("server startup timeout: "+phase)
    except BaseException:
        stop(server)
        raise


def start_server(root):
    if sys.platform=="darwin":
        return start_server_mac(root)
    server=subprocess.Popen(command("--serve",root),stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL,text=True)
    try:
        # Anonymous process pipes are not selectable on every platform.
        # Bounded reader thread, explicit readiness, sanitized startup diagnosis.
        ready=queue.Queue(maxsize=1)
        reader=threading.Thread(target=lambda:ready.put(server.stdout.readline()),daemon=True)
        reader.start()
        try:
            line=ready.get(timeout=35).strip()
        except queue.Empty:
            raise RuntimeError("server startup timeout") from None
        if re.fullmatch(r"SERVER_START_FAILURE=(core_open|tls_bind):[A-Za-z_][A-Za-z0-9_]*",line):
            raise RuntimeError(line)
        require(line.isdecimal(),"server exited before readiness")
        port=int(line)
        require(0<port<65536,"invalid server port")
        return server,port
    except BaseException:
        stop(server)
        raise


def stop(proc):
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def capture_start(root,port):
    # Observe actual encrypted TCP packets restricted to the lab port.
    # No pcap/payload, only tcpdump summary lines, never uploaded.
    out=(root/"tcp-summary.txt").open("w")
    proc=subprocess.Popen(["sudo","-n","tcpdump","-i","lo","-nn","-q","-l",
                            "-s","96","tcp","port",str(port)],
                           stdout=out,stderr=subprocess.PIPE,text=True)
    try:
        deadline=time.monotonic()+10
        startup=b""
        while b"listening on" not in startup:
            remaining=deadline-time.monotonic()
            require(remaining>0 and bool(select.select([proc.stderr],[],[],remaining)[0]),
                    "capture startup timeout")
            chunk=os.read(proc.stderr.fileno(),4096)
            require(bool(chunk),"capture unavailable")
            startup+=chunk
            require(len(startup)<16384,"capture startup output limit")
        return proc,out
    except BaseException:
        stop(proc)
        out.close()
        raise


def capture_stop(root,proc,out):
    stop(proc)
    out.close()
    # tcpdump -q output includes 'tcp N' for payload bytes (may include
    # retransmissions and TLS framing); not a content classifier.
    lengths=[int(x) for x in re.findall(r"\btcp (\d+)\s*$",
             (root/"tcp-summary.txt").read_text(),re.M)]
    require(len(lengths)>0 and sum(lengths)>0,"no observed TLS traffic")
    return {"packets":len(lengths),"tcp_payload_bytes":sum(lengths),
            "scope":"loopback port filtered, encrypted TCP payload incl TLS overhead/retransmission"}


def main(jm,engine,root):
    from test_companion_channel import make_ca,make_cert
    from h3_av_oracle import load_fixture
    from montara_core.domain.jobs import JobState
    from montara_core.adapters.local_media import LocalMedia
    from local import Root, regular, hash_stream
    setup_private(root)
    core_root,local_root,operator=root/"core",root/"companion",root/"operator"
    for folder in (core_root,local_root,operator):
        setup_private(folder)
    for folder in (core_root/"catalog",core_root/"work",core_root/"artifacts",
                   core_root/"server",local_root/"work",local_root/"exports"):
        setup_private(folder)
    ca=make_ca(operator,"lab-ca")
    foreign=make_ca(operator,"foreign-ca")
    # Test PKI helpers from Archi. Private key files remain in their own roots.
    make_cert(core_root/"server","device",ca,server=True)
    if os.name == "nt":
        from native_fs import own_new
        own_new(core_root/"server/device.key")
    creds={}
    for label,signer in (("active",ca),("rotated",ca),("other",ca),("unregistered",ca),
                         ("foreign",foreign),("expired",ca)):
        folder=local_root/label
        setup_private(folder)
        creds[label]=make_cert(folder,"device",signer,expired=(label=="expired"))
        if os.name == "nt":
            own_new(folder/"device.key")
    for folder in (core_root,local_root):
        (folder/"ca.pem").write_bytes(ca[2].read_bytes())
    (local_root/"foreign-ca.pem").write_bytes(foreign[2].read_bytes())
    core=core_open(core_root)
    owner,other=(core.projects.provision_account().id for _ in range(2))
    project=core.projects.create_project(owner,"H3.3 synthetic").id
    other_project=core.projects.create_project(other,"foreign").id
    bank=core_root/"catalog"/project
    media=load_fixture(jm,bank)
    if os.name == "nt":
        own_new(bank)
        for path in bank.iterdir():
            own_new(path)
    files={}
    reps={}
    for filename,kind in (("camera-a.mp4","video"),("camera-b.mp4","video"),("master.wav","audio")):
        if os.name == "nt":
            # Offline QA provisioning only. Reuse Core registration/authority;
            # its H2 LocalMedia implementation is POSIX-only. Replace only the
            # read primitive for this exact local fixture; no patch in server.
            def fixture_read(self, project_id, locator, destination=None):
                require(project_id==project and locator==filename and destination is None,
                        "unexpected fixture read")
                with Root(bank).open() as fd, regular(fd,locator) as stream:
                    return hash_stream(stream,limit=32*1024*1024)
            with patch.object(LocalMedia,"read",fixture_read):
                _,rep,_=core.media.register_original(owner,project,kind,filename)
        else:
            _,rep,_=core.media.register_original(owner,project,kind,filename)
        reps[filename]=rep.id
        files[rep.id]=filename
    a,b,m=(reps[n] for n in ("camera-a.mp4","camera-b.mp4","master.wav"))
    recipe=core.media.save_recipe(owner,project,None,m,
                                  (Shot(a,0,2000),Shot(b,2000,4000),Shot(a,4000,6000)))
    def scope(actor,proj):
        return {"owner":actor,"project":proj,"device":str(uuid4()),
                "origin":"https://h3.invalid","environment":"isolated"}
    primary,foreign_scope=scope(owner,project),scope(other,other_project)
    expires=int(time.time())+3600
    for current,label in ((primary,"active"),(foreign_scope,"other")):
        core.channel.enroll(current["owner"],current["project"],current["device"],
                            current["origin"],current["environment"],creds[label][2],expires,consent=True)
    def assign(key):
        job=core.companion.create_job(owner,project,key,recipe.id)
        require(core.jobs.claim() is None,"H2 claimed local job")
        ref=core.companion.claim(owner,job.id)
        require(ref is not None,"local attempt unavailable")
        request_id="delivery-"+str(uuid4())
        core.channel.assign(owner,ref,primary["device"],request_id)
        return job,ref,request_id
    # Core permits one running export; first cancel the negative attempt.
    cancelled,cancel_ref,cancel_req=assign("h3-3-cancel")
    bank.rename(local_root/"originals")
    media.h3_bank=local_root/"originals"
    require(media.verify_inputs(media.h3_bank)==media.h3_manifest,"fixture changed")
    server,port=start_server(core_root)
    capture=None
    observed={"status":"NOT RUN","scope":"native HTTP body observations only; no packet capture"}
    try:
        if sys.platform.startswith("linux"):
            capture=capture_start(operator,port)
        active=client_for(local_root,port,primary)
        alien=client_for(local_root,port,foreign_scope,"other")
        active.hello(ALL_CAPS+("future.v2",),protocol_max=2)
        alien.hello()
        for label in ("unregistered","foreign","expired"):
            expect_denied(lambda label=label:client_for(local_root,port,primary,label).hello())
        expect_denied(lambda:client_for(local_root,port,primary,ca=local_root/"foreign-ca.pem").hello())
        expect_denied(lambda:client_for(local_root,port,primary,host="localhost").hello())
        expect_denied(lambda:client_for(local_root,port,foreign_scope).hello())
        nonce=str(uuid4())
        hello={"protocol_min":1,"protocol_max":1,"capabilities":list(ALL_CAPS)}
        active._exchange("hello",hello,nonce=nonce)
        expect_denied(lambda:active._exchange("hello",hello,nonce=nonce))
        expect_denied(lambda:active._exchange("hello",{**hello,"actor":owner}))
        cgrant,cenv=active.issue_execution(cancel_ref,cancel_req)
        core.jobs.cancel(owner,cancelled.id,cancel_ref.generation,cancel_ref.id)
        expect_denied(lambda:active.authorize_execution(cancel_ref,cgrant,envelope_digest(cenv)))
        late={"schema":2,"job_id":cancel_ref.job_id,"task_id":cancel_ref.task_id,
              "attempt_id":cancel_ref.id,"generation":cancel_ref.generation,
              "recipe_revision_id":cenv["snapshot"]["recipe_revision_id"],
              "snapshot_sha256":cenv["snapshot_sha256"],"stage_semantics":cenv["snapshot"]["stage_semantics"],
              "candidate":{"sha256":hashlib.sha256(b"fake").hexdigest(),"size_bytes":4,
                           "engine_version":cenv["snapshot"]["stage_semantics"]["engine_version"],
                           "engine_revision":cenv["snapshot"]["stage_semantics"]["engine_revision"]}}
        expect_denied(lambda:active.commit(cancel_ref,cgrant,envelope_digest(cenv),late,str(uuid4())))
        job,ref,request_id=assign("h3-3-real")
        settings={"scope":primary,"ref":asdict(ref),"request_id":request_id,"files":files}
        path=local_root/"settings.json"
        path.write_text(canonical_json(settings))
        path.chmod(0o600)
        expect_denied(lambda:alien.issue_execution(ref,request_id))
        grant,env=active.issue_execution(ref,request_id)
        fp=envelope_digest(env)
        expect_denied(lambda:alien.authorize_execution(ref,grant,fp))
        expect_denied(lambda:active.issue_receipt(ref,request_id))
        # Expire this actual network-issued grant in the disposable fixture DB
        # (operator fault injection, no client clock claim or live database).
        with sqlite3.connect(core_root/"core.db") as db:
            changed=db.execute("UPDATE companion_grants SET expires=? WHERE token_sha256=?",
                               (int(time.time())-1,hashlib.sha256(grant.encode()).hexdigest())).rowcount
            require(changed==1,"expiry injection failed")
        expect_denied(lambda:active.authorize_execution(ref,grant,fp))
        print("H3_3_NETWORK_NEGATIVES=PASS",flush=True)
        # Only after all negatives: a fresh client process, one actual AV render.
        executed=child("--execute",local_root,port,jm,engine)
        require(core.jobs.get_job(owner,job.id).state==JobState.SUCCEEDED,"commit absent")
        core.channel.rotate(owner,primary["device"],creds["rotated"][2],expires,consent=True)
        expect_denied(lambda:active.hello())
        rotated=client_for(local_root,port,primary,"rotated")
        rotated.hello(EXPORT_CAPS)
        expect_denied(lambda:rotated.issue_execution(ref,request_id))
        expect_denied(lambda:alien.issue_receipt(ref,request_id))
        start=time.monotonic()
        recovered=child("--recover",local_root,port)
        reconcile=time.monotonic()-start
        intent=Publication(local_root/"exports").read_intent(ref.id)
        final=local_root/"exports"/intent["filename"]
        require(final.is_file() and digest(final)==executed["oracle"]["sha256"],"local final mismatch")
        (local_root/"work"/ref.id/"engine/candidate.mp4").unlink()
        replay=child("--recover",local_root,port)
        require(replay["receipt_sha256"]==recovered["receipt_sha256"]
                and replay["output_sha256"]==recovered["output_sha256"],"receipt replay mismatch")
        # Confirmed missing/altered result must fail closed with valid receipt.
        if sys.platform in {"win32","darwin"}:
            valid=final.read_bytes()
            final.write_bytes(b"altered")
            try:
                try:
                    recover_local(local_root,port)
                except Exception as exc:
                    from local import LocalError
                    require(isinstance(exc,LocalError),"wrong altered result rejection")
                else:
                    raise AssertionError("altered output accepted")
            finally:
                final.write_bytes(valid)
            held=final.with_suffix(".held")
            final.rename(held)
            try:
                try:
                    recover_local(local_root,port)
                except Exception as exc:
                    from local import LocalError
                    require(isinstance(exc,LocalError),"wrong missing result rejection")
                else:
                    raise AssertionError("missing output accepted")
            finally:
                held.rename(final)
            require(digest(final)==executed["oracle"]["sha256"],"restored output mismatch")
        rotated.hello(READ_CAPS)
        read_grant=rotated.issue_receipt(ref,request_id)
        expect_denied(lambda:alien.read_receipt(ref,read_grant))
        core.channel.revoke(owner,primary["device"])
        expect_denied(lambda:rotated.read_receipt(ref,read_grant))
        require(media.verify_inputs(media.h3_bank)==media.h3_manifest,"originals changed")
        require(all(not list((core_root/n).iterdir()) for n in ("catalog","work","artifacts")),
                "media in Core roots")
        with sqlite3.connect(core_root/"core.db") as db:
            require(db.execute("SELECT count(*) FROM companion_deliveries WHERE receipt IS NOT NULL").fetchone()==(1,),
                    "duplicate result")
            require(db.execute("SELECT count(*) FROM artifact_publications").fetchone()==(0,),
                    "H2 publication used")
        traffic={k:sum(x[k] for x in (active.traffic,alien.traffic,rotated.traffic,
                 executed["traffic"],recovered["traffic"],replay["traffic"]))
                 for k in executed["traffic"]}
        require(all(traffic[k]==0 for k in ("original_tx","candidate_tx","proxy_tx","preview_tx")),
                "unexpected media transfer")
        report={"status":"PASS","scope":"isolated loopback mTLS; distinct processes, same lab principal",
                "network_negatives":"PASS","render_calls":1,"restart_render_calls":0,
                "oracle":executed["oracle"],"originals_unchanged":True,"core_media_roots_empty":True,
                "lost_response_recovered":True,"rotated_credential_recovery":True,
                "replay_after_private_candidate_removed":True,"local_publication":"PASS",
                "actual_http_body_bytes_selected_clients":traffic,
                "traffic_scope":"actual sent/read successful TLS HTTP bodies, not headers; error/unread bodies excluded; packet capture separate",
                "registration_wall_sec":executed["registration_wall_sec"],
                "stage_sec":executed["stage_sec"],"staged_bytes":executed["staged_bytes"],
                "engine":executed["engine"],"commit_headers_wall_sec":executed["commit_headers_wall_sec"],
                "reconcile_process_wall_sec":reconcile,"native_platform":sys.platform if executed["native_preflight"] is not None else "NOT RUN",
                "native_preflight":executed["native_preflight"],
                "native_altered_missing":"PASS" if executed["native_preflight"] is not None else "NOT RUN",
                "wan":"NOT RUN","physical_stop":"NOT RUN"}
    finally:
        try:
            if capture is not None:
                observed=capture_stop(operator,*capture)
        finally:
            stop(server)
    report["observed_tcp"]=observed
    (root/"quality-report.json").write_text(json.dumps(report,indent=2))
    print(json.dumps(report),flush=True)


if __name__=="__main__":
    if sys.argv[1]=="--serve":
        serve(Path(sys.argv[2]))
    elif sys.argv[1]=="--execute":
        print(json.dumps(execute_local(Path(sys.argv[2]),int(sys.argv[3]),
                                       Path(sys.argv[4]),Path(sys.argv[5]))))
    elif sys.argv[1]=="--recover":
        print(json.dumps(recover_local(Path(sys.argv[2]),int(sys.argv[3]))))
    else:
        main(*(Path(x).resolve() for x in sys.argv[1:]))
