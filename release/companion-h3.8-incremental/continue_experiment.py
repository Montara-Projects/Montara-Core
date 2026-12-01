"""One explicitly authorized continuation of the historical FER H3.8 STOP.

Never called automatically by installation. Historical functions are imported
only after selector verification, not historical main/admit/flow. Existing
synthetic inputs are read in place. A separate local fixture uses the same
state/lock and exactly one new short-layout assignment. No automatic retry.
"""
import argparse
from contextlib import ExitStack, closing, redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import runpy
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
from unittest.mock import patch
from uuid import uuid4

HERE = Path(__file__).resolve().parent
OLD_CANDIDATE = "2efb70c7368ebf6b5df29a4f3a85c7e11731b3fa8f5461d24927239bf3abb1a4"
OLD_RECIPE = "cc32dea54b5d284ee8286c435a5cf4c8fbeec4a9"
OLD_HARNESS_SHA1 = "aa5d6e9ffa4c6305f81082b9a4cb76df48acbeb8"
MARKER = "continuation-v1.json"
APPROVAL = "FER_APPROVED_H38_CONTINUATION"


def need(ok, message):
    if not ok:
        raise RuntimeError(message)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def git_blob(path):
    data = path.read_bytes()
    return hashlib.sha1(("blob "+str(len(data))+"\0").encode("ascii")+data).hexdigest()


def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()).hexdigest()


def historical_module(root):
    # Multiprocessing spawn imports the same module by name; keep its verified
    # recipe directory on sys.path, not the old Companion/Core source.
    folder = root / "checkouts/recipe/release/companion-h3.8"
    source = folder / "experiment.py"
    need(git_blob(source) == OLD_HARNESS_SHA1, "historical harness identity")
    sys.path.insert(0,str(folder))
    import experiment
    need(Path(experiment.__file__).resolve()==source and experiment.CORE=="8acd735d5699cdbfa1917437bb158bbec8bae2f5",
         "historical helper origin")
    return experiment


def recovery_module():
    path=HERE.parent/"companion-h3.8/recover_fixture.py"
    spec=importlib.util.spec_from_file_location("h38_recovery_readonly",path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def existing_fixture(renderer, bank):
    # Same donor and independent oracle, but DO NOT call media.generate or
    # own_new on the already admitted historical bank.
    source=renderer/"tools/core_v2_media_fixture.py"
    spec=importlib.util.spec_from_file_location("jm_fixture",source)
    media=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(media)
    media.h3_bank=bank
    media.h3_manifest=media.verify_inputs(bank)
    return media


def checked_history(root, row, file_info):
    history=row["history"]
    need(isinstance(history,dict) and 0<len(history)<=1040 and digest(history)==row["history_sha256"],
         "historical evidence inventory")
    old_run=row["old_run"]
    scope_ids=set(row["old_scope_ids"])
    for relative, expected in history.items():
        p=PurePosixPath(relative)
        parts=p.parts
        allowed=(relative in ("candidate.json","experiment/first-run.marker","state/fixture-retirement-v1.json")
                 or (len(parts)>=3 and parts[0]=="experiment" and parts[1]==old_run)
                 or (len(parts)>=3 and parts[0]=="state" and parts[1] in scope_ids))
        need(not p.is_absolute() and p.as_posix()==relative and ".." not in p.parts and
             chr(92) not in relative and ":" not in relative and allowed,
             "historical path denied")
        need(file_info(root.joinpath(*p.parts))==expected,"historical evidence changed")
    old_ref=row["old_ref"]["id"]
    old_scope="state/"+row["old_binding"]
    for relative in ("candidate.json","experiment/first-run.marker",
                     "state/fixture-retirement-v1.json",f"experiment/{old_run}/core/core.db",
                     f"experiment/{old_run}/recovery-prepared.json",f"experiment/{old_run}/recovery-complete.json",
                     f"experiment/{old_run}/originals/fixture-manifest.json",
                     f"{old_scope}/attempts/{old_ref}.fixture-retirement",
                     f"{old_scope}/attempts/{old_ref}.parked",f"{old_scope}/reservations/{old_ref}.released"):
        need(relative in history,"historical evidence missing")
    need(sum(v["bytes"] for v in history.values())<=256*1024**2,"historical evidence size")


def checked_handoff(root, record, row, file_info):
    need(row["schema"]==1 and row["old_candidate"]==OLD_CANDIDATE and row["old_recipe"]==OLD_RECIPE and
         row["new_candidate"]==record["archive_sha256"] and row["new_recipe"]==record["recipe_commit"] and
         row["recovery"]==record["recovery"] and row["new_candidate"]!=OLD_CANDIDATE and
         re.fullmatch(r"[a-f0-9]{32}",row["old_run"]) and re.fullmatch(r"[a-f0-9]{32}",row["new_run"]) and
         row["old_run"]!=row["new_run"],"handoff identity")
    ids=row["old_scope_ids"]
    need(len(ids)==2 and len(set(ids))==2 and all(re.fullmatch(r"[a-f0-9]{64}",v) for v in ids)
         and row["old_binding"] in ids,"historical scope identity")
    from client import validated_ref
    need(validated_ref(row["old_ref"])==row["old_ref"],"historical ref")
    fence=root/"state/fixture-retirement-v1.json"
    old_run=root/"experiment"/row["old_run"]
    expected={"fence_sha256":sha(fence),"plan_sha256":sha(old_run/"recovery-prepared.json"),
              "complete_sha256":sha(old_run/"recovery-complete.json")}
    need(expected==row["recovery"] and json.loads(fence.read_bytes())["ref"]==row["old_ref"],
         "historical retirement identity")
    path=root/"updates"/record["recipe_commit"]/"candidate.json"
    need(sha(path)==row["candidate_record_sha256"],"candidate record changed")
    checked_history(root,row,file_info)
    return row


def begin_continuation(root, record, file_info):
    """Claim the unique pre-admitted run, under the same installation lock."""
    from lifecycle import private,read,installation_lock
    from local import mkdir_at,sync_dir
    install=private(root/"state")
    experiment=private(root/"experiment")
    with installation_lock(install):
        row=checked_handoff(root,record,read(install,MARKER),file_info)
        need({p.name for p in install.path.iterdir()}==set(row["old_scope_ids"])|
             {"companion.lock","fixture-retirement-v1.json",MARKER},"unexpected state before continuation")
        need({p.name for p in experiment.path.iterdir()}=={"first-run.marker",row["old_run"]},
             "continuation already created or unexpected run")
        with experiment.open() as fd:
            mkdir_at(fd,row["new_run"])
            sync_dir(fd)
        run=private(experiment.path/row["new_run"]).path
    return row,run


def verify_history_after(root, record, row, file_info):
    from lifecycle import private,read,installation_lock
    install=private(root/"state")
    with installation_lock(install):
        need(read(install,MARKER)==row,"continuation marker changed")
        checked_handoff(root,record,row,file_info)


def original_handoff(root, record):
    """The original interpreter verifies and consumes the one-shot handoff.

    Do NOT hold installation_lock in this process while invoking the original.
    The child takes it across exact retirement verification and marker write.
    """
    from lifecycle import private
    import selector
    need(sys.stdin.isatty(),"interactive TTY required")
    helper=HERE.parent/"companion-h3.8/recover_fixture.py"
    old=root/"slots"/OLD_CANDIDATE/"venv/Scripts/python.exe"
    private(root/"state")
    # Selector already verified the full recipe and both slot identities.
    proc=subprocess.run([str(old),"-I","-B",str(helper),"admit-continuation",
                         "--root",str(root),"--candidate",OLD_CANDIDATE,
                         "--next-candidate",record["archive_sha256"],
                         "--next-recipe",record["recipe_commit"],"--approve",APPROVAL],
                        executable=str(old),cwd=root,env=selector.pkg.clean_env(),check=False)
    need(proc.returncode==0,"original continuation admission rejected")


def flow(root, run, launch, source, renderer, engine, lab, report, old, handoff):
    """Historical measured flow, with only continuation-specific changes."""
    from h3_av_oracle import verify_candidate
    from lifecycle import SHORT_LAYOUT, binding_id, installation_lock, private, staged_record, workspace_path
    need, pair, sha = old.need, old.pair, old.sha
    private_dir, consent, json_read = old.private_dir, old.consent, old.json_read
    bytes_in, Monitor = old.bytes_in, old.Monitor
    from client import LifecycleClient, ChannelRejected
    from lifecycle import State, read, budget_for
    from local import Registry, Publication, verify_portable_receipt
    from montara_core.adapters import zucker_engine as av
    base = root / "state"
    metrics = report["metrics"]
    report["phase"] = "pair"
    start = time.perf_counter()
    ca, a = pair(lab, run, lab.a, lab.project_a, lab.cookie_a, lab.context_a, "a")
    cb, b = pair(lab, run, lab.b, lab.project_b, lab.cookie_b, lab.context_b, "b")
    need(all(a[k] != b[k] for k in ("owner", "project", "device")), "independent links")
    need(binding_id(a) not in handoff["old_scope_ids"] and binding_id(b) not in handoff["old_scope_ids"],
         "new link overlaps historical state")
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
                    "--ca", str(lab.ca), "--host", "127.0.0.1", "--port", str(lab.channel_port),
                    "--short-workspace", *map(str, args)]
        try:
            with redirect_stdout(io.StringIO()) as capture:
                runpy.run_path(str(launch), run_name="__main__")
            return capture.getvalue().strip()
        finally:
            sys.argv = saved_argv
            sys.path[:] = saved_path

    need(not invoke(ca, "discover") and not invoke(cb, "discover"), "unexpected initial work")
    sa, sb = State(base, a, workspace_layout=SHORT_LAYOUT), State(base, b, workspace_layout=SHORT_LAYOUT)
    need(sa.root.path != sb.root.path and sa.install.path == sb.install.path, "link state layout")
    b_before = {p.relative_to(sb.root.path): sha(p) for p in sb.root.path.rglob("*") if p.is_file()}
    report["links"] = 2
    report["phase"] = "fixture"
    bank = root / "experiment" / handoff["old_run"] / "originals"
    start = time.perf_counter()
    media = existing_fixture(renderer, bank)
    metrics["fixture_verification_wall_sec"] = time.perf_counter() - start
    metrics["fixture_generation_wall_sec"] = 0
    report["historical_originals_reused"] = True
    export = private_dir(run / "export")
    originals = [(bank / "camera-a.mp4", "video"), (bank / "camera-b.mp4", "video"),
                 (bank / "master.wav", "audio")]
    original_hashes = {p: sha(p) for p, _ in originals}
    metrics["input_bytes"] = sum(p.stat().st_size for p, _ in originals)
    ids = []
    report["phase"] = "selection"
    # Exact sources and destination shown together; one real TTY consent.
    # Use the same trusted local State APIs as the CLI, no input mocking,
    # no copying old selection IDs, no registration outside the channel.
    print("Originales sintéticos ya conservados (sólo lectura):", flush=True)
    for path, _ in originals:
        print("  " + str(path), flush=True)
    print("Destino nuevo y vacío: " + str(export), flush=True)
    consent("¿Autorizar estos tres originales, ese destino local y un único montaje de 6 segundos?")
    selections = []
    with installation_lock(sa.install):
        for p, kind in originals:
            selection = str(uuid4())
            row = sa.selection(selection, p, kind, consent=True)
            need(row["sha256"] == original_hashes[p], "selection bytes changed")
            selections.append((selection, p))
        sa.destination(export, consent=True)
    for selection, p in selections:
        t = time.perf_counter()
        row = json.loads(invoke(ca, "register", selection))
        metrics["register_wall_sec"] = metrics.get("register_wall_sec", 0) + time.perf_counter() - t
        need(row["sha256"] == original_hashes[p], "registration digest")
        ids.append(row["representation_id"])
    report["phase"] = "assignment"
    recipe = lab.browser_post("save-recipe", {"project_id": lab.project_a, "expected_revision": None,
        "master": ids[2], "shots": [{"representation_id": ids[0], "start_ms": 0, "end_ms": 2000},
        {"representation_id": ids[1], "start_ms": 2000, "end_ms": 4000},
        {"representation_id": ids[0], "start_ms": 4000, "end_ms": 6000}], "consent": True})
    request = "h38-cont-" + uuid4().hex
    job = lab.browser_post("create-job", {"project_id": lab.project_a, "key": request,
                                         "recipe_id": recipe["id"], "consent": True})
    ref = lab.browser_post("claim", {"job_id": job["id"], "consent": True})
    need(ref["id"] != handoff["old_ref"]["id"] and ref["job_id"] != handoff["old_ref"]["job_id"],
         "historical attempt must not be re-used")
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
    expected_workspace = base / "w" / ref["id"]

    def disk(key, workspace=None):
        try:
            metrics[key] = {"free_bytes": shutil.disk_usage(root).free,
                            "workspace_logical_bytes": bytes_in(workspace) if workspace else None}
        except OSError:
            metrics[key] = "NOT MEASURED"

    def stage(registry, *args, **kwargs):
        spec, values = original_stage(registry, *args, **kwargs)
        need(spec.workspace == expected_workspace and workspace_path(sa, ref["id"]) == expected_workspace,
             "staging outside admitted short workspace")
        marker, parent = staged_record(sa, ref["id"])
        need(marker["layout"] == SHORT_LAYOUT and marker["ref"] == ref and parent.path == base / "w",
             "short journal identity")
        report["short_workspace"] = "PASS"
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
        need(report["render_calls"] == 0 and callable(stop_requested) and spec.workspace == expected_workspace
             and workspace_path(sa, ref["id"]) == expected_workspace, "second render or invalid workspace/Watch")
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
         not expected_workspace.exists() and not (sa.work.path / ref["id"]).exists() and
         workspace_path(sa, ref["id"], allow_cleaned=True) == expected_workspace,
         "reservation/workspace")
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
    parser=argparse.ArgumentParser(description="Única continuación experimental H3.8; no instalación automática")
    parser.add_argument("--root",required=True,type=Path)
    parser.add_argument("--candidate",required=True)
    parser.add_argument("--approve",required=True)
    args=parser.parse_args()
    need(args.approve==APPROVAL and sys.stdin.isatty(),"explicit continuation authority required")
    need(sys.platform=="win32" and sys.flags.isolated and sys.flags.dont_write_bytecode,
         "isolated Windows successor required")
    root=args.root.absolute()
    sys.path.insert(0,str(HERE))
    import selector
    record,slot,launch,source,renderer,engine,pkg,pkg_args=selector.admit(root,args.candidate)
    need(record["layout"]=="short-v1" and record["archive_sha256"]==args.candidate,"successor layout/candidate")
    old=historical_module(root)
    recovery=recovery_module()
    need(record["old_candidate_sha256"]==OLD_CANDIDATE,"wrong historical candidate")
    original_handoff(root,record)
    row,run=begin_continuation(root,record,recovery.file_info)
    report={"scope":"FER Windows synthetic continuation only","status":"STOP","phase":"setup",
            "candidate_sha256":args.candidate,"manifest_sha256":record["manifest_sha256"],
            "recipe_commit":record["recipe_commit"],"core":record["core_commit"],
            "renderer":record["renderer_commit"],"engine":record["engine_commit"],
            "windows_build":sys.getwindowsversion().build,"cpu_model":platform.processor(),
            "logical_cpus":os.cpu_count(),"render_calls":0,"metrics":{},
            "historical_retirement_verified":True}
    lab=None
    start=time.perf_counter()
    try:
        old.private_dir(run/"home")
        old.private_dir(run/"tmp")
        old.environment(root,run)
        os.chdir(run)
        report["phase"]="authority"
        with ExitStack() as stack, patch.object(socket,"getfqdn",old.loopback_fqdn):
            lab=old.authority(run,stack,source)
            report["metrics"]["authority_start_wall_sec"]=time.perf_counter()-start
            ok=flow(root,run,launch,source,renderer,engine,lab,report,old,row)
        need(not lab.process.is_alive() and lab.process.exitcode==0 and
             not lab.browser_thread.is_alive() and not lab.idp.thread.is_alive(),"fixture shutdown")
        report["teardown"]="PASS"
        report["phase"]="post_verify"
        selector.verify_installed_candidate(root,args.candidate)
        verify_history_after(root,record,row,recovery.file_info)
        report["historical_evidence_unchanged"]=True
        report["slot_integrity"]="PASS"
        report["runtime_git_av_and_pins_integrity"]="PASS"
        report["status"]="PASS" if ok else "PLAYBACK_PENDING_OR_FAIL"
        report["phase"]="complete"
    except (Exception,KeyboardInterrupt,SystemExit) as exc:
        report["error_type"]=type(exc).__name__
        report["status"]="STOP"
        print("STOP: conservar ambos ensayos y el marcador; no relanzar.",file=sys.stderr,flush=True)
    finally:
        if lab is not None and not lab.process.is_alive():
            lab.process.close()
        if not report.get("historical_evidence_unchanged"):
            # Even on STOP, check the preserved evidence without trying to
            # recover/cancel/release the new attempt or repeating the render.
            try:
                verify_history_after(root,record,row,recovery.file_info)
            except Exception:
                report["historical_evidence_unchanged"]=False
            else:
                report["historical_evidence_unchanged"]=True
        # If any prior operation failed the immutable handoff still blocks
        # automatic restart. Preserve the actual new state and evidence.
        old.private_bytes(run/"report.json",json.dumps(report,sort_keys=True,indent=2).encode("utf-8"))
        print("H38_CONTINUATION_REPORT_JSON="+json.dumps(report,sort_keys=True,ensure_ascii=True),flush=True)
    return 0 if report["status"]=="PASS" else 1


if __name__=="__main__":
    try:
        raise SystemExit(main())
    except (Exception,KeyboardInterrupt) as exc:
        print("H38_CONTINUATION_STOP="+type(exc).__name__+"; CONSERVE_STATE; NO_RETRY",file=sys.stderr,flush=True)
        raise SystemExit(1) from None
