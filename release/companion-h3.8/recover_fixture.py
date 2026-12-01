"""One-off recovery of the original FER H3.8 synthetic STOP.

Not a product command, not a generic DB administrator. No listeners, IdP,
render, SQL mutation, deletion, or restart. Invoke only after later explicit
approval and verified recipe delivery using the ORIGINAL sealed slot.
"""
import argparse
from contextlib import closing
import ctypes
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
import time
from types import SimpleNamespace
from urllib.parse import urlsplit
from uuid import uuid4
import xml.etree.ElementTree as ET

CANDIDATE = "2efb70c7368ebf6b5df29a4f3a85c7e11731b3fa8f5461d24927239bf3abb1a4"
MANIFEST = "d7b30a56bf855bf2e3ef6bf729fd6acfe0996da311ba5b1bdddb88b6c6162b51"
SEAL = "8fd536097e16304b2e0a21ecb1e88f81b8dce5c2bb98793c8716eefe0aaf20d1"
RECIPE = "cc32dea54b5d284ee8286c435a5cf4c8fbeec4a9"
RECIPE_TREE = "d7b329b1fd5d6c21f4c453744d4c038bbe754500"
CORE = "8acd735d5699cdbfa1917437bb158bbec8bae2f5"
ORIGIN = "https://montara.test"
ENV = "isolated"
FENCE = "fixture-retirement-v1.json"
PLAN = "recovery-prepared.json"
COMPLETE = "recovery-complete.json"
OUTCOME = "fixture-boot-drained-v1"
LIMIT = 128 * 1024**2
APPROVAL = "FER_APPROVED_H38_FIXTURE_RETIREMENT"
CONTINUATION = "continuation-v1.json"
CONTINUATION_APPROVAL = "FER_APPROVED_H38_CONTINUATION"


def need(ok, message):
    if not ok:
        raise RuntimeError(message)


def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()).hexdigest()


def plain(path):
    need(path.is_absolute() and path.resolve()==path,"noncanonical path")
    for p in (*reversed(path.parents),path):
        info=p.lstat()
        need(not stat.S_ISLNK(info.st_mode) and not getattr(info,"st_file_attributes",0)&0x400,"reparse")
    return path


def sha_plain(path):
    plain(path)
    need(path.is_file() and path.stat().st_size<=LIMIT,"file size")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream,"sha256").hexdigest()


def file_info(path):
    from local import file_identity
    plain(path)
    need(path.is_file() and path.stat().st_size<=LIMIT,"fixture evidence size")
    with path.open("rb") as stream:
        first=os.fstat(stream.fileno())
        ident=list(file_identity(stream))
        sha=hashlib.file_digest(stream,"sha256").hexdigest()
        last=os.fstat(stream.fileno())
        need((first.st_size,first.st_mtime_ns,first.st_ctime_ns)==
             (last.st_size,last.st_mtime_ns,last.st_ctime_ns) and list(file_identity(stream))==ident,
             "evidence changed")
    return {"identity":ident,"sha256":sha,"bytes":first.st_size,"mtime_ns":first.st_mtime_ns}


def read_json(path):
    plain(path)
    need(path.is_file() and path.stat().st_size<=1024**2,"record size")
    return json.loads(path.read_bytes())


def optional(root, name):
    from lifecycle import read
    try:
        return read(root,name)
    except FileNotFoundError:
        return None


def ro_database(path, scope, other, record, fingerprints, *, names=("H38-A","H38-B")):
    """Read-only admission; exact fixture schema and authority, no migration.

    Hash the complete logical DB, masking only the three permitted state
    transitions for this exact ref. Thus replay after cancel can verify all
    unrelated rows including B and grant/receipt data.
    """
    from montara_core.adapters.sqlite_db import _SCHEMA_9
    from local import validate_envelope
    from client import validated_ref
    ref=validated_ref(record["ref"]); req=record["request_id"]; env=record["envelope"]
    need(scope["origin"]==other["origin"]==ORIGIN and scope["environment"]==other["environment"]==ENV,
         "fixture origin")
    expected={**scope,"job":ref["job_id"],"task":ref["task_id"],"attempt":ref["id"],
              "generation":ref["generation"],"operation":"export"}
    validate_envelope(env,record["envelope_sha256"],expected,req)
    need(all(scope[k]!=other[k] for k in ("owner","project","device")),"fixture links")
    need(not any(os.path.lexists(str(path)+suffix) for suffix in ("-wal","-shm","-journal")),"DB sidecar unresolved")
    physical=file_info(path)
    with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True,timeout=2)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        need(db.execute("PRAGMA user_version").fetchone()==(9,) and
             not db.execute("PRAGMA foreign_key_check").fetchone() and
             db.execute("PRAGMA integrity_check").fetchall()==[("ok",)],"fixture DB integrity")
        need(set(db.execute("SELECT sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'").fetchall())
             =={(sql,) for sql in _SCHEMA_9},"fixture schema mismatch")
        need(db.execute("SELECT origin,environment FROM pairing_scope WHERE singleton=1").fetchone()==(ORIGIN,ENV),
             "pairing scope")
        for table,count in (("accounts",2),("projects",2),("oidc_identities",2),("channel_devices",2),
                            ("jobs",1),("tasks",1),("attempts",1),("companion_tasks",1),("channel_credentials",2),
                            ("channel_assignments",1),("companion_deliveries",1),("export_snapshots",1),
                            ("lifecycle_originals",len(env["sources"])),("media_locations",0),
                            ("artifact_publications",0)):
            need(db.execute("SELECT count(*) FROM "+table).fetchone()==(count,),"fixture cardinality")
        issuers=[]
        for item,subject,project_name,cert in zip((scope,other),("owner-a","owner-b"),names,fingerprints):
            identity=db.execute("SELECT issuer,subject FROM oidc_identities WHERE account_id=?",(item["owner"],)).fetchone()
            need(identity is not None and identity[1]==subject,"fixture owner")
            url=urlsplit(identity[0])
            need(url.scheme=="https" and url.hostname=="127.0.0.1" and url.port and not
                 (url.path or url.query or url.fragment or url.username or url.password),"fixture issuer")
            issuers.append(identity[0])
            need(db.execute("SELECT owner_id,name FROM projects WHERE id=?",(item["project"],)).fetchone()
                 ==(item["owner"],project_name),"fixture project")
            need(db.execute("SELECT owner_id,project_id,origin,environment,revoked FROM channel_devices WHERE id=?",
                (item["device"],)).fetchone()==(item["owner"],item["project"],ORIGIN,ENV,0),"fixture device")
            need(db.execute("SELECT fingerprint,revoked FROM channel_credentials WHERE device_id=?",
                            (item["device"],)).fetchone()==(cert,0),"fixture credential")
        need(issuers[0]==issuers[1],"fixture issuer mismatch")
        row=db.execute("SELECT j.project_id,j.request_key,j.state,j.generation,j.result,t.id,t.kind,t.recipe_id,t.state,"
            "a.id,a.job_id,a.task_id,a.generation,a.state FROM jobs j JOIN tasks t ON t.job_id=j.id "
            "JOIN attempts a ON a.job_id=j.id WHERE j.id=?",(ref["job_id"],)).fetchone()
        need(row is not None,"job missing")
        status=row[2]
        need(status in ("running","cancelled") and row==(
            scope["project"],req,status,ref["generation"],None,ref["task_id"],"export",
            env["snapshot"]["recipe_revision_id"],status,ref["id"],ref["job_id"],ref["task_id"],
            ref["generation"],status),"terminal or reference conflict")
        need(db.execute("SELECT task_id FROM companion_tasks").fetchone()==(ref["task_id"],),"companion task")
        need(db.execute("SELECT device_id,request_id FROM channel_assignments WHERE attempt_id=?",
             (ref["id"],)).fetchone()==(scope["device"],req),"assignment mismatch")
        delivery=db.execute("SELECT request_id,envelope,receipt,location_id FROM companion_deliveries WHERE attempt_id=?",
                             (ref["id"],)).fetchone()
        need(delivery is not None and delivery[0]==req and json.loads(delivery[1])==env and
             delivery[2:]==(None,None),"delivery/receipt conflict")
        snap=db.execute("SELECT document FROM export_snapshots WHERE task_id=?",(ref["task_id"],)).fetchone()
        need(snap is not None and json.loads(snap[0])==env["snapshot"],"snapshot mismatch")
        need(not db.execute("SELECT 1 FROM companion_grants WHERE attempt_id<>? OR operation<>'execute'",
                            (ref["id"],)).fetchone(),"unexpected grant")
        for source in env["sources"]:
            src=db.execute("SELECT a.project_id,a.kind,r.revision,r.sha256,r.size_bytes,l.location_id,l.device_id "
                "FROM representations r JOIN assets a ON a.id=r.asset_id JOIN lifecycle_originals l "
                "ON l.representation_id=r.id WHERE r.id=?",(source["representation_id"],)).fetchone()
            need(src==(scope["project"],source["kind"],source["revision"],source["sha256"],source["size_bytes"],
                       source["catalog_location_ids"][0],scope["device"]) and len(source["catalog_location_ids"])==1,
                 "source catalogue mismatch")
        # No untrusted identifiers are interpolated: names and columns come
        # only from the already exact, pinned schema above.
        tables={}
        for (table,) in db.execute("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT GLOB 'sqlite_*' ORDER BY name"):
            rows=db.execute('SELECT * FROM "'+table+'"')
            columns=[d[0] for d in rows.description]
            data=[]
            for row in rows:
                value=dict(zip(columns,row))
                if table in ("jobs","tasks","attempts"):
                    value["state"]="exact-target-state"
                data.append(value)
                need(len(data)<=4096,"fixture row bound")
            tables[table]=sorted(data,key=lambda x:json.dumps(x,sort_keys=True))
    need(file_info(path)==physical,"DB changed during read-only admission")
    return {"status":status,"physical":physical,"logical_sha256":digest(tables)}


def boot_observation():
    """Windows-only, no process termination or OS changes.

    Require both kernel events and an independent uptime estimate. A missing,
    inaccessible, hybrid, hibernate or inconsistent observation cannot prove
    a completed reboot. Events are never supplied by CLI or operator text.
    """
    need(sys.platform=="win32","boot evidence requires Windows")
    ns={"e":"http://schemas.microsoft.com/win/2004/08/events/event"}
    exe=Path(os.environ["SystemRoot"])/"System32/wevtutil.exe"
    def event(provider,event_id):
        query="*[System[Provider[@Name='"+provider+"'] and EventID="+str(event_id)+"]]"
        raw=subprocess.check_output([str(exe),"qe","System","/q:"+query,"/rd:true","/c:1","/f:xml","/uni:true"],
                                    executable=str(exe),stderr=subprocess.DEVNULL,timeout=15)
        node=ET.fromstring(raw.decode("utf-16-le").lstrip("\ufeff").strip())
        if node.tag.rsplit("}",1)[-1]=="Events":
            need(len(node)==1,"one boot event required")
            node=node[0]
        system=node.find("e:System",ns)
        need(system is not None and system.find("e:Provider",ns).attrib["Name"]==provider and
             int(system.findtext("e:EventID",namespaces=ns))==event_id,"boot event identity")
        stamp=system.find("e:TimeCreated",ns).attrib["SystemTime"]
        value={"record":int(system.findtext("e:EventRecordID",namespaces=ns)),
               "utc":int(datetime.fromisoformat(stamp.replace("Z","+00:00")).timestamp())}
        if event_id==27:
            kind=node.find("e:EventData/e:Data[@Name='BootType']",ns)
            need(kind is not None and kind.text is not None,"boot type unavailable")
            value["type"]=int(kind.text,0)
        return value
    general=event("Microsoft-Windows-Kernel-General",12)
    boot=event("Microsoft-Windows-Kernel-Boot",27)
    tick=ctypes.windll.kernel32.GetTickCount64
    tick.restype=ctypes.c_ulonglong
    now=int(time.time())
    estimate=now-int(tick()/1000)
    # A hybrid/uncorroborated CURRENT session can be recorded for preparation;
    # only boot_after may certify a later full boot.
    need(boot["record"]>0 and general["record"]>0 and max(general["utc"],boot["utc"])<=now,
         "boot observations unavailable")
    return {"general":general,"boot":boot,"uptime_epoch":estimate,"observed_utc":now}


def boot_after(plan, observation):
    """Pure decision; only production caller obtains observation from OS."""
    old=plan["boot"]
    current=observation
    g,b=current["general"],current["boot"]
    need(b["type"]==0 and abs(g["utc"]-current["uptime_epoch"])<=300 and abs(b["utc"]-g["utc"])<=300,
         "not a corroborated full boot")
    need(max(g["utc"],b["utc"])<=current["observed_utc"],"future boot")
    # Already fully rebooted after the immutable STOP evidence, or explicit
    # prepare -> full Restart -> resolve with new event records.
    after_evidence=min(g["utc"],b["utc"],current["uptime_epoch"])-2>plan["last_evidence_utc"]
    if current["general"]["record"]==old["general"]["record"] and current["boot"]["record"]==old["boot"]["record"]:
        need(current["general"]==old["general"] and current["boot"]==old["boot"] and
             after_evidence and old["boot"]["type"]==0 and
             min(old["general"]["utc"],old["boot"]["utc"],old["uptime_epoch"])-2>plan["last_evidence_utc"],
             "full reboot after attempt not demonstrated")
        return "prior-full-boot"
    need(after_evidence and g["record"]>old["general"]["record"] and b["record"]>old["boot"]["record"] and
         min(g["utc"],b["utc"],current["uptime_epoch"])-2>old["observed_utc"],"restart not demonstrated")
    return "prepared-full-restart"


def settle(state, run_root, db_path, scope, other, record, fingerprints, plan, observation, evidence, *, recheck, names=("H38-A","H38-B")):
    """Caller holds existing installation lock and has verified candidate/fixture.

    Crash-resumable: proof -> domain cancel -> park -> release -> complete.
    No generic stopped marker, no cleanup. No callable accepting a user-supplied
    actor/DB at CLI; this internal seam is exercised only with synthetic tests.
    """
    from lifecycle import read,write,release
    from montara_core.adapters.sqlite_core import SQLiteCoreStore
    from montara_core.application.jobs import JobService
    ref=record["ref"]["id"]
    marker=ref+".fixture-retirement"
    mode=boot_after(plan,observation)
    view=ro_database(db_path,scope,other,record,fingerprints,names=names)
    need(plan["evidence_sha256"]==digest(evidence) and plan["db_identity"]==view["physical"]["identity"]
         and plan["db_logical_sha256"]==view["logical_sha256"],"prepared evidence mismatch")
    proof=optional(state.attempts,marker)
    if proof is None:
        need(view["status"]==plan["initial_status"] and view["physical"]["sha256"]==plan["db_sha256"],
             "unexpected pre-maintenance terminal/DB change")
        proof={"schema":1,"plan_sha256":digest(plan),"ref":record["ref"],"scope":record["envelope"]["scope"],
               "request_id":record["request_id"],"envelope_sha256":record["envelope_sha256"],
               "boot":observation,"mode":mode,"db_identity":plan["db_identity"],
               "workspace_identity":read(state.attempts,ref+".staged")["identity"],
               "evidence_sha256":plan["evidence_sha256"]}
        write(state.attempts,marker,proof)
    else:
        need(proof=={"schema":1,"plan_sha256":digest(plan),"ref":record["ref"],"scope":record["envelope"]["scope"],
               "request_id":record["request_id"],"envelope_sha256":record["envelope_sha256"],
               "boot":proof["boot"],"mode":boot_after(plan,proof["boot"]),"db_identity":plan["db_identity"],
               "workspace_identity":read(state.attempts,ref+".staged")["identity"],
               "evidence_sha256":plan["evidence_sha256"]},"retirement proof conflict")
        need(observation["general"]["record"]>=proof["boot"]["general"]["record"] and
             observation["boot"]["record"]>=proof["boot"]["boot"]["record"],"boot proof regression")
        if view["status"]=="running":
            need(view["physical"]["sha256"]==plan["db_sha256"],"DB changed before cancellation")
    expected_park={"ref":record["ref"],"outcome":OUTCOME,"future_bytes":0,
                   "retained_bytes":"accounted-in-volume-free"}
    existing_park=optional(state.attempts,ref+".parked")
    existing_release=optional(state.reservations,ref+".released")
    need(existing_park is None or existing_park==expected_park,"park conflict")
    need(existing_release is None or (existing_park==expected_park and existing_release=={"reason":"parked"}),
         "release conflict")
    need(view["status"]=="cancelled" or (existing_park is None and existing_release is None),"premature local retirement")
    previous_complete=optional(run_root,COMPLETE)
    if previous_complete is not None:
        return verify_complete(state,run_root,db_path,scope,other,record,fingerprints,plan,evidence,names=names)
    # Exact, prevalidated schema9. No IdP or network, no SQL mutating command.
    need(file_info(db_path)==view["physical"],"DB changed before exact cancellation")
    store=SQLiteCoreStore(db_path,enable_companion=True,enable_channel=True,
                          pairing_scope=(ORIGIN,ENV),enable_lifecycle=True)
    job=JobService(store).cancel(scope["owner"],record["ref"]["job_id"],record["ref"]["generation"],ref)
    need(job.state.value=="cancelled","Core cancellation")
    terminal=ro_database(db_path,scope,other,record,fingerprints,names=names)
    need(terminal["status"]=="cancelled" and terminal["logical_sha256"]==plan["db_logical_sha256"] and
         terminal["physical"]["identity"]==plan["db_identity"],"Core terminal verification")
    need(recheck()==evidence,"fixture evidence changed before park/release")
    write(state.attempts,ref+".parked",expected_park)
    release(state,record,"parked")
    complete={"schema":1,"plan_sha256":digest(plan),"proof_sha256":digest(proof),
              "ref":record["ref"],"core":"cancelled","park":expected_park,
              "release":{"reason":"parked"},"db_logical_sha256":terminal["logical_sha256"]}
    write(run_root,COMPLETE,complete)
    need(read(run_root,COMPLETE)==complete and read(state.attempts,ref+".parked")==expected_park and
         read(state.reservations,ref+".released")=={"reason":"parked"},"retirement readback")
    return complete


def verify_complete(state,run_root,db_path,scope,other,record,fingerprints,plan,evidence,*,names=("H38-A","H38-B")):
    """Read-only gate consumed by a future managed successor."""
    from lifecycle import read
    ref=record["ref"]["id"]
    proof=read(state.attempts,ref+".fixture-retirement")
    mode=boot_after(plan,proof["boot"])
    need(proof=={"schema":1,"plan_sha256":digest(plan),"ref":record["ref"],"scope":record["envelope"]["scope"],
          "request_id":record["request_id"],"envelope_sha256":record["envelope_sha256"],
          "boot":proof["boot"],"mode":mode,"db_identity":plan["db_identity"],
          "workspace_identity":read(state.attempts,ref+".staged")["identity"],
          "evidence_sha256":plan["evidence_sha256"]},"retirement proof conflict")
    view=ro_database(db_path,scope,other,record,fingerprints,names=names)
    park={"ref":record["ref"],"outcome":OUTCOME,"future_bytes":0,"retained_bytes":"accounted-in-volume-free"}
    released={"reason":"parked"}
    expected={"schema":1,"plan_sha256":digest(plan),"proof_sha256":digest(proof),
              "ref":record["ref"],"core":"cancelled","park":park,"release":released,
              "db_logical_sha256":view["logical_sha256"]}
    need(digest(evidence)==plan["evidence_sha256"] and view["status"]=="cancelled" and
         view["physical"]["identity"]==plan["db_identity"] and view["logical_sha256"]==plan["db_logical_sha256"] and
         read(state.attempts,ref+".parked")==park and read(state.reservations,ref+".released")==released and
         read(run_root,COMPLETE)==expected,"incomplete retirement")
    return expected


def verify_install(root):
    """Only original physical candidate and original recipe/checkouts."""
    need(sys.platform=="win32" and sys.flags.isolated and sys.flags.dont_write_bytecode and
         sys.version_info[:3]==(3,12,10) and sys.getwindowsversion().build==19045 and
         not ctypes.windll.shell32.IsUserAnAdmin(),"original ordinary Windows slot required")
    need(root.name=="MontaraV2Lab","original root name")
    plain(root)
    slot=plain(root/"slots"/CANDIDATE)
    need(Path(sys.executable).resolve()==slot/"venv/Scripts/python.exe" and
         Path(sys.prefix).resolve()==slot/"venv" and
         Path(sys._base_executable).resolve()==root/"runtime/python.exe","original interpreter")
    record=read_json(root/"candidate.json")
    need(record["scope"]=="FER-synthetic-laboratory-only" and record["format"]==1 and
         record["profile"]=="h37-windows-x64-lab" and record["preflight"]=="installed-no-render" and
         (record["archive_sha256"],record["manifest_sha256"],record["installed_seal_sha256"],
          record["recipe_commit"],record["recipe_tree"],record["core_commit"],record["slot_relative_path"])==
         (CANDIDATE,MANIFEST,SEAL,RECIPE,RECIPE_TREE,CORE,"slots/"+CANDIDATE),"original candidate")
    recipe=plain(root/"checkouts/recipe")
    git=plain(root/"git/cmd/git.exe")
    need(sha_plain(git)==record["git_exe_sha256"]==
         "177bc8a9af84fa3a400c694c975fda731d048279c074e1a93947ce8b067ebb48","Git identity")
    # Fixed environment prior to running Git; no global config, no credentials.
    system=Path(os.environ["SystemRoot"])
    os.environ["PATH"]=os.pathsep.join(map(str,(root/"media",root/"runtime",git.parent,system/"System32",system)))
    for key in tuple(os.environ):
        if key.startswith(("GIT_","PYTHON","PIP_")):
            del os.environ[key]
    os.environ.update(GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL=os.devnull,GIT_OPTIONAL_LOCKS="0",
                      GIT_CONFIG_COUNT="1",GIT_CONFIG_KEY_0="core.autocrlf",GIT_CONFIG_VALUE_0="false",
                      HOME=str(root/"home"),USERPROFILE=str(root/"home"),APPDATA=str(root/"home"),
                      LOCALAPPDATA=str(root/"home"),TEMP=str(root/"tmp"),TMP=str(root/"tmp"))
    def checkout(folder,commit,tree):
        def cmd(*args):
            return subprocess.check_output([str(git),"-C",str(folder),*args],executable=str(git),
                cwd=root,stderr=subprocess.DEVNULL,timeout=30,text=True,encoding="utf-8").strip()
        need(cmd("rev-parse","HEAD")==commit and cmd("rev-parse","HEAD^{tree}")==tree and
             not cmd("status","--porcelain","--untracked-files=all"),"original checkout")
    checkout(recipe,RECIPE,RECIPE_TREE)
    pins={"core":(CORE,"b529cf5e5b6e3b630fff3f7104250a0cb0e4b516"),
          "renderer":("1fb15f87eb8df9e1ac08123fb7a8e79ffad1c24d","08d1f8698f105b3dd5d972880a15b810b751f55f"),
          "engine":("9af275b18535005e36bd289a68ceb4a1d2f6c506","6f128e48e8691b613e8694ef9de14386bbcb7cda")}
    for name,(commit,tree) in pins.items():
        need((record[name+"_commit"],record[name+"_tree"])==(commit,tree),"candidate pin")
        checkout(root/"checkouts"/name,commit,tree)
    for name,expected in record["recipe_files"].items():
        need(name in ("prepare-fer.ps1","provision.py","wheel-lock.json","experiment.py","ENSAYO-FER.md","README.md")
             and sha_plain(recipe/"release/companion-h3.8"/name)==expected,"recipe file")
    need(len(record["recipe_files"])==6,"recipe closure")
    sys.path.insert(0,str(recipe/"release/companion-h3.7"))
    import package as pkg
    import test_installed_lifecycle as installed
    import successor
    archive=plain(root/"companion-local.zip")
    # ZIP and slot verification are bounded by the original package verifier.
    args=SimpleNamespace(archive=archive,sha256=CANDIDATE,root=root/"slots",
                         renderer=root/"checkouts/renderer",engine=root/"checkouts/engine")
    need(sha_plain(root/"candidate-manifest.json")==MANIFEST and
         sha_plain(slot/"installed.json")==SEAL and pkg.verify_installed(args)==slot,"original slot seal")
    installed.installed(slot)
    installed.profile(slot,full=True)
    need(successor.tree_hash(successor.inventory(root/"runtime"))==record["runtime_tree_sha256"]==
         "b878bbedc91c97430f5e97323f6b81fc366d83799a9426999db05c6b7274e5eb" and
         successor.tree_hash(successor.inventory(root/"git"))==record["git_tree_sha256"] and
         sha_plain(root/"mingit.zip")==record["git_archive_sha256"]==
         "4a92850b6e917da4fd010669b614b55dccf5b0ec333a534cc4be4700dfefdafd","runtime/Git integrity")
    from native_fs import verify_private
    for p in (root,root/"candidate.json",archive,root/"state",root/"experiment",root/"home",root/"tmp"):
        verify_private(p)
    return record


def inspect_fixture(root):
    """No State() creator. Only the exact existing one-run synthetic evidence."""
    from lifecycle import private,read,binding_id
    from pairing import load_scope,cert_fingerprint,SCOPE_FILE
    from client import uuid4_value
    install=private(root/"state"); experiment=private(root/"experiment")
    marker=experiment.path/"first-run.marker"
    need(plain(marker).read_bytes()==b"one authorized experiment; do not remove to retry","first-run marker")
    runs=[p for p in experiment.path.iterdir() if p.name!="first-run.marker"]
    need(len(runs)==1 and re.fullmatch(r"[a-f0-9]{32}",runs[0].name),"original run only")
    run=private(runs[0]); report=read(run,"report.json")
    need(report["status"]=="STOP" and report["phase"]=="engine" and report["render_calls"]==1 and
         report["error_type"]=="EngineExecutionError" and report["candidate_sha256"]==CANDIDATE and
         report["manifest_sha256"]==MANIFEST and report["recipe_commit"]==RECIPE and
         report["core"]==CORE and not report.get("oracle") and not report.get("receipts"),
         "original STOP report")
    scopes=[load_scope(run.path/("credential-"+label),run.path/("credential-"+label)/"device.crt")
            for label in ("a","b")]
    a,b=scopes
    fingerprints=tuple(cert_fingerprint(run.path/("credential-"+label)/"device.crt") for label in ("a","b"))
    need({p.name for p in install.path.iterdir()}<={binding_id(a),binding_id(b),"companion.lock",FENCE},"unexpected state root entry")
    states=[]
    for scope in scopes:
        folder=private(install.path/binding_id(scope))
        need(read(folder,"scope.json")==scope,"scope record")
        states.append(SimpleNamespace(install=install,root=folder,scope=scope,
            **{name:private(folder.path/name) for name in ("attempts","reservations","selections","work")}))
    state,other=states
    refs=list(state.attempts.path.glob("*.json"))
    need(len(refs)==1 and uuid4_value(refs[0].stem) and not list(other.attempts.path.iterdir())
         and not list(other.reservations.path.iterdir()) and not list(other.work.path.iterdir())
         and not list(other.selections.path.iterdir()),"single original attempt")
    ref=refs[0].stem; record=read(state.attempts,ref+".json")
    need(record["ref"]["id"]==ref and re.fullmatch(r"h38-[a-f0-9]{32}",record["request_id"]),"fixture ref")
    need(read(state.attempts,ref+".pre-engine")=={"attempt":ref} and
         read(state.attempts,ref+".engine-started")=={"attempt":ref},"original boundary")
    started=read(state.attempts,ref+".started")
    need(started["ref"]==record["ref"] and uuid4_value(started["location_id"]),"start identity")
    for suffix in (".stopped",".verified",".cleanup"):
        need(not os.path.lexists(state.attempts.path/(ref+suffix)),"unexpected original result")
    staged=read(state.attempts,ref+".staged")
    workspace=private(state.work.path/ref)
    need(staged=={"identity":list(workspace.identity)} and workspace.identity[0]==install.identity[0],"legacy workspace identity")
    reservation=read(state.reservations,ref+".json")
    from lifecycle import budget_for
    need(reservation=={"ref":record["ref"],"bytes":budget_for(record["envelope"])},"reservation mismatch")
    export=private(run.path/"export")
    need(read(state.root,"destination.json")=={"root":str(export.path),"identity":list(export.identity)} and
         not list(export.path.iterdir()),"unexpected publication")
    need(not os.path.lexists(workspace.path/"engine/candidate.mp4") and
         not os.path.lexists(workspace.path/"engine/candidate-manifest.json"),"unexpected candidate")
    # Check source/staged bytes and local registered selections, not just paths.
    bank=private(run.path/"originals")
    manifest=read(bank,"fixture-manifest.json")
    need(manifest["schema"]=="montara-jm-synthetic-fixture-1" and
         {x["path"] for x in manifest["files"]}=={"camera-a.mp4","camera-b.mp4","master.wav","recipe.json"},
         "original fixture")
    for item in manifest["files"]:
        actual=file_info(bank.path/item["path"])
        need((actual["sha256"],actual["bytes"])==(item["sha256"],item["bytes"]),"original fixture bytes")
    need(len(record["envelope"]["sources"])==3,"three original sources")
    for src in record["envelope"]["sources"]:
        matches=[]
        for p in state.selections.path.glob("*.registered"):
            registered=read(state.selections,p.name)
            if registered["representation_id"]==src["representation_id"]:
                matches.append((p,registered,read(state.selections,p.stem+".json")))
        need(len(matches)==1,"source selection")
        _,registered,sel=matches[0]
        need(Path(sel["root"])==bank.path and sel["identity"]==list(bank.identity) and
             sel["filename"] in ("camera-a.mp4","camera-b.mp4","master.wav") and
             (sel["sha256"],sel["size_bytes"])==(src["sha256"],src["size_bytes"]) and
             registered["revision"]==src["revision"] and registered["sha256"]==src["sha256"] and
             registered["location_id"]==src["catalog_location_ids"][0],"source binding")
        original=file_info(bank.path/sel["filename"])
        need((original["sha256"],original["bytes"])==(src["sha256"],src["size_bytes"]),"selected original bytes")
        staged_file=workspace.path/(src["representation_id"]+Path(sel["filename"]).suffix)
        actual=file_info(staged_file)
        need((actual["sha256"],actual["bytes"])==(src["sha256"],src["size_bytes"]),"staged original bytes")
    db_path=plain(run.path/"core/core.db")
    from native_fs import verify_private
    verify_private(db_path)
    # Retain hashes of all small fixture evidence, not secrets or copies.
    # Exclude only the explicitly append-only recovery markers and mutable DB.
    paths=[marker,run.path/"report.json",state.root.path/"scope.json",state.root.path/"destination.json",
           other.root.path/"scope.json"]
    for label in ("a","b"):
        paths.extend(run.path/("credential-"+label)/name for name in (SCOPE_FILE,"device.crt"))
    for folder in (state.attempts.path,state.reservations.path,state.selections.path,other.selections.path):
        for p in folder.iterdir():
            if p.name in (ref+".fixture-retirement",ref+".parked",ref+".released"):
                continue
            paths.append(p)
    for folder in (workspace.path,bank.path):
        for parent,dirs,files in os.walk(folder,followlinks=False):
            for name in dirs:
                plain(Path(parent)/name)
            for name in files:
                paths.append(Path(parent)/name)
    need(len(paths)<=1024,"evidence file count")
    evidence={p.relative_to(root).as_posix():file_info(p) for p in paths}
    need(sum(v["bytes"] for v in evidence.values())<=LIMIT,"evidence bytes")
    return state,run,db_path,a,b,record,fingerprints,evidence


def continuation_handoff(root, state, run, db, record, evidence, complete, next_candidate, next_recipe, *, consent):
    """Called ONLY under the original installation lock after verify_complete.

    The new selector independently verifies the installed successor. This
    historical process binds its exact immutable candidate record to the
    already verified retirement and consumes the one-shot continuation.
    No new DB, scope, process or media is created here.
    """
    from lifecycle import read, write, private, binding_id
    need(consent is True and re.fullmatch(r"[a-f0-9]{64}",next_candidate or "") and
         next_candidate!=CANDIDATE and re.fullmatch(r"[a-f0-9]{40}",next_recipe or "") and
         next_recipe!=RECIPE,"exact successor and consent required")
    install=state.install
    need(not os.path.lexists(install.path/CONTINUATION),"continuation already consumed")
    candidate_path=root/"updates"/next_recipe/"candidate.json"
    successor=read_json(candidate_path)
    recovery={"fence_sha256":sha_plain(install.path/FENCE),"plan_sha256":sha_plain(run.path/PLAN),
              "complete_sha256":sha_plain(run.path/COMPLETE)}
    need(successor["format"]==1 and successor["scope"]=="FER-synthetic-laboratory-incremental" and
         successor["old_candidate_sha256"]==CANDIDATE and successor["archive_sha256"]==next_candidate and
         successor["recipe_commit"]==next_recipe and successor["layout"]=="short-v1" and
         successor["original_record_sha256"]==sha_plain(root/"candidate.json") and
         successor["slot_relative_path"]=="slots/"+next_candidate and successor["recovery"]==recovery,
         "successor retirement binding")
    # Keep a bounded, private digest inventory of exactly the historical
    # evidence already admitted, plus the terminal DB and recovery markers.
    history=dict(evidence)
    ref=record["ref"]["id"]
    additional=(db,install.path/FENCE,run.path/PLAN,run.path/COMPLETE,
                state.attempts.path/(ref+".fixture-retirement"),state.attempts.path/(ref+".parked"),
                state.reservations.path/(ref+".released"),root/"candidate.json")
    for path in additional:
        history[path.relative_to(root).as_posix()]=file_info(path)
    need(complete==read(run,COMPLETE) and len(history)<=1040 and
         sum(v["bytes"] for v in history.values())<=2*LIMIT,"historical evidence bound")
    next_run=uuid4().hex
    need(not os.path.lexists(root/"experiment"/next_run),"continuation run collision")
    row={"schema":1,"old_candidate":CANDIDATE,"old_recipe":RECIPE,"old_run":run.path.name,
         "old_ref":record["ref"],"old_binding":state.root.path.name,"new_candidate":next_candidate,"new_recipe":next_recipe,
         "new_run":next_run,"candidate_record_sha256":sha_plain(candidate_path),
         "recovery":recovery,"history":history,"history_sha256":digest(history),
         "old_scope_ids":sorted(p.name for p in install.path.iterdir()
                                if re.fullmatch(r"[a-f0-9]{64}",p.name))}
    need(len(row["old_scope_ids"])==2 and row["old_binding"] in row["old_scope_ids"],"historical scope count")
    write(install,CONTINUATION,row)
    need(read(install,CONTINUATION)==row,"continuation handoff readback")
    return row


def main():
    parser=argparse.ArgumentParser(description="Únicamente retiro del primer fixture sintético FER H3.8")
    parser.add_argument("action",choices=("inspect","prepare","resolve","verify","admit-continuation"))
    parser.add_argument("--root",type=Path,required=True)
    parser.add_argument("--candidate",required=True)
    parser.add_argument("--approve")
    parser.add_argument("--next-candidate")
    parser.add_argument("--next-recipe")
    args=parser.parse_args()
    need(args.candidate==CANDIDATE,"original candidate required")
    need(args.action=="admit-continuation" or (args.next_candidate is None and args.next_recipe is None),
         "successor arguments restricted to continuation")
    root=args.root.absolute()
    verify_install(root)
    from lifecycle import private,read,write,installation_lock
    install=private(root/"state")
    need((install.path/"companion.lock").is_file(),"existing installation lock required")
    with installation_lock(install):
        state,run,db,a,b,record,fingerprints,evidence=inspect_fixture(root)
        view=ro_database(db,a,b,record,fingerprints)
        existing=optional(run,PLAN)
        fence=optional(install,FENCE)
        if args.action=="inspect":
            print("FIXTURE_INSPECT=PASS; CORE="+view["status"]+"; PREPARED="+str(existing is not None)+
                  "; FENCE="+str(fence is not None)+"; NO_MUTATION")
            return
        if args.action in ("verify","admit-continuation"):
            need(existing is not None and fence=={"schema":1,"candidate":CANDIDATE,"recipe":RECIPE,
                 "run":run.path.name,"ref":record["ref"],"plan_sha256":digest(existing)},"recovery fence")
            need(existing["candidate"]==CANDIDATE and existing["recipe"]==RECIPE and existing["run"]==run.path.name and
                 existing["ref"]==record["ref"] and existing["request_id"]==record["request_id"] and
                 existing["envelope_sha256"]==record["envelope_sha256"],"prepared identity")
            complete=verify_complete(state,run,db,a,b,record,fingerprints,existing,evidence)
            if args.action=="verify":
                print("FIXTURE_RETIREMENT_VERIFIED=PASS; NO_MUTATION")
                return
            # Explicit, one-shot consent in the continuation CLI. No operator
            # supplied boot proof, DB, ref, evidence or authority.
            need(args.approve==CONTINUATION_APPROVAL and sys.stdin.isatty(),"continuation authority")
            need(input("¿Autorizar una única continuación del ensayo sintético con el nuevo candidato? [s/N] ").strip().lower()=="s",
                 "continuation denied")
            continuation_handoff(root,state,run,db,record,evidence,complete,
                                 args.next_candidate,args.next_recipe,consent=True)
            print("FIXTURE_CONTINUATION_ADMITTED=PASS; ONE_SHOT; NO_RENDER")
            return
        need(args.approve==APPROVAL and sys.stdin.isatty(),"explicit human authority")
        need(input("¿Autorizar este mantenimiento exacto del fixture sintético, sin borrar archivos? [s/N] ").strip().lower()=="s",
             "consent refused")
        observation=boot_observation()
        if args.action=="prepare":
            if existing is None:
                need(fence is None and all(optional(state.attempts,record["ref"]["id"]+suffix) is None
                     for suffix in (".fixture-retirement",".parked")) and
                     optional(state.reservations,record["ref"]["id"]+".released") is None,
                     "unexpected existing recovery state")
                plan={"schema":1,"candidate":CANDIDATE,"recipe":RECIPE,"run":run.path.name,
                    "ref":record["ref"],"request_id":record["request_id"],"envelope_sha256":record["envelope_sha256"],
                    "evidence_sha256":digest(evidence),"initial_status":view["status"],"db_identity":view["physical"]["identity"],
                    "db_sha256":view["physical"]["sha256"],"db_logical_sha256":view["logical_sha256"],
                    "last_evidence_utc":max([v["mtime_ns"] for v in evidence.values()]+
                                            [view["physical"]["mtime_ns"]])//10**9,
                    "boot":observation}
                write(run,PLAN,plan)
            else:
                plan=existing
                need(view["status"]==plan["initial_status"] and plan["evidence_sha256"]==digest(evidence)
                     and plan["db_sha256"]==view["physical"]["sha256"],"prepared state changed")
            expected={"schema":1,"candidate":CANDIDATE,"recipe":RECIPE,"run":run.path.name,
                      "ref":record["ref"],"plan_sha256":digest(plan)}
            write(install,FENCE,expected)
            try:
                mode=boot_after(plan,observation)
            except RuntimeError:
                print("FIXTURE_PREPARED=PASS; FULL_RESTART_REQUIRED; NO_CANCEL; NO_RELEASE")
            else:
                print("FIXTURE_PREPARED=PASS; BOOT_EVIDENCE_AVAILABLE; NO_CANCEL; NO_RELEASE")
            return
        need(existing is not None and fence=={"schema":1,"candidate":CANDIDATE,"recipe":RECIPE,
             "run":run.path.name,"ref":record["ref"],"plan_sha256":digest(existing)},"recovery fence")
        need(existing["candidate"]==CANDIDATE and existing["recipe"]==RECIPE and existing["run"]==run.path.name and
             existing["ref"]==record["ref"] and existing["request_id"]==record["request_id"] and
             existing["envelope_sha256"]==record["envelope_sha256"],"prepared identity")
        complete=settle(state,run,db,a,b,record,fingerprints,existing,observation,evidence,
                        recheck=lambda:inspect_fixture(root)[-1])
        # Re-read physical evidence after exact domain transition.
        _,_,_,_,_,_,_,after=inspect_fixture(root)
        need(after==evidence,"fixture evidence changed")
        print("FIXTURE_RETIREMENT=PASS; CORE_CANCELLED; PARKED; RESERVATION_RELEASED; EVIDENCE_RETAINED; NO_RENDER")


if __name__=="__main__":
    try:
        main()
    except (Exception,KeyboardInterrupt) as exc:
        print("FIXTURE_RETIREMENT_STOP="+type(exc).__name__+"; CONSERVE_STATE; NO_RETRY",file=sys.stderr)
        raise SystemExit(1) from None
