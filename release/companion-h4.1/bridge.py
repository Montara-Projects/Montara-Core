"""H4.1 attended editable recipe slice. No installation or unattended authority."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import os
import hmac
import base64
import re
import secrets
import socket
import shutil
import webbrowser
from http.server import HTTPServer, BaseHTTPRequestHandler
from uuid import uuid4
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
    with path.open('rb') as stream:
        return hashlib.file_digest(stream,'sha256').hexdigest()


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



MAX_RPC=65536
RENDERER='1fb15f87eb8df9e1ac08123fb7a8e79ffad1c24d'
ENGINE='9af275b18535005e36bd289a68ceb4a1d2f6c506'
OLD_H38='cc2d4a7a4441b701b756b7d83eeb8755dff425e0831103e63e64e270ae674fd8'
AV_PINS={'ffmpeg.exe':('ed8f66cb877087a96f5bbb40a2944f0e764f2ad8870d5cb647360d912e62bc07',110590976),
         'ffprobe.exe':('df0199f606faa88e9ad192732a7c3987acfb647663534c297772e17730611a08',110374912)}
FIXTURE=(('camera-a.mp4','video'),('camera-b.mp4','video'),('master.wav','audio'))
HEX=re.compile(r'[0-9a-f]{64}')
UUID=re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}')


def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')


def fields(obj, names):
    return type(obj) is dict and set(obj)==set(names)


def valid_scope(scope):
    return fields(scope,('owner','project','device','origin','environment')) and all(
        type(scope[k]) is str and UUID.fullmatch(scope[k]) for k in ('owner','project','device')) and (
        scope['environment']==ENV and type(scope['origin']) is str)


def project_choice(body,old,origin):
    return (fields(body,('challenge','owner','project')) and all(type(body[k]) is str for k in body)
            and HEX.fullmatch(body['challenge']) and UUID.fullmatch(body['owner']) and UUID.fullmatch(body['project'])
            and body['owner']==old['owner'] and body['project']!=old['project'] and origin==old['origin'])

def correlated_scope(scope,old,origin,choice,old_devices):
    return (valid_scope(scope) and project_choice(choice,old,origin)
            and scope['owner']==choice['owner'] and scope['project']==choice['project']
            and scope['device'] not in old_devices and scope['origin']==origin)


def unique_pairs(pairs):
    row={}
    for k,v in pairs:
        need(k not in row,'duplicate JSON field')
        row[k]=v
    return row


def message(channel,kind,body):
    return {'v':1,'channel':channel,'type':kind,'body':body}


def mac(key,direction,seq,raw):
    return hmac.new(key,(direction+'\n'+str(seq)+'\n'+hashlib.sha256(raw).hexdigest()).encode('ascii'),
                    hashlib.sha256).hexdigest()


def recipe_duration(snapshot):
    """Existing provisional schema-1 timing; never round or invent an interval."""
    shots=snapshot['shots']
    need(type(shots) is list and 0<len(shots)<=1000,'shot count')
    total=0
    for shot in shots:
        need(fields(shot,('representation_id','start_ms','end_ms')) and
             type(shot['representation_id']) is str and UUID.fullmatch(shot['representation_id']),
             'shot identity')
        a,b=shot['start_ms'],shot['end_ms']
        need(type(a) is int and type(b) is int and 0<=a<b<=86_400_000 and
             a%100==0 and b%100==0,'unsupported interval; no rounding')
        total+=b-a
    need(total<=21_600_000,'recipe duration')
    return total


ASSIGNMENT_FIELDS=('scope','ref','request_id','recipe_revision_id','snapshot_sha256')
MEDIA_FIELDS=('kind','representation_id','revision','sha256','size_bytes')

def exact_assignment(row,body,media,scope):
    """Browser correlation is not authority: verify the authenticated Core envelope
    AND the exact explicitly consented local bindings before any attempt journal."""
    from montara_core.domain.execution import snapshot_digest,stage_semantics
    from montara_core.domain.companion import envelope_digest
    from local import validate_envelope
    need(fields(body,ASSIGNMENT_FIELDS) and valid_scope(scope) and body['scope']==scope,'assignment scope')
    ref,request_id=body['ref'],body['request_id']
    need(fields(ref,('job_id','id','generation','task_id')) and all(
        type(ref[k]) is str and UUID.fullmatch(ref[k]) for k in ('job_id','id','task_id')) and
        type(ref['generation']) is int and ref['generation']>0,'attempt ref')
    need(type(request_id) is str and request_id.startswith('h41-') and UUID.fullmatch(request_id[4:]),
         'request identity')
    need(type(body['recipe_revision_id']) is str and UUID.fullmatch(body['recipe_revision_id']) and
         type(body['snapshot_sha256']) is str and HEX.fullmatch(body['snapshot_sha256']),'revision identity')
    need(fields(row,('state','ref','request_id','envelope')) and row['state']=='running' and
         row['ref']==ref and row['request_id']==request_id,'assignment mismatch')
    env=row['envelope']
    expected_scope={**scope,'job':ref['job_id'],'task':ref['task_id'],'attempt':ref['id'],
                    'generation':ref['generation'],'operation':'export'}
    validate_envelope(env,envelope_digest(env),expected_scope,request_id)
    snap=env['snapshot']
    need(fields(snap,('schema','recipe_revision_id','master_representation_id','shots','profile','inputs','stage_semantics')) and
         type(snap['schema']) is int and snap['schema']==1 and snap['stage_semantics']==stage_semantics() and
         snap['recipe_revision_id']==body['recipe_revision_id'] and
         snapshot_digest(snap)==env['snapshot_sha256']==body['snapshot_sha256'],'revision or snapshot mismatch')
    recipe_duration(snap)
    need(type(media) is list and 0<len(media)<=256,'consented sources')
    consent={}
    for m in media:
        need(fields(m,MEDIA_FIELDS) and m['kind'] in ('video','audio') and
             type(m['representation_id']) is str and UUID.fullmatch(m['representation_id']) and
             m['representation_id'] not in consent and type(m['revision']) is int and m['revision']>0 and
             type(m['sha256']) is str and HEX.fullmatch(m['sha256']) and
             type(m['size_bytes']) is int and 0<m['size_bytes']<=32*1024**2,'consented source identity')
        consent[m['representation_id']]=m
    master=snap['master_representation_id']
    need(type(master) is str and master in consent and consent[master]['kind']=='audio','unconsented master')
    cameras={s['representation_id'] for s in snap['shots']}
    need(len(cameras)<=200 and all(k in consent and consent[k]['kind']=='video' for k in cameras),'unconsented camera')
    used=cameras|{master}
    expected=[{k:consent[rep][k] for k in ('representation_id','sha256','size_bytes')} for rep in sorted(used)]
    need(snap['inputs']==expected,'snapshot input identity or set mismatch')
    sources=env['sources']
    need(type(sources) is list and len(sources)==len(used),'source set mismatch')
    seen=set()
    for source in sources:
        rep=source['representation_id']
        need(rep in used and rep not in seen and source['role']=='original' and
             {k:source[k] for k in MEDIA_FIELDS}==consent[rep],'source revision, role or bytes mismatch')
        seen.add(rep)
    need(seen==used,'source set mismatch')
    return row


class ExactClient:
    """The existing run_once may discover again; only the owner-approved exact
    envelope may cross that boundary. No new transport or lease authority."""
    def __init__(self,client,expected):
        self.client,self.expected=client,expected
    def __getattr__(self,key):
        return getattr(self.client,key)
    def discover(self):
        rows=self.client.discover()
        need(rows==[self.expected],'assignment changed before execution')
        return rows


# Fixed, non-sensitive diagnostic vocabulary. Never print exception text.
class PhaseStop(ValueError):
    def __init__(self,code):
        self.code=code
        super().__init__('H312_STOP')

def stop_need(ok,code):
    if not ok: raise PhaseStop(code)

STOP_CODES=frozenset(('HANDOFF_TIMEOUT','WINDOW_CLOSED','PROBE_WINDOW','PROBE_EXPIRED',
    'PROBE_STATE','PROBE_LOCK','PROFILE_EXISTS','INVITE_WINDOW','INVITE_INVALID',
    'SCOPE_MISMATCH','BEGIN_LOCK','PROFILE_CREATE','PROFILE_PREPARE','RPC_PROTOCOL',
    'RPC_NETWORK','RPC_HTTP','RPC_MAC','RPC_RESPONSE','LOCAL_STATE','OWNER_STOP',
    'POPUP_UNAVAILABLE','UNEXPECTED'))
STOP_PHASES=frozenset(('idle','info','ready','armed','preparing','csr','confirming',
    'active','registering','media','running','result','delivered','stop','opening',
    'handshake','probing','consent'))
def stop_body(phase,code):
    return {'reason':'STOP','phase':phase if phase in STOP_PHASES else 'stop',
            'code':code if code in STOP_CODES else 'UNEXPECTED'}

class Physical:
    """All effects are through the installed APIs; historical profile/slot untouched."""
    def __init__(self,root,config):
        import ctypes
        from datetime import datetime,timezone,timedelta
        need(sys.platform=='win32' and sys.flags.isolated and sys.flags.dont_write_bytecode and
             sys.getwindowsversion().build==19045 and not ctypes.windll.shell32.IsUserAnAdmin(),
             'ordinary installed Win10 required')
        self.root=root
        self.slot=root/'slots'/CANDIDATE
        slot=self.slot
        need(root.is_absolute() and root.resolve()==root and root.name=='MontaraV2Lab' and
             Path(sys.prefix).resolve()==slot/'venv' and Path(sys.executable).resolve()==slot/'venv/Scripts/python.exe',
             'physical slot')
        sealpath=slot/'installed.json'
        need(sealpath.stat().st_size<=8*1024*1024 and sha(sealpath)==SEAL,'physical seal')
        seal=json.loads(sealpath.read_bytes())
        paths=['venv/Scripts/python.exe','app/launch.py','app/companion_h3_2/native_fs.py',
               'app/companion_h3_2/local.py','app/companion_h3_3/client.py','app/companion_h3_3/credentials.py',
               'app/companion_h3_3/lifecycle.py','app/companion_h3_3/pairing.py']
        for p in paths:
            need(sha(slot/p)==seal['files'][p]['sha256'],'sealed entry changed')
        sys.path[:0]=[str(slot/'app/companion_h3_3'),str(slot/'app/companion_h3_2')]
        import native_fs
        import credentials as creds
        import lifecycle as life
        import client
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        need(Path(native_fs.__file__).resolve()==slot/'app/companion_h3_2/native_fs.py' and
             Path(creds.__file__).resolve()==slot/'app/companion_h3_3/credentials.py' and
             Path(life.__file__).resolve()==slot/'app/companion_h3_3/lifecycle.py','module origin')
        self.native,self.creds,self.life,self.client=native_fs,creds,life,client
        self.trust=root/'wan-trust/h310b'
        self.state=root/'state'
        self.profiles=root/'wan-profiles'
        self.folder=self.profiles/'h41-fer'
        self.export=root/'h41-export'
        historic=self.profiles/'h312-fer'
        previous=self.profiles/'h311-fer'
        for p in [root,slot,self.state,sealpath,root/'wan-trust',self.trust,self.trust/'profile.json',
                  self.state/'companion.lock',self.profiles,historic,historic/'profile.json',
                  historic/'g00000001',historic/'g00000001/active.json',previous,previous/'g00000001',previous/'g00000001/active.json',
                  *(slot/p for p in paths),*(self.trust/p for p in PINS)]:
            native_fs.verify_private(p)
        need((self.state/'companion.lock').stat().st_size==1,'historical lock')
        need(not os.path.lexists(self.folder) and not os.path.lexists(self.export),'existing H4.1 state; preserve')
        meta=life.read(life.private(self.trust),'profile.json')
        need(meta=={'format':1,'environment':ENV,'service_name':NAME,'service_port':PORT,
                    'recipe_commit':RECIPE,'candidate_sha256':CANDIDATE,
                    'anchors_sha256_der':{k:v[1] for k,v in PINS.items()}},'physical trust')
        self.endpoint,self.origin,self.close_at=binding_configuration(config,int(time.time()))
        self.host,port=self.endpoint.split(':')
        self.port=int(port)
        self.service=client.remote_service_option(NAME,PORT,self.endpoint)
        client.validate_remote_endpoint(self.host,self.port,service=self.service)
        for p,(pem,der) in PINS.items():
            path=self.trust/p
            need(path.stat().st_size<=4096 and sha(path)==pem,'PEM pin')
            cert=x509.load_pem_x509_certificate(path.read_bytes())
            need(cert.fingerprint(hashes.SHA256()).hex()==der and
                 cert.not_valid_before_utc<=datetime.now(timezone.utc) and
                 cert.not_valid_after_utc>datetime.fromtimestamp(self.close_at,timezone.utc)+timedelta(hours=24),
                 'CA pin or window')
        # Revoked scope is correlation only, not a credential or authority.
        active=life.read(life.private(historic/'g00000001'),'active.json')
        self.old=active['scope']
        oldcfg=life.read(life.private(historic),'profile.json')
        need(valid_scope(self.old) and self.old['origin']==self.origin and
             oldcfg['owner_context']=={k:self.old[k] for k in ('owner','project','origin','environment')},
             'historical project/owner mismatch')
        prior=life.read(life.private(previous/'g00000001'),'active.json')['scope']
        need(valid_scope(prior) and all(prior[k]==self.old[k] for k in ('owner','project','origin','environment')) and
             prior['device']!=self.old['device'],'historical scope mismatch')
        self.old_devices={prior['device'],self.old['device']}
        self.choice=None
        self.profile=None
        self.scope=None
        self.invite=None
        self.media=None
        self.avstate=None
        self.fixture=None
        self.record=self.read_candidate()

    def read_candidate(self):
        p=self.root/'updates'/RECIPE/'candidate.json'
        self.native.verify_private(p)
        need(p.stat().st_size<=1024**2,'candidate record bounds')
        r=json.loads(p.read_bytes(),object_pairs_hook=unique_pairs)
        need(r['archive_sha256']==CANDIDATE and r['installed_seal_sha256']==SEAL and
             r['recipe_commit']==RECIPE and r['recipe_tree']=='b0647da1db7ce0e4c4f1f0d28ec3ca9f224b0908' and
             r['core_commit']=='6814747b69349bb1c528c7648f0a54f171396c65' and r['layout']=='short-v1' and
             r['renderer_commit']==RENDERER and r['engine_commit']==ENGINE,'accepted candidate')
        return r

    def probe(self,body):
        stop_need(project_choice(body,self.old,self.origin),'SCOPE_MISMATCH')
        stop_need(self.close_at-int(time.time())>360,'PROBE_WINDOW')
        # Read-only preparation guard, including the existing stable lock.
        # No profile, credential or invitation is created by a probe.
        try:
            self.native.verify_private(self.state/'companion.lock')
            stop_need((self.state/'companion.lock').stat().st_size==1,'PROBE_LOCK')
            with self.life.installation_lock(self.life.private(self.state)):
                stop_need(not os.path.lexists(self.folder) and not os.path.lexists(self.export),
                          'PROFILE_EXISTS')
        except PhaseStop:
            raise
        except Exception:
            raise PhaseStop('PROBE_LOCK') from None
        stop_need(self.close_at-int(time.time())>360,'PROBE_WINDOW')
        self.choice=dict(body)

    def begin(self,invite):
        stop_need(self.close_at-int(time.time())>330,'INVITE_WINDOW')
        try:
            scope=self.creds.checked_invitation(invite,int(time.time()))
        except Exception:
            raise PhaseStop('INVITE_INVALID') from None
        stop_need(correlated_scope(scope,self.old,self.origin,self.choice,self.old_devices),'SCOPE_MISMATCH')
        stop_need(invite['expires_at']<self.close_at-30,'INVITE_WINDOW')
        # Same owner consent, native custody and journal as the accepted path.
        try:
            self.native.verify_private(self.state/'companion.lock')
            stop_need((self.state/'companion.lock').stat().st_size==1,'BEGIN_LOCK')
            with self.life.installation_lock(self.life.private(self.state)):
                stop_need(not os.path.lexists(self.folder) and not os.path.lexists(self.export),
                          'PROFILE_EXISTS')
                # Repeat temporal guard immediately before the first write.
                stop_need(self.close_at-int(time.time())>330,'INVITE_WINDOW')
                try:
                    scope2=self.creds.checked_invitation(invite,int(time.time()))
                except Exception:
                    raise PhaseStop('INVITE_INVALID') from None
                stop_need(scope2==scope,'SCOPE_MISMATCH')
                try:
                    self.native.make_private(self.folder)
                except Exception:
                    raise PhaseStop('PROFILE_CREATE') from None
                try:
                    self.profile=self.creds.CredentialProfile(self.folder,self.state,self.trust/'server-ca.pem',
                                                               self.trust/'client-ca.pem',self.service)
                    packet=self.profile.prepare(invite)
                except Exception:
                    raise PhaseStop('PROFILE_PREPARE') from None
        except PhaseStop:
            raise
        except Exception:
            raise PhaseStop('BEGIN_LOCK') from None
        self.scope,self.invite=scope,invite
        return packet

    def activate(self,bundle):
        need(self.close_at-int(time.time())>30,'window closing')
        with self.life.installation_lock(self.life.private(self.state)):
            complete(self.profile,self.invite,bundle,self.host,self.port,True,self.profile.now(),self.creds)
            _,scope=self.profile.selected()
            need(scope==self.scope,'active scope mismatch')
        self.invite=None
        return self.scope

    def peer(self):
        folder,scope=self.profile.selected()
        need(scope==self.scope,'profile changed')
        c=self.client.LifecycleClient(self.host,self.port,self.trust/'server-ca.pem',
              folder/'device.crt',folder/'device.key',scope,timeout=5,remote_service=self.service)
        c.hello()
        return c

    def fixture_info(self):
        from local import file_identity,regular,hash_stream
        marker=self.state/'continuation-v1.json'
        self.native.verify_private(marker)
        need(sha(marker)==self.record['recovery']['handoff_sha256'],'historical handoff changed')
        hand=self.life.read(self.life.private(self.state),'continuation-v1.json')
        need(hand['new_candidate']==OLD_H38 and re.fullmatch(r'[0-9a-f]{32}',hand['old_run']),'fixture handoff')
        bank=self.root/'experiment'/hand['old_run']/'originals'
        directory=self.life.private(bank)
        result=[]
        for name,kind in FIXTURE:
            p=bank/name
            self.native.verify_private(p)
            wanted=hand['history'][p.relative_to(self.root).as_posix()]
            with directory.open() as fd,regular(fd,name) as stream:
                info=os.fstat(stream.fileno())
                digest,size=hash_stream(stream,limit=32*1024**2)
                after=os.fstat(stream.fileno())
                need((digest,size,list(file_identity(stream)),info.st_mtime_ns)==
                     (wanted['sha256'],wanted['bytes'],wanted['identity'],wanted['mtime_ns']) and
                     (info.st_size,info.st_mtime_ns,info.st_ctime_ns)==
                     (after.st_size,after.st_mtime_ns,after.st_ctime_ns),'historical source changed')
            result.append((p,kind,digest,size))
        manifest=bank/'fixture-manifest.json'
        self.native.verify_private(manifest)
        need(manifest.stat().st_size<=1024**2 and
             sha(manifest)==hand['history'][manifest.relative_to(self.root).as_posix()]['sha256'],
             'fixture manifest changed')
        return result

    def prepare_av(self):
        # No render or network before explicit owner + local media consent.
        need(self.close_at-int(time.time())>300,'insufficient AV window')
        fixture=self.fixture_info()
        with self.life.installation_lock(self.life.private(self.state)):
            c=self.peer()
            state=self.life.State(self.state,self.scope,workspace_layout=self.life.SHORT_LAYOUT)
            need(not list(state.selections.path.iterdir()) and not list(state.attempts.path.iterdir()) and
                 not os.path.lexists(self.export),'new AV state required')
            self.native.make_private(self.export)
            state.destination(self.export,consent=True)
            rows=[]
            for path,kind,digest,size in fixture:
                sel=str(uuid4())
                local=state.selection(sel,path,kind,consent=True)
                need((local['sha256'],local['size_bytes'])==(digest,size),'selection changed')
                reg=state.register(c,sel)
                need(reg['revision']==1 and (reg['sha256'],reg['size_bytes'],reg['kind'])==(digest,size,kind),
                     'registered source mismatch')
                rows.append({k:reg[k] for k in ('kind','representation_id','revision','sha256','size_bytes')})
        self.media,self.avstate,self.fixture=rows,state,fixture
        return {'scope':self.scope,'representations':rows}

    def verify_tools(self):
        git=self.root/'git/cmd/git.exe'
        self.native.no_reparse(git)
        need(sha(git)=='177bc8a9af84fa3a400c694c975fda731d048279c074e1a93947ce8b067ebb48',
             'private git pin')
        env={k:v for k,v in os.environ.items() if not k.startswith(('GIT_','PYTHON','PIP_'))}
        env.update(GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL=os.devnull,GIT_OPTIONAL_LOCKS='0',
                   GIT_CONFIG_COUNT='1',GIT_CONFIG_KEY_0='core.autocrlf',GIT_CONFIG_VALUE_0='false')
        for label,revision,tree in (('renderer',RENDERER,'08d1f8698f105b3dd5d972880a15b810b751f55f'),
                                    ('engine',ENGINE,'6f128e48e8691b613e8694ef9de14386bbcb7cda')):
            folder=self.root/'checkouts'/label
            self.native.verify_private(folder)
            def run(*cmd):
                return subprocess.check_output([str(git),'-C',str(folder),*cmd],env=env,
                    stderr=subprocess.DEVNULL,timeout=60,text=True).strip()
            need(run('rev-parse','HEAD')==revision and run('rev-parse','HEAD^{tree}')==tree and
                 not run('status','--porcelain','--untracked-files=all'),'checkout changed')
        for name,(digest,size) in AV_PINS.items():
            p=self.root/'media'/name
            self.native.no_reparse(p)
            need(p.stat().st_size==size and sha(p)==digest and
                 Path(shutil.which(name) or '').resolve()==p,'private media binary changed')

    def run_av(self,body):
        from montara_core.adapters.zucker_engine import ZuckerEngineAdapter
        from local import verify_portable_receipt
        need(self.close_at-int(time.time())>300,'insufficient AV window')
        need(self.fixture_info()==self.fixture,'historical inputs changed')
        self.verify_tools()
        state=self.avstate
        ref,request=body['ref'],body['request_id']
        with self.life.installation_lock(self.life.private(self.state)):
            c=self.peer()
            rows=c.discover()
            need(len(rows)==1 and not list(state.attempts.path.iterdir()),'unexpected work/history')
            expected=exact_assignment(rows[0],body,self.media,self.scope)
            duration_ms=recipe_duration(expected['envelope']['snapshot'])
            # Validate full envelope using existing authority before execution.
            state.attempt(expected)
            need(self.close_at-int(time.time())>300,'insufficient AV window')
            adapter=ZuckerEngineAdapter(self.root/'checkouts/renderer',self.root/'checkouts/engine')
            adapter.preflight_native()
            # run_once may inspect the record just created, but no started or
            # verified marker exists. ExactClient fences its fresh discover.
            result=self.life.run_once(ExactClient(c,expected),state,adapter.execute)
            need(result is not None,'no result')
            record=self.life.exact_record(state,ref['id'])
            pub=state.publication(record['envelope']['max_candidate_bytes'])
            intent=pub.read_intent(ref['id'])
            status=c.status(ref)
            need(status['state']=='succeeded' and status['ref']==ref and status['request_id']==request,
                 'terminal status')
            receipt=c.read_receipt(ref,c.issue_receipt(ref,request))
            need(verify_portable_receipt(intent,receipt),'receipt mismatch')
            final=self.export/intent['filename']
            # Publication already verified native identity and bytes; check
            # the same local result and release marker, no second execution.
            need(Path(result)==final and final.is_file() and sha(final)==receipt['sha256'] and
                 final.stat().st_size==receipt['size_bytes'] and
                 self.life.read(state.reservations,ref['id']+'.released')=={'reason':'published'} and
                 not self.life.workspace_path(state,ref['id'],allow_cleaned=True).exists(),'publication incomplete')
        need(self.fixture_info()==self.fixture,'historical originals changed')
        # Read-only format verification of the NEW published result; no encode.
        probe=self.root/'media/ffprobe.exe'
        raw=subprocess.check_output([str(probe),'-v','error','-count_frames','-show_streams','-show_format','-of','json',str(final)],
                                    stderr=subprocess.DEVNULL,timeout=30)
        need(len(raw)<=1024**2,'probe bounds')
        info=json.loads(raw);v=[s for s in info['streams'] if s['codec_type']=='video'];a=[s for s in info['streams'] if s['codec_type']=='audio']
        need(len(v)==len(a)==1 and (v[0]['codec_name'],v[0]['width'],v[0]['height'],v[0]['avg_frame_rate'],int(v[0]['nb_read_frames']),a[0]['codec_name'])==
             ('h264',1920,1080,'30/1',duration_ms*30//1000,'aac') and abs(float(info['format']['duration'])-duration_ms/1000)<=1/30 and
             sha(final)==receipt['sha256'],'published audiovisual profile mismatch; preserve')
        self.output=final
        return {'scope':self.scope,'ref':ref,'receipt_sha256':hashlib.sha256(canonical(receipt)).hexdigest(),
                'output_sha256':receipt['sha256'],'output_bytes':receipt['size_bytes'],'status':'succeeded'}


class Ceremony:
    """Strict single-session finite state machine. STOP is irreversible here."""
    def __init__(self,physical,channel):
        self.p=physical
        self.channel=channel
        self.phase='idle'
        self.armed_until=None
        self.failure=None
    def waiting_stop(self,first_deadline):
        if time.time()>=self.p.close_at-5: return 'WINDOW_CLOSED'
        if self.phase in ('idle','info') and time.monotonic()>first_deadline: return 'HANDOFF_TIMEOUT'
        if self.phase=='ready' and time.time()>=self.p.close_at-330: return 'PROBE_WINDOW'
        if self.phase=='armed' and time.monotonic()>=self.armed_until: return 'PROBE_EXPIRED'
        return None
    def dispatch(self,packet):
        stop_need(fields(packet,('v','channel','type','body')) and type(packet['v']) is int and packet['v']==1 and
             packet['channel']==self.channel and type(packet['body']) is dict,'RPC_PROTOCOL')
        typ,body=packet['type'],packet['body']
        def reply(kind,b): return message(self.channel,kind,b)
        if typ=='info' and self.phase=='idle' and body=={}:
            self.phase='info'
            return reply('info',{'origin':self.p.origin,'destination':str(self.p.export),
                                 'device_label':'Companion Windows','mode':'initial','link_until':self.p.close_at-330})
        if typ=='ready' and self.phase=='info' and body=={}:
            self.phase='ready'
            return reply('ready',{})
        if typ=='probe':
            stop_need(self.phase=='ready' and fields(body,('challenge','owner','project')) and
                      all(type(body[k]) is str for k in body) and HEX.fullmatch(body['challenge']) and
                      UUID.fullmatch(body['owner']) and UUID.fullmatch(body['project']),'PROBE_STATE')
            self.p.probe(body)
            self.armed_until=time.monotonic()+20
            self.phase='armed'
            return reply('probe-ok',dict(body))
        if typ=='invite':
            stop_need(self.phase=='armed','PROBE_STATE')
            stop_need(time.monotonic()<self.armed_until,'PROBE_EXPIRED')
            self.phase='preparing'
            out=self.p.begin(body)
            self.phase='csr'
            return reply('csr',out)
        if typ=='certificate' and self.phase=='csr':
            self.phase='confirming'
            out=self.p.activate(body)
            self.phase='active'
            return reply('active',out)
        if typ=='prepare-av' and self.phase=='active' and body=={'scope':self.p.scope}:
            self.phase='registering'
            out=self.p.prepare_av()
            self.phase='media'
            return reply('media',out)
        if typ=='assignment' and self.phase=='media' and fields(body,ASSIGNMENT_FIELDS) and body['scope']==self.p.scope:
            self.phase='running'
            out=self.p.run_av(body)
            self.phase='result'
            return reply('result',out)
        if typ=='delivered' and self.phase=='result' and body=={}:
            self.phase='delivered'
            return reply('delivered',{})
        if typ=='stop' and body=={'reason':'STOP'} and self.phase not in ('running','result','delivered','stop'):
            self.failure=stop_body(self.phase,'OWNER_STOP')
            self.phase='stop'
            return reply('stop',self.failure)
        raise PhaseStop('RPC_PROTOCOL')


class Rpc:
    def __init__(self,key,channel,dispatch):
        self.key,self.channel,self.dispatch=key,channel,dispatch
        self.seq=0
        self.failed=False
        self.failure=None
    def exchange(self,seq,digest,raw):
        # Authenticate the raw bytes and consume sequence before effects.
        need(type(seq) is str and re.fullmatch(r'[1-9][0-9]{0,8}',seq) and int(seq)==self.seq+1 and
             type(digest) is str and HEX.fullmatch(digest) and
             hmac.compare_digest(mac(self.key,'request',seq,raw),digest),'RPC authentication')
        self.seq=int(seq)
        if self.failed:
            out=message(self.channel,'stop',self.failure)
        else:
            try:
                try:
                    packet=json.loads(raw,object_pairs_hook=unique_pairs)
                except Exception:
                    raise PhaseStop('RPC_PROTOCOL') from None
                out=self.dispatch(packet)
            except Exception as exc:
                self.failed=True
                # dispatch is the bound Ceremony method; no input-derived phase.
                phase=getattr(getattr(self.dispatch,'__self__',None),'phase','stop')
                self.failure=stop_body(phase,exc.code if isinstance(exc,PhaseStop) else 'UNEXPECTED')
                out=message(self.channel,'stop',self.failure)
        response=canonical(out)
        return response,mac(self.key,'response',seq,response)


class ExclusiveHTTP(HTTPServer):
    allow_reuse_address=False
    def handle_error(self,request,client_address):
        # BaseServer otherwise emits raw traceback and peer address.
        # Unauthenticated socket errors must not poison an active ceremony.
        pass
    def server_bind(self):
        if os.name=='nt':
            self.socket.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
        super().server_bind()


def handler(rpc,assets,script_hash=None):
    script_policy="'sha256-"+script_hash+"'" if script_hash else "'none'"
    class Handler(BaseHTTPRequestHandler):
        protocol_version='HTTP/1.0'
        def setup(self):
            super().setup()
            self.connection.settimeout(8)
        def log_message(self,*args): pass
        def exact(self,key,value):
            return self.headers.get_all(key,[])==[value]
        def output(self,status,raw,ctype='text/plain; charset=utf-8',signed=None):
            self.send_response(status)
            self.send_header('Content-Type',ctype)
            self.send_header('Content-Length',str(len(raw)))
            self.send_header('Cache-Control','no-store')
            self.send_header('Referrer-Policy','no-referrer')
            self.send_header('X-Content-Type-Options','nosniff')
            self.send_header('X-Frame-Options','DENY')
            self.send_header('Content-Security-Policy',"default-src 'none'; script-src "+script_policy+"; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
            if signed:self.send_header('X-Montara-Mac',signed)
            self.end_headers()
            self.wfile.write(raw)
        def local(self):
            return self.client_address[0]=='127.0.0.1' and self.exact('Host','127.0.0.1:'+str(self.server.server_port))
        def do_GET(self):
            if not self.local() or self.path not in assets:
                self.output(403,b'Unavailable');return
            data,ctype=assets[self.path]
            self.output(200,data,ctype)
        def do_POST(self):
            if not self.local() or self.path!='/rpc' or not self.exact('Origin','http://127.0.0.1:'+str(self.server.server_port)) or (
                not self.exact('Content-Type','application/json') or self.headers.get_all('Transfer-Encoding',[]) or
                self.headers.get_all('Cookie',[])):
                self.output(403,b'Unavailable');return
            lengths=self.headers.get_all('Content-Length',[])
            seq=self.headers.get_all('X-Montara-Seq',[])
            sig=self.headers.get_all('X-Montara-Mac',[])
            if len(lengths)!=1 or not re.fullmatch(r'[1-9][0-9]{0,5}',lengths[0]) or int(lengths[0])>MAX_RPC or len(seq)!=1 or len(sig)!=1:
                self.output(400,b'Unavailable');return
            try:
                raw=self.rfile.read(int(lengths[0]))
                need(len(raw)==int(lengths[0]),'incomplete request')
                response,signature=rpc.exchange(seq[0],sig[0],raw)
            except (ValueError,OSError):
                self.output(403,b'Unavailable');return
            try:
                self.output(200,response,'application/json',signature)
            except OSError:
                # A verified request may have had effects; no replay after loss.
                if not rpc.failed:
                    rpc.failed=True
                    phase=getattr(getattr(rpc.dispatch,'__self__',None),'phase','stop')
                    rpc.failure=stop_body(phase,'RPC_NETWORK')
        def do_OPTIONS(self):
            self.output(403,b'Unavailable')
    return Handler


def main():
    p=argparse.ArgumentParser(description='Montara Companion beta atendida')
    p.add_argument('--root',required=True,type=Path)
    p.add_argument('--origin',required=True)
    p.add_argument('--endpoint',required=True)
    p.add_argument('--close-at',required=True,type=int)
    p.add_argument('--approval',required=True)
    a=p.parse_args()
    need(a.approval=='FER_APPROVED_H41_RECIPE_SLICE','explicit FER/JM authorization')
    physical=Physical(a.root,{'endpoint':a.endpoint,'origin':a.origin,'close_at':a.close_at})
    key=secrets.token_bytes(32)
    channel=secrets.token_hex(32)
    ceremony=Ceremony(physical,channel)
    rpc=Rpc(key,channel,ceremony.dispatch)
    folder=Path(__file__).resolve().parent
    physical.native.verify_private(folder)
    for name in ('bridge.py','local.html','local.js'):
        physical.native.verify_private(folder/name)
    html=(folder/'local.html').read_bytes()
    script=(folder/'local.js').read_bytes()
    tag=b'<script src="/app.js" defer></script>'
    need(html.count(tag)==1 and b'</script' not in script.lower() and b'\r' not in script,'local page bounds')
    # One initial HTML response, inline pinned CSP script: no second GET that
    # could be served by a port-reuse attacker after the first page loaded.
    assets={'/':(html.replace(tag,b'<script>'+script+b'</script>'),'text/html; charset=utf-8')}
    script_hash=base64.b64encode(hashlib.sha256(script).digest()).decode('ascii')
    with ExclusiveHTTP(('127.0.0.1',0),handler(rpc,assets,script_hash)) as server:
        server.timeout=1
        # Capability never in a network request or HTTPS/OAuth URL. Browser
        # JS removes the loopback fragment immediately; never print the URL.
        url='http://127.0.0.1:'+str(server.server_port)+'/#'+key.hex()+'-'+channel
        need(webbrowser.open(url,new=1),'browser launch refused')
        print('H312_LOCAL_READY; Sigue la ventana de Montara. No cierres el proceso.',flush=True)
        # Bounded initial handoff and result delivery. No service left running.
        first_deadline=time.monotonic()+180
        delivery_deadline=None
        while not rpc.failed and ceremony.phase not in ('stop','delivered'):
            reason=ceremony.waiting_stop(first_deadline)
            if reason:
                ceremony.failure=stop_body(ceremony.phase,reason)
                break
            if ceremony.phase=='result':
                if delivery_deadline is None: delivery_deadline=time.monotonic()+20
                if time.monotonic()>delivery_deadline: break
            server.handle_request()
        if ceremony.phase in ('result','delivered'):
            print('H312_LOCAL_RESULT=PASS; Recibo y MP4 local verificados. Reproduccion humana pendiente.',flush=True)
            # Open only the newly published local result, no protocol data.
            try: os.startfile(str(physical.export))
            except OSError: print('H312_OPEN_FOLDER=NOT_OPENED; RESULT_PRESERVED',flush=True)
        else:
            failure=rpc.failure or ceremony.failure or stop_body(ceremony.phase,'UNEXPECTED')
            print('H312_STOP_PHASE='+failure['phase']+'; CODE='+failure['code']+'; PRESERVE; NO_RETRY; CONSULT_OWNER',flush=True)
            raise SystemExit(1)


if __name__=='__main__':
    try: main()
    except (Exception,KeyboardInterrupt) as exc:
        print('H312_STOP='+type(exc).__name__+'; PRESERVE; NO_RETRY',file=sys.stderr,flush=True)
        raise SystemExit(1) from None
