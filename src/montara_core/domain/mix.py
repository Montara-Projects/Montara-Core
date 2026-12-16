"""Private versioned MIX metadata contract; never processes media or trusts paths."""
import math
from montara_core.domain.execution import canonical_json, snapshot_digest
from montara_core.domain.projects import InvalidValue, validate_id

MIX_CAPABILITY = "mix.pcm.v1"
MIX_PROFILE = "mix-pcm-lab-v1"
SONG_PROFILE = "mix-pcm-song-v1"
SONG_MAX_SECONDS = 780
SONG_MAX_MIX_BYTES = 320 * 1024**2
SONG_MAX_WAV_BYTES = 2**32 - 1
MIXER_PIN = "f15ff91c1b80fc5f157099dcd9451d958d553ae6"
WRAPPER_PIN = "7113fd2801558cc31bf9b2c1bfab360c7faa40ca"
MASTER_POLICY = "v1-automatic-no-reference-target-minus15"
MAX_MIX_BYTES = 32 * 1024**2
MAX_MIX_REVISIONS = 8
TRACK_FIELDS = {"representation_id","offset_samples","role","fader_db","mute"}
ROLES = {"bass","keys","guitar_electric","synth","vocal"}

def need(ok):
    if not ok:
        raise InvalidValue("invalid MIX metadata")

def fields(obj, keys):
    need(type(obj) is dict and set(obj)==set(keys))

def integer(v, lo, hi):
    need(type(v) is int and lo<=v<=hi)

def number(v,lo,hi):
    need(type(v) in (int,float) and lo<=v<=hi and math.isfinite(v))

def sha(v):
    need(type(v) is str and len(v)==64 and all(c in "0123456789abcdef" for c in v))

def mix_max_bytes(profile):
    need(profile in (MIX_PROFILE, SONG_PROFILE))
    return SONG_MAX_MIX_BYTES if profile == SONG_PROFILE else MAX_MIX_BYTES


def controls(track, *, profile=MIX_PROFILE):
    mix_max_bytes(profile)
    fields(track, TRACK_FIELDS)
    validate_id(track["representation_id"])
    integer(track["offset_samples"],-48000*86400,48000*86400)
    need((profile == SONG_PROFILE or track["offset_samples"]%48==0) and type(track["role"]) is str and track["role"] in ROLES)
    number(track["fader_db"],-60,12)
    need(type(track["mute"]) is bool)
    gain=track["fader_db"]
    return {**track,"fader_db":int(gain) if gain==int(gain) else gain}

def window(start,count, *, profile=MIX_PROFILE):
    mix_max_bytes(profile)
    integer(start,0,48000*86400)
    integer(count,1600 if profile == SONG_PROFILE else 48000,48000*(SONG_MAX_SECONDS if profile == SONG_PROFILE else 60))
    need(count%1600==0 and (profile == SONG_PROFILE or (start%48==0 and count%48==0)))
    if profile == SONG_PROFILE:
        need(start+count<=48000*86400)

def make_plan(revision,start,count,tracks, *, profile=MIX_PROFILE):
    validate_id(revision)
    window(start,count,profile=profile)
    need(type(tracks) is list and len(tracks)==2)
    result=[]
    for track in tracks:
        fields(track, TRACK_FIELDS|{"sha256","size_bytes"})
        values=controls({k:track[k] for k in TRACK_FIELDS},profile=profile)
        sha(track["sha256"])
        integer(track["size_bytes"],1,SONG_MAX_WAV_BYTES if profile == SONG_PROFILE else MAX_MIX_BYTES)
        result.append({**values,"sha256":track["sha256"],"size_bytes":track["size_bytes"]})
    result.sort(key=lambda t:t["representation_id"])
    need(result[0]["representation_id"]!=result[1]["representation_id"])
    return {"schema":1,"profile":profile,"mix_revision_id":revision,"mixer_revision":MIXER_PIN,
            "wrapper_revision":WRAPPER_PIN,"sample_rate":48000,"song_start_sample":start,"sample_count":count,
            "tracks":result,"master_policy":MASTER_POLICY}

def validate_plan(plan,digest):
    fields(plan,{"schema","profile","mix_revision_id","mixer_revision","wrapper_revision",
                 "sample_rate","song_start_sample","sample_count","tracks","master_policy"})
    sha(digest)
    want=make_plan(plan["mix_revision_id"],plan["song_start_sample"],plan["sample_count"],plan["tracks"],profile=plan["profile"])
    need(canonical_json(want)==canonical_json(plan) and snapshot_digest(plan)==digest)

def validate_master(manifest,plan,digest):
    validate_plan(plan,digest)
    fields(manifest,{"schema","profile","mix_revision_id","mix_plan_sha256","mixer_revision",
                     "wrapper_revision","master","meter","applied_controls_sha256"})
    for k in ("schema","profile","mix_revision_id","mixer_revision","wrapper_revision"):
        need(type(manifest[k]) is type(plan[k]) and manifest[k]==plan[k])
    need(manifest["mix_plan_sha256"]==digest)
    sha(manifest["applied_controls_sha256"])
    master=manifest["master"]
    fields(master,{"sha256","size_bytes","sample_rate","channels","frames","sample_width","codec"})
    sha(master["sha256"])
    for k,v in (("sample_rate",48000),("channels",2),("frames",plan["sample_count"])):
        need(type(master[k]) is int and master[k]==v)
    # Native final WAV. FLOAT is NOT PCM24 and needs the admitted AV verifier.
    need(type(master["sample_width"]) is int and
         (master["sample_width"],master["codec"]) in ((3,"pcm_s24le"),(4,"pcm_f32le")))
    integer(master["size_bytes"],master["frames"]*2*master["sample_width"]+44,mix_max_bytes(plan["profile"]))
    meter=manifest["meter"]
    fields(meter,{"integrated_lufs","true_peak_dbfs","target_lufs","ceiling_dbfs"})
    for v in meter.values():
        need(type(v) in (int,float) and -10000<=v<=10000 and math.isfinite(v))
    need(meter["target_lufs"]==-15 and meter["ceiling_dbfs"]==-1 and meter["true_peak_dbfs"]<=-1)
    return master

def is_mix(document):
    return document.get("profile") in (MIX_PROFILE, SONG_PROFILE)
