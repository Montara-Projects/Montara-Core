"""Only opt-in policy boundaries; no AV, renewal, package or physical replay."""
import unittest
from uuid import uuid4
from montara_core.domain.execution import stage_semantics
from montara_core.domain.companion import envelope_digest
from montara_core.domain.execution import snapshot_digest
from local import (frame_snapshot, validate_envelope, LocalError, SONG_FRAME_PROFILE,
                   SONG_CANDIDATE_BYTES, FRAME_CAPABILITY)
from credentials import leaf_validity_limit
from integrated_client import binding, SONG_MIX_PROFILE

class SongPolicyTests(unittest.TestCase):
    def snapshot(self):
        uid=lambda:str(uuid4())
        m,v=uid(),uid()
        return {"schema":2,"recipe_revision_id":uid(),"master_representation_id":m,
                "shots":[{"representation_id":v,"song_start_frame":0,"source_start_frame":180000,"frame_count":9000}],
                "profile":{"width":1920,"height":1080,"fps":30,"video_codec":"h264","audio_codec":"aac","container":"mp4"},
                "stage_semantics":stage_semantics(schema=2),
                "inputs":sorted([{"representation_id":m,"sha256":"a"*64,"size_bytes":115200044},
                                 {"representation_id":v,"sha256":"b"*64,"size_bytes":750000000}],key=lambda r:r["representation_id"])}
    def test_song_frame_limits_explicit(self):
        s=self.snapshot()
        with self.assertRaises(LocalError):frame_snapshot(s)
        self.assertEqual(frame_snapshot(s,full_song=True),9000)
        with self.assertRaises(LocalError):frame_snapshot(s,full_song=True,original_budget=700000000)
        s["shots"][0]["frame_count"]=23401
        with self.assertRaises(LocalError):frame_snapshot(s,full_song=True)
    def test_envelope_profile_and_bound_master(self):
        s=self.snapshot()
        scope={"operation":"export"}
        sources=[]
        for i in s["inputs"]:
            master=i["representation_id"]==s["master_representation_id"]
            row={**i,"revision":1,"kind":"audio" if master else "video","role":"derived-master" if master else "original"}
            if master:row["mix_binding"]={**i,"mix_revision_id":str(uuid4()),"mix_plan_sha256":"c"*64}
            sources.append(row)
        e={"schema":1,"protocol":1,"capability":FRAME_CAPABILITY,"profile":SONG_FRAME_PROFILE,"scope":scope,
           "request_id":"r","snapshot":s,"snapshot_sha256":snapshot_digest(s),"sources":sources,
           "max_candidate_bytes":SONG_CANDIDATE_BYTES}
        with self.assertRaises(LocalError):validate_envelope(e,envelope_digest(e),scope,"r",frame_enabled=True)
        self.assertEqual(validate_envelope(e,envelope_digest(e),scope,"r",frame_enabled=True,song_enabled=True),e)
        e["max_candidate_bytes"]-=1
        with self.assertRaises(LocalError):validate_envelope(e,envelope_digest(e),scope,"r",frame_enabled=True,song_enabled=True)
    def test_leaf_policy_and_master_limit(self):
        self.assertEqual(leaf_validity_limit("leaf-24h-v1"),86460)
        self.assertEqual(leaf_validity_limit("leaf-7d-v1"),604860)
        with self.assertRaises(Exception):leaf_validity_limit("unknown")
        b={"representation_id":str(uuid4()),"mix_revision_id":str(uuid4()),"mix_plan_sha256":"a"*64,
           "sha256":"b"*64,"size_bytes":299520044}
        with self.assertRaises(Exception):binding(b)
        self.assertEqual(binding(b,profile=SONG_MIX_PROFILE),b)

class SelectionContinuityTests(unittest.TestCase):
    def test_lost_third_registration_reuses_four_ids(self):
        import hashlib
        from pathlib import Path
        import tempfile
        from lifecycle import private, installation_lock, read
        from integrated_state import IntegratedState
        class Peer:
            song_enabled=True
            negotiated={"song.full.v1"}
            def __init__(self):self.rows={};self.calls=[];self.lost=False
            def register_original(self,sid,kind,digest,size):
                self.calls.append(sid)
                if sid not in self.rows:
                    self.rows[sid]={"representation_id":str(uuid4()),"location_id":str(uuid4()),
                         "revision":1,"sha256":digest,"size_bytes":size,"kind":kind,"role":"original"}
                if len(self.rows)==7 and not self.lost:
                    self.lost=True;raise RuntimeError("model lost third response")
                return self.rows[sid]
        scope={k:str(uuid4()) for k in ("owner","project","device")}
        scope.update(origin="https://montara.test",environment="h43-physical")
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp).resolve()
            for n in ("state","old","new","export"):(root/n).mkdir(mode=0o700)
            state=IntegratedState(root/"state",scope,workspace_layout="short-v1",frame_enabled=True,song_enabled=True)
            peer=Peer()
            with installation_lock(state.install):
                state.destination(root/"export",True)
                for i,kind in enumerate(("video","video","audio","audio")):
                    p=root/"old"/(str(i)+(".mp4" if kind=="video" else ".wav"))
                    p.write_bytes(bytes([i+1])*20)
                    sid=str(uuid4());state.selection(sid,p,kind,True);state.register(peer,sid)
                sources=[]
                for i,kind in enumerate(("video","video","audio","audio")):
                    p=root/"new"/(str(i)+(".mp4" if kind=="video" else ".wav"))
                    raw=bytes([i+10])*40;p.write_bytes(raw)
                    sources.append((p,kind,hashlib.sha256(raw).hexdigest(),len(raw)))
                with self.assertRaisesRegex(RuntimeError,"lost third"):
                    state.append_song_originals(sources,root/"export",peer)
                plan=read(state.root,"song-selection.json")
                ids=[r["selection_id"] for r in plan["selected"]]
                self.assertEqual(len(list(state.selections.path.glob("*.json"))),8)
                self.assertEqual(peer.calls[-3:],ids[:3])
                result=state.append_song_originals(sources,root/"export",peer)
                self.assertEqual(peer.calls[-2:],ids[2:])
                self.assertEqual(len(peer.rows),8)
                self.assertEqual([r["representation_id"] for r in result],
                                 [peer.rows[x]["representation_id"] for x in ids])
                self.assertEqual(read(state.root,"song-selection.json"),plan)

if __name__=="__main__":unittest.main()
