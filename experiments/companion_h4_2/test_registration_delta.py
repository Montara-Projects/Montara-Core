"""H4.2 registration delta: real local State and Core/SQLite.
Only the already-authenticated TLS boundary/profile selection are doubled.
No browser, DSP, media decoding, adapter admission or previous gate replay.
"""
from hashlib import sha256
from pathlib import Path
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

import test_h41_editable_recipe as fixture
from client import LifecycleClient,TLSMetadataTransport,ChannelError,FRAME_CAPABILITY,ALL_CAPS,LIFECYCLE
from composition import IntegratedCeremony
from integrated_client import IntegratedClient,MIX_CAP
from montara_core.api.authenticated import create_authenticated_server
from montara_core.application.identity import AuthenticationService,OIDCSettings
from montara_core.bootstrap.config import Config
from montara_core.bootstrap.core import build_core
from montara_core.domain.jobs import TransitionError

class RegistrationTest(unittest.TestCase):
    close=fixture.EditableRecipeTests.close
    login=fixture.EditableRecipeTests.login
    http=fixture.EditableRecipeTests.http
    post=fixture.EditableRecipeTests.post
    pair=fixture.EditableRecipeTests.pair

    def test_composition_four_and_legacy_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            settings=OIDCSettings(fixture.ISSUER,fixture.ISSUER+"/auth",fixture.ISSUER+"/token",
                fixture.ISSUER+"/jwks","synthetic-client",root/"unused",fixture.ORIGIN)
            self.core=build_core(Config(sqlite_path=root/"core.db",oidc=settings),
                enable_companion=True,enable_channel=True,pairing_environment="h42-lab",
                enable_lifecycle=True,enable_frame_recipes=True,enable_mix=True)
            self.auth=AuthenticationService(self.core.identity,fixture.SyntheticProvider())
            self.browser=create_authenticated_server(0,fixture.ORIGIN,self.core,self.auth)
            thread=threading.Thread(target=self.browser.serve_forever,daemon=True)
            thread.start()
            try:
                self.a,self.b=self.login("a"),self.login("b")
                project=self.core.projects.create_project(self.a[1],"registration").id
                other=self.core.projects.create_project(self.b[1],"legacy").id
                scope=self.pair(fixture.A,self.a,project)
                legacy_scope=self.pair(fixture.B,self.b,other)
                for name in ("state","export","sources"):
                    (root/name).mkdir(mode=0o700)
                sources=[]
                for i,kind in enumerate(("video","video","audio","audio")):
                    path=root/"sources"/(str(i)+(".mp4" if kind=="video" else ".wav"))
                    data=("metadata-fixture-"+str(i)).encode()
                    path.write_bytes(data);path.chmod(0o600)
                    sources.append((path,kind,sha256(data).hexdigest(),len(data)))
                cutoff=int(time.time())+600
                physical=SimpleNamespace(scope=scope,profile=SimpleNamespace(selected=lambda:(root,scope)),
                    state=root/"state",export=root/"export",host="127.0.0.1",port=1,trust=root,
                    service=None,close_at=cutoff)
                def no_admit():
                    raise AssertionError("frame adapter must not be admitted during registration")
                ceremony=IntegratedCeremony(None,SimpleNamespace(p=physical,channel="synthetic",phase="active"),
                    sources=sources,frame_adapter=SimpleNamespace(admit=no_admit),mix_worker=None)
                seen=[]
                def exchange(client,operation,payload,**kwargs):
                    seen.append((client.expected_scope,operation,dict(payload)))
                    cert=fixture.A if client.expected_scope==scope else fixture.B
                    return self.core.channel.dispatch(cert,operation,{**payload,"nonce":str(uuid4())})
                args=("127.0.0.1",1,root/"ca",root/"cert",root/"key")
                with patch.object(TLSMetadataTransport,"__init__",return_value=None), \
                     patch.object(TLSMetadataTransport,"_exchange",exchange):
                    rows=ceremony._prepare()["representations"]
                    self.assertEqual(len({r["representation_id"] for r in rows}),4)
                    self.assertEqual([(r["kind"],r["sha256"],r["size_bytes"]) for r in rows],
                                     [(k,h,n) for _,k,h,n in sources])
                    expected=set(ALL_CAPS)|{LIFECYCLE,MIX_CAP}
                    self.assertEqual([op for _,op,_ in seen],["hello"]+["register-original"]*4)
                    for _,op,body in seen:
                        self.assertEqual(set(body["capabilities"]),expected)
                        self.assertNotIn(FRAME_CAPABILITY,body["capabilities"])
                        if op=="register-original":self.assertIs(body["consent"],True)
                    self.assertFalse(ceremony.slice.frame.client.negotiated)
                    mix=IntegratedClient(*args,scope,mix_enabled=True,close_at=cutoff)
                    with self.assertRaises(ChannelError):
                        mix.register_original(str(uuid4()),"audio","e"*64,1)
                    mix.hello()
                    with self.assertRaises(TransitionError):
                        mix.register_original(str(uuid4()),"audio","e"*64,1)
                    legacy=LifecycleClient(*args,legacy_scope);legacy.hello()
                    for i in range(3):
                        legacy.register_original(str(uuid4()),"audio",str(i)*64,1)
                    with self.assertRaises(TransitionError):
                        legacy.register_original(str(uuid4()),"audio","e"*64,1)
                    self.assertNotIn(MIX_CAP,seen[-1][2]["capabilities"])
                    off=IntegratedClient(*args,legacy_scope,mix_enabled=False,close_at=cutoff)
                    off.hello()
                    with self.assertRaises(TransitionError):
                        off.register_original(str(uuid4()),"audio","e"*64,1)
                    self.assertNotIn(MIX_CAP,seen[-1][2]["capabilities"])
                    mix.close_at=int(time.time())
                    before=len(seen)
                    with self.assertRaises(ChannelError):
                        mix.register_original(str(uuid4()),"audio","e"*64,1)
                    self.assertEqual(len(seen),before)
                print("FOUR_ORIGINALS_REAL_CORE=PASS MIX_NO_FRAME=PASS LEGACY_LIMIT_3=PASS MIX_LIMIT_4=PASS UNNEGOTIATED_AND_CUTOFF=DENIED AV=0")
            finally:
                self.close(thread)

if __name__=="__main__":
    unittest.main(verbosity=2)
