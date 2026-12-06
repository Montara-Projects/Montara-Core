"""H4.1 differential: real SQLite/Core/HTTP owner reads and snapshots.
No AV, physical device, public network, TLS or prior gate replay. The device
fingerprint is a synthetic *already authenticated* input to ChannelService.
"""
from hashlib import sha256
from http.client import HTTPConnection
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

from montara_core.api.authenticated import create_authenticated_server, SESSION
from montara_core.application.identity import AuthenticationService, OIDCSettings
from montara_core.bootstrap.config import Config
from montara_core.bootstrap.core import build_core
from montara_core.domain.channel import CAPABILITIES, LIFECYCLE
from montara_core.domain.execution import OutputProfile, Shot, snapshot_document, snapshot_digest

ORIGIN = "https://owner.test"
ENV = "montara-wan-h310b"
ISSUER = "https://issuer.test"
A, B = "a"*64, "b"*64
CAPS = sorted(CAPABILITIES | {LIFECYCLE})


class SyntheticProvider:
    # AuthenticationService and owner HTTP adapter are real; IdP is a double.
    def authorization_url(self, state, nonce, challenge):
        return ISSUER+"/auth?state="+state

    def exchange(self, code, verifier, nonce):
        return ISSUER, code


class EditableRecipeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        settings = OIDCSettings(ISSUER, ISSUER+"/auth", ISSUER+"/token",
            ISSUER+"/jwks", "synthetic-client", root/"unused", ORIGIN)
        self.core = build_core(Config(sqlite_path=root/"core.db", oidc=settings),
            enable_companion=True, enable_channel=True, pairing_environment=ENV,
            enable_lifecycle=True)
        self.auth = AuthenticationService(self.core.identity, SyntheticProvider())
        self.browser = create_authenticated_server(0, ORIGIN, self.core, self.auth)
        thread = threading.Thread(target=self.browser.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.close, thread)
        self.a, self.b = self.login("a"), self.login("b")
        self.project = self.core.projects.create_project(self.a[1], "editable").id
        self.foreign = self.core.projects.create_project(self.b[1], "foreign").id
        self.scope = self.pair(A, self.a, self.project)
        self.other = self.pair(B, self.b, self.foreign)
        self.media = [self.register(A, kind, i) for i, kind in enumerate(("video","video","audio"))]
        self.foreign_camera = self.register(B, "video", 3)["representation_id"]

    def close(self, thread):
        self.browser.shutdown()
        thread.join(5)
        self.browser.server_close()

    def login(self, subject):
        pending, url = self.auth.begin()
        token = self.auth.complete(pending, parse_qs(urlsplit(url).query)["state"][0], subject)
        session = self.auth.session(token)
        return token, session.account, session.context

    def http(self, path, *, who=None, body=None, status=200, unauth=False):
        who = self.a if who is None else who
        headers = {"Host": urlsplit(ORIGIN).netloc}
        if not unauth:
            headers["Cookie"] = SESSION+"="+who[0]
        if body is not None:
            headers.update({"Origin": ORIGIN, "Content-Type": "application/json"})
            body = json.dumps({**body,"session_context":who[2]}).encode()
        with_conn = HTTPConnection("127.0.0.1", self.browser.server_port, timeout=5)
        try:
            with_conn.request("POST" if body is not None else "GET", path, body=body, headers=headers)
            res = with_conn.getresponse()
            raw = res.read()
            self.assertEqual(res.status, status, (path,raw))
            self.assertEqual(res.headers["Cache-Control"], "no-store")
            if status == 200:
                self.assertEqual(res.headers["X-Montara-Session-Context"], who[2])
            return json.loads(raw)
        finally:
            with_conn.close()

    def post(self, op, body, **kwargs):
        return self.http("/api/companion/"+op, body=body, **kwargs)

    def pair(self, cert, who, project):
        # Setup only: already-tested pairing operations, no repeated gate.
        start = self.core.channel.dispatch(cert, "pair-start", {"nonce":str(uuid4())})
        self.post("pair-preview", {"code":start["code"]}, who=who)
        approved = self.post("pair-approve", {"code":start["code"],"fingerprint":start["fingerprint"],
            "project_id":project,"consent":True,"rotate_device_id":None}, who=who)
        result = self.core.channel.dispatch(cert, "pair-confirm", {"nonce":str(uuid4()),
            "code":start["code"],"confirmation":approved["confirmation"]})
        return result["scope"]

    def device(self, cert, op, **body):
        return self.core.channel.dispatch(cert, op, {"nonce":str(uuid4()),"protocol":1,
            "capabilities":CAPS,"issued_at":int(time.time()),**body})

    def register(self, cert, kind, index):
        payload = ("synthetic-"+str(index)).encode()
        return self.device(cert, "register-original", selection_id=str(uuid4()),kind=kind,
            role="original",sha256=sha256(payload).hexdigest(),size_bytes=len(payload),consent=True)

    def save(self, expected, shots, status=200, who=None):
        return self.post("save-recipe", {"project_id":self.project,"expected_revision":expected,
            "master":self.media[2]["representation_id"],"shots":shots,"consent":True},status=status,who=who)

    def shots(self, second=False):
        if second:
            # One selected camera; nonzero offsets and different order/length.
            b = self.media[1]["representation_id"]
            return [{"representation_id":b,"start_ms":1300,"end_ms":2400},
                    {"representation_id":b,"start_ms":100,"end_ms":900}]
        return [{"representation_id":self.media[0]["representation_id"],"start_ms":0,"end_ms":1000}]

    def job(self, recipe, key, status=200):
        return self.post("create-job", {"project_id":self.project,"key":key,
            "recipe_id":recipe["id"],"consent":True},status=status)

    def discover(self, job, key):
        ref = self.post("claim", {"job_id":job["id"],"consent":True})
        self.post("assign", {"device_id":self.scope["device"],"ref":ref,"request_id":key,"consent":True})
        rows = self.device(A, "discover")["assignments"]
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]["ref"], ref)
        self.assertEqual(rows[0]["request_id"], key)
        self.assertEqual(self.device(B,"discover")["assignments"],[])
        return rows[0]["envelope"]

    def assert_snapshot(self, recipe, envelope):
        ids = {recipe["master_representation_id"],*(s["representation_id"] for s in recipe["shots"])}
        inputs = [{k:m[k] for k in ("representation_id","sha256","size_bytes")} for m in self.media if m["representation_id"] in ids]
        expected = snapshot_document(recipe["id"],recipe["master_representation_id"],
            tuple(Shot(**s) for s in recipe["shots"]),OutputProfile(),inputs)
        self.assertEqual(envelope["snapshot"],expected)
        self.assertEqual(envelope["snapshot_sha256"],snapshot_digest(expected))
        self.assertEqual({s["representation_id"] for s in envelope["sources"]},ids)

    def test_second_revision_reopen_and_exact_assignment(self):
        latest = "/api/projects/"+self.project+"/recipe"
        self.assertIsNone(self.http(latest))
        self.http(latest,who=self.b,status=404)
        self.http(latest,unauth=True,status=401)
        first = self.save(None,self.shots())
        path1 = "/api/recipes/"+first["id"]
        self.assertEqual(self.http(path1),first)
        self.assertEqual(self.http(latest),first)
        second = self.save(first["id"],self.shots(True))
        self.assertEqual((second["revision"],second["parent_id"]),(2,first["id"]))
        self.assertNotEqual(first["id"],second["id"])
        self.assertEqual(self.http(path1),first)
        self.assertEqual(self.http(latest),second)
        self.assertEqual(self.http("/api/recipes/"+second["id"]),second)
        self.http(path1,who=self.b,status=404)
        self.http("/api/jobs/"+str(uuid4()),status=404)
        self.save(first["id"],self.shots(),status=409)
        self.save(second["id"],[{"representation_id":self.foreign_camera,"start_ms":0,"end_ms":1000}],status=404)
        self.save(second["id"],[{**self.shots()[0],"end_ms":1033}],status=400)
        self.assertEqual(self.http(latest),second)
        self.job(first,"h41-obsolete",status=409)
        job = self.job(second,"h41-current")
        self.assertEqual(self.job(second,"h41-current"),job)
        self.job(first,"h41-current",status=409)
        self.assert_snapshot(second,self.discover(job,"h41-current"))
        print("SECOND_REOPEN_EXACT=PASS STALE_EDIT=DENIED FOREIGN_MEDIA=DENIED GRID_NO_ROUNDING=PASS SNAPSHOT_SUBSET=PASS",flush=True)

    def test_existing_job_keeps_historical_snapshot(self):
        first = self.save(None,self.shots())
        existing = self.job(first,"h41-existing")
        second = self.save(first["id"],self.shots(True))
        self.assertEqual(self.job(first,"h41-existing"),existing)
        self.job(first,"h41-new-old",status=409)
        self.assertEqual(self.http("/api/recipes/"+first["id"]),first)
        self.assertEqual(self.http("/api/projects/"+self.project+"/recipe"),second)
        self.assert_snapshot(first,self.discover(existing,"h41-existing"))
        print("EXISTING_JOB_HISTORICAL_SNAPSHOT=PASS NEW_STALE_JOB=DENIED",flush=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
