"""H3.9c owner-authorized recovery delta; real OIDC and mTLS, no AV.

The issuer fixture and clocks are explicitly synthetic. A restart of the
actual persisted CA/process is Efrain/QA's separate responsibility.
"""
from contextlib import closing
from hashlib import sha256
import sqlite3
import time
import unittest
from unittest.mock import patch

import test_companion_invitations as fixture
from montara_core.domain.companion import envelope_digest
from montara_core.bootstrap.channel import create_remote_channel_server
from uuid import uuid4


class RecoveryTests(unittest.TestCase):
    # Reuse fixture helpers, not its TestCase tests (unittest discovery).
    setUpClass=classmethod(fixture.InvitationTests.setUpClass.__func__)
    setUp=fixture.InvitationTests.setUp
    close_browser=fixture.InvitationTests.close_browser
    request_browser=fixture.InvitationTests.request_browser
    login=fixture.InvitationTests.login
    browser_post=fixture.InvitationTests.browser_post
    serve=fixture.InvitationTests.serve
    stop_channel=fixture.InvitationTests.stop_channel
    context=fixture.InvitationTests.context
    post=fixture.InvitationTests.post
    channel_post=fixture.InvitationTests.channel_post
    hello_body=fixture.InvitationTests.hello_body
    start=fixture.InvitationTests.start
    body=fixture.InvitationTests.body
    op=fixture.InvitationTests.op
    register=fixture.InvitationTests.register
    assignment=fixture.InvitationTests.assignment
    manifest=staticmethod(fixture.InvitationTests.manifest)
    build=fixture.InvitationTests.build
    invite=fixture.InvitationTests.invite
    local_request=fixture.InvitationTests.local_request
    issue=fixture.InvitationTests.issue
    materialize=fixture.InvitationTests.materialize
    activate=fixture.InvitationTests.activate
    discard_activation=fixture.InvitationTests.discard_activation
    link=fixture.InvitationTests.link

    def pending(self,invite):
        request,key,secret=self.local_request(invite)
        approved=self.issue(request)
        cert=self.materialize(approved,key)
        packet={"invitation_sha256":sha256(invite["invitation"].encode("ascii")).hexdigest(),
                "certificate_sha256":approved["certificate_sha256"],
                "scope":invite["scope"],"consent":True}
        return packet,cert,secret,approved

    def status(self,packet,**kwargs):
        return self.browser_post("invite-recovery-status",packet,**kwargs)

    def recover(self,packet,**kwargs):
        return self.browser_post("invite-recover",packet,**kwargs)

    def finish(self,invite):
        _,cert,secret,_=self.pending(invite)
        self.assertEqual(self.activate(invite,secret,cert)["scope"],invite["scope"])
        self.assertEqual(self.post("hello",self.hello_body(),cert)[1]["scope"],invite["scope"])
        return cert

    def authority_snapshot(self):
        tables=("channel_devices","channel_credentials","channel_assignments","companion_grants",
                "companion_deliveries","jobs","tasks","attempts","artifact_publications")
        with closing(sqlite3.connect(self.config.sqlite_path)) as db:
            return {table:db.execute("SELECT * FROM "+table+" ORDER BY 1").fetchall() for table in tables}

    def fresh_session(self):
        cookie,owner,context=self.login("owner-a",old_cookie=self.cookie_a)
        self.assertEqual(owner,self.owner_a)
        self.assertNotEqual(context,self.context_a)
        self.cookie_a,self.context_a=cookie,context

    def reopen_channel(self):
        # Reopen the same database and in-process listener; not an OS process
        # restart or CA persistence test.
        self.stop_channel()
        self.servers=[]
        self.core=self.build()
        self.remote_server=self.serve(create_remote_channel_server(
            self.core,*self.service_cert,self.client_ca[2],service_name=fixture.SERVICE,
            limits=fixture.FUNCTIONAL))

    def test_expired_uncertain_initial_recovers_reserved_device_without_duplicate(self):
        t=int(time.time())
        with patch("time.time",return_value=t-86400+20):
            original=self.invite()
            packet,candidate,secret,approved=self.pending(original)
            self.assertEqual(self.status(packet)["state"],"pending")
            self.recover(packet,status=403)
        self.fresh_session()
        # First recovery is requested shortly before leaf expiry, but long
        # after invitation expiry. The replacement TTL ends at leaf expiry.
        now=approved["expires_at"]-300
        with patch("time.time",return_value=now):
            # Trigger normal collection and reopen same DB; issued evidence
            # must survive beyond original invitation expiry.
            self.invite(project=self.project_b,cookie=self.cookie_b,context=self.context_b)
            self.reopen_channel()
            before=self.authority_snapshot()
            status=self.status(packet)
            self.assertEqual(status,{"scope":original["scope"],"certificate_sha256":candidate[2],
                "previous_fingerprint":None,"state":"unconfirmed","expires_at":approved["expires_at"]})
            self.activate(original,secret,candidate,status=403)
            self.assertEqual(self.post("hello",self.hello_body(),candidate)[0],403)
            self.start(candidate,status=403)
            self.status(packet,cookie=self.cookie_b,context=self.context_b,status=403)
            self.status({**packet,"scope":{**packet["scope"],"device":str(uuid4())}},status=403)
            self.status({**packet,"scope":{**packet["scope"],"environment":"other"}},status=403)
            self.recover({**packet,"certificate_sha256":"a"*64},status=403)
            self.recover({**packet,"invitation_sha256":"b"*64},status=403)
            self.recover({**packet,"consent":False},status=403)
            self.recover(packet,context=self.context_b,status=409)
            lost=self.recover(packet)
            self.assertEqual(lost["scope"],original["scope"])
            self.recover(packet,status=403)
            self.assertEqual(self.authority_snapshot(),before)
        # Lost recovery invitation is not replayed; after its TTL a new one
        # reserves precisely the same UUID. The old invite cannot activate.
        with patch("time.time",return_value=lost["expires_at"]):
            replacement=self.recover(packet)
            self.assertEqual(replacement["scope"],original["scope"])
            self.assertNotEqual(replacement["invitation"],lost["invitation"])
            new=self.finish(replacement)
            self.status(packet,status=403)
            self.recover(packet,status=403)
            self.assertEqual(self.post("hello",self.hello_body(),new)[1]["scope"],original["scope"])
            with closing(sqlite3.connect(self.config.sqlite_path)) as db:
                self.assertEqual(db.execute("SELECT id FROM channel_devices").fetchall(),[(original["scope"]["device"],)])
                self.assertEqual(db.execute("SELECT count(*) FROM remote_issued_keys").fetchone(),(2,))
                self.assertEqual(db.execute("PRAGMA user_version").fetchone(),(10,))
        with patch("time.time",return_value=lost["expires_at"]-1):
            self.status(packet,status=403)

    def test_confirmed_rotation_expired_recovers_same_attempt_and_receipt(self):
        t=int(time.time())
        with patch("time.time",return_value=t-86400+20):
            scope,old,_=self.link()
            self.a=old
            ref,req=self.assignment(scope)
            old_grant=self.op("issue-execution",ref=ref,request_id=req)
            env=old_grant["envelope"]
            digest=envelope_digest(env)
            self.op("authorize-execution",ref=ref,grant=old_grant["grant"],envelope_sha256=digest)
            original=self.invite(rotate=scope["device"])
            packet,candidate,secret,approved=self.pending(original)
            self.discard_activation(original,secret,candidate)
            self.assertEqual(self.status(packet)["state"],"confirmed")
            self.recover(packet,status=403) # original invitation not yet expired
        self.fresh_session()
        with patch("time.time",return_value=approved["expires_at"]):
            # Candidate has expired in Core's clock; no successful hello.
            self.assertEqual(self.post("hello",self.hello_body(),candidate)[0],403)
            self.assertEqual(self.post("hello",self.hello_body(),old)[0],403)
            other,other_cert,_=self.link(self.project_b,cookie=self.cookie_b,context=self.context_b)
            self.reopen_channel()
            before=self.authority_snapshot()
            state=self.status(packet)
            self.assertEqual(state["state"],"confirmed")
            self.assertEqual(state["previous_fingerprint"],old[2])
            self.assertEqual(state["expires_at"],approved["expires_at"])
            replacement=self.recover(packet)
            self.assertEqual(replacement["scope"],scope)
            self.recover(packet,status=403)
            self.assertEqual(self.authority_snapshot(),before)
            new=self.finish(replacement)
            self.status(packet,status=403)
            self.recover(packet,status=403)
            self.assertEqual(self.op("discover",new)["assignments"][0]["ref"],ref)
            self.op("authorize-execution",new,status=409,ref=ref,grant=old_grant["grant"],
                    envelope_sha256=digest)
            fresh=self.op("issue-execution",new,ref=ref,request_id=req)
            self.assertEqual(fresh["envelope"],env)
            receipt=self.op("commit",new,ref=ref,grant=fresh["grant"],envelope_sha256=digest,
                           candidate_manifest=self.manifest(ref,env),location_id=str(uuid4()))
            token=self.op("issue-receipt",new,ref=ref,request_id=req)["grant"]
            self.assertEqual(self.op("read-receipt",new,ref=ref,grant=token),receipt)
            self.assertEqual(self.post("hello",self.hello_body(),other_cert)[1]["scope"],other)
            with closing(sqlite3.connect(self.config.sqlite_path)) as db:
                self.assertEqual(db.execute("SELECT count(*) FROM channel_devices").fetchone(),(2,))
                self.assertEqual(db.execute("SELECT count(*) FROM companion_deliveries WHERE receipt IS NOT NULL").fetchone(),(1,))
                self.assertEqual(db.execute("SELECT count(*) FROM attempts").fetchone(),(1,))
                self.assertEqual(db.execute("SELECT count(*) FROM artifact_publications").fetchone(),(0,))

    def test_unconfirmed_rotation_preserves_predecessor_and_revocation_stops_recovery(self):
        t=int(time.time())
        with patch("time.time",return_value=t-300):
            scope,old,_=self.link()
            self.a=old
            ref,req=self.assignment(scope)
            issued=self.op("issue-execution",ref=ref,request_id=req)
            env=issued["envelope"]
            receipt=self.op("commit",ref=ref,grant=issued["grant"],envelope_sha256=envelope_digest(env),
                            candidate_manifest=self.manifest(ref,env),location_id=str(uuid4()))
            original=self.invite(rotate=scope["device"])
            packet,candidate,secret,approved=self.pending(original)
            self.assertEqual(self.status(packet)["state"],"pending")
        with patch("time.time",return_value=original["expires_at"]):
            before=self.authority_snapshot()
            status=self.status(packet)
            self.assertEqual(status["state"],"unconfirmed")
            self.assertEqual(status["previous_fingerprint"],old[2])
            self.assertEqual(self.post("hello",self.hello_body(),old)[0],200)
            self.activate(original,secret,candidate,status=403)
            replacement=self.recover(packet)
            self.assertEqual(self.authority_snapshot(),before)
            new=self.finish(replacement)
            self.assertEqual(self.post("hello",self.hello_body(),old)[0],403)
            grant=self.op("issue-receipt",new,ref=ref,request_id=req)["grant"]
            self.assertEqual(self.op("read-receipt",new,ref=ref,grant=grant),receipt)
            self.status(packet,status=403)
            pending=self.invite(rotate=scope["device"])
            denied,_,_,_=self.pending(pending)
            self.browser_post("revoke",{"device_id":scope["device"],"consent":True})
            self.status(denied,status=403)
            self.recover(denied,status=403)

    def test_missing_evidence_and_issuance_budget_fail_closed(self):
        original=self.invite()
        packet,candidate,secret,approved=self.pending(original)
        # Pre-existing ledger without original invitation scope cannot be
        # reconstructed. Simulate an old H3.9b collector only in this fixture.
        with patch("time.time",return_value=original["expires_at"]):
            with closing(sqlite3.connect(self.config.sqlite_path)) as db,db:
                db.execute("DELETE FROM remote_invitations WHERE code_hash=?",(packet["invitation_sha256"],))
            self.status(packet,status=403)
            self.recover(packet,status=403)
            self.start(candidate,status=403)
            first=self.invite()
            request,_,_=self.local_request(first)
            # Exercise cap boundary with small injected constant; no 4096
            # gratuitous signatures. Production constant verified below.
            with patch("montara_core.adapters.sqlite_invitations.MAX_ISSUED_KEYS",1):
                self.invite(status=403)
                self.issue(request,status=403)
            self.assertEqual(self.issuer.signatures,1)
            with closing(sqlite3.connect(self.config.sqlite_path)) as db:
                self.assertEqual(db.execute("SELECT count(*) FROM remote_issued_keys").fetchone(),(1,))
                self.assertEqual(db.execute("SELECT count(*) FROM channel_devices").fetchone(),(0,))
        from montara_core.application.invitations import MAX_ISSUED_KEYS
        self.assertEqual(MAX_ISSUED_KEYS,4096)
