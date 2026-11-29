from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from harness import (Authority, CAPS, LocalHarness, Rejected, Request,
                     Scope, Source, TransferLedger, digest, negotiate)


class ContractTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "camera.fixture"
        self.data = b"A" * 65536 + b"middle" + b"Z" * 65536
        self.path.write_bytes(self.data)
        self.scope = Scope("device", "https://example.invalid", "v2", "owner",
                           "project", "job", "task", "attempt", 1)
        self.source = Source("rep", "rev", "original", digest(self.data), len(self.data))
        self.request = Request(self.scope, "request", digest(b"recipe"), (self.source,))
        self.authority = Authority()
        self.authority.activate(self.request)
        self.token = self.authority.issue(self.request, 100)
        self.transport = TransferLedger()
        self.local = LocalHarness(self.authority, self.scope,
                                  {("rep", "rev"): self.path}, self.transport)
        self.local.handshake(1, 1, CAPS, CAPS)
        self.now = 10

    def run_job(self, request=None, token=None, before_publish=lambda: None):
        return self.local.run(request or self.request, token or self.token,
                              lambda: self.now, before_publish)

    def authorize_fixture(self, request):
        # Independent synthetic authority for a different test fixture.
        self.authority = Authority()
        self.authority.activate(request)
        self.local.authority = self.authority
        return self.authority.issue(request, 100)

    def test_failed_renegotiation_invalidates_previous(self):
        with self.assertRaisesRegex(Rejected, "protocol"):
            self.local.handshake(2, 3, CAPS, CAPS)
        with self.assertRaisesRegex(Rejected, "handshake"):
            self.run_job()

    def test_second_snapshot_denied_before_commit(self):
        with self.assertRaisesRegex(Rejected, "snapshot"):
            self.authority.issue(replace(self.request, recipe_sha256=digest(b"other")), 100)
        self.assertFalse(self.authority.receipts)

    def test_terminal_task_cannot_reactivate(self):
        self.run_job()
        next_request = replace(self.request, scope=replace(self.scope, attempt="next", generation=2))
        with self.assertRaisesRegex(Rejected, "committed"):
            self.authority.activate(next_request)

    def test_negotiation_additive(self):
        self.assertEqual(negotiate(1, 3, CAPS | {"future.v2"}, CAPS), (1, CAPS))

    def test_incompatible_protocol(self):
        for low, high in [(2, 3), (0, 1), (True, 1), (2, 1)]:
            with self.assertRaisesRegex(Rejected, "protocol"):
                negotiate(low, high, CAPS, CAPS)

    def test_required_missing(self):
        with self.assertRaisesRegex(Rejected, "capability"):
            negotiate(1, 1, CAPS, {"export.real.v1"})

    def test_no_handshake(self):
        self.local.negotiated = None
        with self.assertRaisesRegex(Rejected, "handshake"):
            self.run_job()

    def test_snapshot_bound_before_first_render(self):
        with self.assertRaisesRegex(Rejected, "snapshot"):
            self.run_job(replace(self.request, recipe_sha256=digest(b"changed")))
        self.assertEqual(self.local.renders, 0)

    def test_roundtrip_replay(self):
        first = self.run_job()
        self.assertEqual(first, self.run_job())
        self.assertEqual(self.local.renders, 1)
        self.assertEqual(len(self.authority.receipts), 1)
        self.assertEqual(self.transport.bytes["original"], 0)
        self.assertGreater(self.transport.bytes["receipt"], 0)
        self.assertEqual(self.path.read_bytes(), self.data)

    def test_scope_dimensions(self):
        for field in ("device", "origin", "environment", "owner", "project",
                      "job", "task", "attempt", "operation", "generation"):
            scope = replace(self.scope, **{field: 2 if field == "generation" else "other"})
            with self.subTest(field=field), self.assertRaisesRegex(Rejected, "scope"):
                self.run_job(replace(self.request, scope=scope))
        self.assertEqual(self.local.renders, 0)

    def test_grant_bound_even_on_other_device(self):
        scope = replace(self.scope, device="another")
        other = LocalHarness(self.authority, scope, {}, self.transport)
        other.handshake(1, 1, CAPS, CAPS)
        with self.assertRaisesRegex(Rejected, "grant"):
            other.run(replace(self.request, scope=scope), self.token, lambda: 10)

    def test_expiry(self):
        self.now = 100
        with self.assertRaisesRegex(Rejected, "grant"):
            self.run_job()

    def test_revocation_between_render_and_publish(self):
        with self.assertRaisesRegex(Rejected, "grant"):
            self.run_job(before_publish=lambda: self.authority.revoke(self.token))
        self.assertEqual(self.authority.receipts, {})

    def test_expiry_during_render(self):
        with self.assertRaisesRegex(Rejected, "grant"):
            self.run_job(before_publish=lambda: setattr(self, "now", 101))
        self.assertFalse(self.authority.receipts)

    def test_stale_attempt(self):
        newer = replace(self.scope, attempt="next", generation=2)
        next_request = replace(self.request, scope=newer)
        with self.assertRaisesRegex(Rejected, "stale"):
            self.run_job(before_publish=lambda: self.authority.activate(next_request))
        self.assertFalse(self.authority.receipts)
        token = self.authority.issue(next_request, 100)
        local = LocalHarness(self.authority, newer, {("rep", "rev"): self.path}, self.transport)
        local.handshake(1, 1, CAPS, CAPS)
        local.run(next_request, token, lambda: 10)
        self.assertEqual(len(self.authority.receipts), 1)
        with self.assertRaisesRegex(Rejected, "stale"):
            self.run_job()

    def test_conflicting_replay(self):
        self.run_job()
        for request in (replace(self.request, recipe_sha256=digest(b"different")),
                        replace(self.request, request_id="new")):
            with self.assertRaisesRegex(Rejected, "snapshot"):
                self.run_job(request)
            with self.assertRaisesRegex(Rejected, "snapshot"):
                self.authority.issue(request, 100)
        self.assertEqual(self.local.renders, 1)

    def test_missing_revision(self):
        request = replace(self.request, sources=(replace(self.source, revision="other"),))
        with self.assertRaisesRegex(Rejected, "missing"):
            self.run_job(request, self.authorize_fixture(request))

    def test_partial_fingerprint_collision(self):
        self.path.write_bytes(b"A" * 65536 + b"change" + b"Z" * 65536)
        self.assertEqual(len(self.path.read_bytes()), len(self.data))
        with self.assertRaisesRegex(Rejected, "changed"):
            self.run_job()

    def test_proxy_rejected(self):
        request = replace(self.request, sources=(replace(self.source, kind="proxy"),))
        with self.assertRaisesRegex(Rejected, "hq_requires"):
            self.run_job(request, self.authority.issue(request, 100))

    def test_no_original_transfer(self):
        with self.assertRaisesRegex(Rejected, "transfer"):
            self.transport.send("original", self.data)
        self.assertEqual(self.transport.bytes["original"], 0)

    def test_revoked_receipt_not_returned(self):
        self.run_job()
        self.authority.revoke(self.token)
        with self.assertRaisesRegex(Rejected, "grant"):
            self.run_job()

    def test_missing_file(self):
        self.path.unlink()
        with self.assertRaisesRegex(Rejected, "missing"):
            self.run_job()


if __name__ == "__main__":
    unittest.main()
