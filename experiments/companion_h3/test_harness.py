from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from harness import (Authority, CAPS, EXPORT_CAPS, RECEIPT, LocalHarness,
                     Rejected, Request, ReceiptQuery, Scope, Source, TransferLedger,
                     digest, negotiate, request_fingerprint)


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
            with self.assertRaisesRegex(Rejected, "stale"):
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
            self.run_job(request, self.authorize_fixture(request))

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

    def test_retry_preserves_content_and_canonical_binding(self):
        next_scope = replace(self.scope, attempt="next", generation=2,
                             device="next-device", origin="https://next.invalid")
        request = replace(self.request, scope=next_scope, request_id="next-delivery")
        self.assertEqual(self.request.snapshot_sha256, request.snapshot_sha256)
        self.assertNotEqual(request_fingerprint(self.request), request_fingerprint(request))
        for field in ("owner", "project", "job"):
            with self.subTest(field=field), self.assertRaisesRegex(Rejected, "binding"):
                self.authority.activate(replace(request, scope=replace(next_scope, **{field: "other"})))
        for changed in (replace(request, recipe_sha256=digest(b"new recipe")),
                        replace(request, profile="other-profile"),
                        replace(request, capability="export.other.v2"),
                        replace(request, sources=(replace(self.source, revision="other"),))):
            with self.subTest(changed=changed), self.assertRaisesRegex(Rejected, "snapshot"):
                self.authority.activate(changed)
        self.assertEqual(len(self.authority.tasks), 1)
        self.authority.invalidate(self.scope, "failed")
        self.authority.activate(request)
        token = self.authority.issue(request, 100)
        local = LocalHarness(self.authority, next_scope, {("rep", "rev"): self.path}, self.transport)
        local.handshake(1, 2, EXPORT_CAPS | {"future.v2"}, EXPORT_CAPS)
        receipt = local.run(request, token, lambda: 10)
        self.assertEqual(receipt.snapshot_sha256, self.request.snapshot_sha256)
        with self.assertRaisesRegex(Rejected, "stale"):
            self.run_job()
        self.assertEqual(len(self.authority.receipts), 1)

    def test_cancel_precommit_fences_all_grants_without_new_generation(self):
        second = self.authority.issue(self.request, 100)
        with self.assertRaisesRegex(Rejected, "stale"):
            self.run_job(before_publish=lambda: self.authority.invalidate(self.scope, "cancelled"))
        self.assertEqual(self.authority.tasks[("v2", "task")].request.scope.generation, 1)
        self.assertFalse(self.authority.receipts)
        for token in (self.token, second):
            with self.assertRaisesRegex(Rejected, "stale"):
                self.run_job(token=token)
            with self.assertRaisesRegex(Rejected, "stale"):
                self.authority.publish(self.request, token, 10,
                                       request_fingerprint(self.request), b"late")
        with self.assertRaisesRegex(Rejected, "stale"):
            self.authority.issue(self.request, 100)
        with self.assertRaisesRegex(Rejected, "cancelled"):
            self.authority.activate(replace(self.request, scope=replace(
                self.scope, generation=2, attempt="next")))
        self.assertEqual(self.local.renders, 1)

    def test_fail_and_interruption_without_next_claim(self):
        for reason in ("failed", "interrupted"):
            with self.subTest(reason=reason):
                self.token = self.authorize_fixture(self.request)
                second = self.authority.issue(self.request, 100)
                self.authority.invalidate(self.scope, reason)
                for token in (self.token, second):
                    with self.assertRaisesRegex(Rejected, "stale"):
                        self.run_job(token=token)
                with self.assertRaisesRegex(Rejected, "stale"):
                    self.authority.issue(self.request, 100)
                self.assertFalse(self.authority.receipts)
        self.assertEqual(self.local.renders, 0)

    def test_operation_negotiation_does_not_require_receipt_capability_for_export(self):
        self.local.handshake(1, 3, EXPORT_CAPS | {"future.v2"}, EXPORT_CAPS)
        receipt = self.run_job()
        query = ReceiptQuery(replace(self.scope, operation="receipt"), self.request.request_id)
        token = self.authority.issue_receipt(query, 200)
        with self.assertRaisesRegex(Rejected, "capability"):
            self.local.recover(query, token, lambda: 10)
        self.local.handshake(1, 1, {RECEIPT}, {RECEIPT})
        self.assertEqual(self.local.recover(query, token, lambda: 10), receipt)

    def test_missing_export_capability_and_altered_envelope_before_io(self):
        self.path.unlink()  # checks must precede media I/O
        self.local.handshake(1, 1, {RECEIPT}, {RECEIPT})
        with self.assertRaisesRegex(Rejected, "capability"):
            self.run_job()
        self.local.handshake(1, 1, EXPORT_CAPS, EXPORT_CAPS)
        for changed, error in ((replace(self.request, capability="export.other.v2"), "capability"),
                               (replace(self.request, protocol=2), "protocol"),
                               (replace(self.request, profile="other"), "snapshot")):
            with self.subTest(changed=changed), self.assertRaisesRegex(Rejected, error):
                self.run_job(changed)
            with self.assertRaisesRegex(Rejected, "snapshot"):
                self.authority.issue(changed, 100)
        self.assertEqual(self.local.renders, 0)

    def test_recover_lost_response_after_revocation_and_expiry(self):
        class LostReply(TransferLedger):
            def send(self, kind, data):
                raise ConnectionError("synthetic lost response")

        self.local.transport = LostReply()
        with self.assertRaises(ConnectionError):
            self.run_job()
        self.assertEqual(self.local.renders, 1)
        saved = self.authority.receipts[("v2", "task")][1]
        self.authority.revoke(self.token)
        self.now = 101
        self.path.unlink()
        # New local instance models lost client state, NOT a Core restart.
        local = LocalHarness(self.authority, self.scope, {}, self.transport)
        local.handshake(1, 1, {RECEIPT}, {RECEIPT})
        query = ReceiptQuery(replace(self.scope, operation="receipt"), self.request.request_id)
        with self.assertRaisesRegex(Rejected, "grant"):
            local.recover(query, self.token, lambda: self.now)
        token = self.authority.issue_receipt(query, 200)
        self.assertEqual(local.recover(query, token, lambda: self.now), saved)
        self.assertEqual(local.recover(query, token, lambda: self.now), saved)
        exact = replace(query, receipt_id=saved.receipt_id)
        self.assertEqual(local.recover(exact, self.authority.issue_receipt(exact, 200),
                                       lambda: self.now), saved)
        with self.assertRaisesRegex(Rejected, "grant"):
            local.recover(query, token, lambda: 200)
        self.authority.revoke(token)
        with self.assertRaisesRegex(Rejected, "grant"):
            local.recover(query, token, lambda: self.now)
        with self.assertRaisesRegex(Rejected, "stale"):
            self.authority.issue(self.request, 200)
        self.assertEqual(local.renders, 0)
        self.assertEqual(len(self.authority.receipts), 1)

    def test_receipt_scope_and_purpose_isolation(self):
        query = ReceiptQuery(replace(self.scope, operation="receipt"), self.request.request_id)
        with self.assertRaisesRegex(Rejected, "receipt"):
            self.authority.issue_receipt(query, 200)
        self.run_job()
        receipt_token = self.authority.issue_receipt(query, 200)
        with self.assertRaisesRegex(Rejected, "grant"):
            self.authority.recover_receipt(query, self.token, 10)
        with self.assertRaisesRegex(Rejected, "grant"):
            self.run_job(token=receipt_token)
        for field in ("device", "origin", "environment", "owner", "project", "job",
                      "task", "attempt", "generation", "operation"):
            altered = replace(query, scope=replace(query.scope, **{
                field: 2 if field == "generation" else "other"}))
            with self.subTest(field=field), self.assertRaisesRegex(Rejected, "receipt"):
                self.authority.issue_receipt(altered, 200)
            with self.assertRaisesRegex(Rejected, "grant"):
                self.authority.recover_receipt(altered, receipt_token, 10)
        for altered in (replace(query, request_id="other"), replace(query, receipt_id="other")):
            with self.assertRaisesRegex(Rejected, "receipt"):
                self.authority.issue_receipt(altered, 200)

    def test_candidate_conflict_and_exact_publish_replay(self):
        fp = request_fingerprint(self.request)
        first = self.authority.publish(self.request, self.token, 10, fp, b"candidate")
        self.assertEqual(self.authority.publish(self.request, self.token, 10, fp, b"candidate"), first)
        with self.assertRaisesRegex(Rejected, "candidate_conflict"):
            self.authority.publish(self.request, self.token, 10, fp, b"other")
        self.assertEqual(len(self.authority.receipts), 1)
        self.assertEqual(self.local.renders, 0)


if __name__ == "__main__":
    unittest.main()
