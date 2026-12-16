"""Guardian-assignment acceptance tests: opt-in binding of a declarative launch
to an existing Guardian through a trusted operator approval. No Policy IPC
ALLOW events are emitted; the assignment is a durable attempt_evidence receipt.
"""

from __future__ import annotations

import json
import unittest
from dataclasses import replace

from diamond.errors import ConflictError, ExecutionGuardError
from diamond.guardians import GuardianScope
from diamond.guardian_assignment import (GUARDIAN_ASSIGN_EVIDENCE,
                                         guardian_chain_digest,
                                         guardian_approval_payload)
from tests.guardian_assignment_support import (add_task_fixture, make_approval,
                                               make_guardian_fixture, root_guardian,
                                               child_guardian, create_guardian_chain)


class GuardianAssignmentTests(unittest.TestCase):
    def setUp(self) -> None:
        from diamond.store import EventStore
        import tempfile
        self.temporary = tempfile.TemporaryDirectory(prefix="diamond-test-")
        self.addCleanup(self.temporary.cleanup)
        self.project = __import__("pathlib").Path(self.temporary.name) / "project"
        self.store = EventStore(self.project / ".diamond" / "diamond.sqlite3")

    def _fixture(self):
        self.spec, self.packet, self.attempt, self.metadata, self.gateway, self.accepted = \
            make_guardian_fixture(self.project, self.store)
        return self.spec, self.packet, self.attempt

    def test_scoped_launch_reserves_and_consumes_approval(self):
        spec, packet, attempt = self._fixture()
        root, child = create_guardian_chain(self.store)

        approval_id = make_approval(
            self.store, spec, self.accepted, attempt, (root, child),
            child.guardian_id, command_id="guardian-approval-test")

        claim, bound = self.store.reserve_dispatch(
            packet, attempt, "test-owner", "cmd-reserve-scoped", 2,
            guardian_approval_id=approval_id)

        records = self.store.evidence(spec.task_id)
        assignment = next(item for item in records if item.kind == GUARDIAN_ASSIGN_EVIDENCE)
        data = json.loads(assignment.payload_json)
        self.assertEqual(data["operation"], "guardian.assign")
        self.assertEqual(data["task_id"], spec.task_id)
        self.assertEqual(data["task_revision"], 1)
        self.assertEqual(data["attempt_id"], attempt.attempt_id)
        self.assertEqual(data["accepted_packet_id"], self.accepted.accepted_packet_id)
        self.assertEqual(data["packet_digest"], self.accepted.packet_digest)
        self.assertEqual(data["guardian_id"], child.guardian_id)
        self.assertEqual(data["guardian_chain_digest"], guardian_chain_digest((root, child)))
        self.assertEqual(data["recorded_at"], assignment.created_at)

        row = self.store.get_approval(approval_id)
        self.assertEqual(row["approval_status"], "CONSUMED")

        self.assertEqual(claim.claim_id, attempt.attempt_id)

    def test_scoped_retry_exact_idempotent(self):
        spec, packet, attempt = self._fixture()
        root, child = create_guardian_chain(self.store)

        approval_id = make_approval(
            self.store, spec, self.accepted, attempt, (root, child),
            child.guardian_id, command_id="guardian-approval-test-retry")

        claim, bound = self.store.reserve_dispatch(
            packet, attempt, "test-owner", "cmd-reserve-scoped", 2,
            guardian_approval_id=approval_id)

        claim2, bound2 = self.store.reserve_dispatch(
            packet, attempt, "test-owner", "cmd-reserve-scoped", 2,
            guardian_approval_id=approval_id)
        self.assertEqual(claim2.claim_id, claim.claim_id)

        records = self.store.evidence(spec.task_id)
        receipts = [item for item in records if item.kind == GUARDIAN_ASSIGN_EVIDENCE]
        self.assertEqual(len(receipts), 1)
        row = self.store.get_approval(approval_id)
        self.assertEqual(row["approval_status"], "CONSUMED")

    def test_changed_ref_rejects(self):
        spec, packet, attempt = self._fixture()
        root, child = create_guardian_chain(self.store)

        approval1_id = make_approval(
            self.store, spec, self.accepted, attempt, (root, child),
            child.guardian_id, command_id="guardian-approval-test-1")

        attempt2 = replace(attempt, attempt_id="c" * 32)
        payload2 = guardian_approval_payload(
            task_id=spec.task_id, task_revision=1, attempt_id=attempt2.attempt_id,
            accepted_packet_id=self.accepted.accepted_packet_id,
            packet_digest=self.accepted.packet_digest,
            guardian_id=child.guardian_id, chain=(root, child))
        approval2 = self.store.create_guardian_assign_approval(
            agent_id="controller", task_id=spec.task_id, attempt_id=attempt2.attempt_id,
            payload=payload2, requested_permissions=["launch"], policy_reason="test2",
            operator_id="human:operator-1", presence_token="presence-token",
            command_id="guardian-approval-test-2")
        approval2_id = approval2["approval_id"]

        self.store.reserve_dispatch(
            packet, attempt, "test-owner", "cmd-1", 2, guardian_approval_id=approval1_id)

        with self.assertRaises(ConflictError):
            self.store.reserve_dispatch(
                packet, attempt, "test-owner", "cmd-1", 2, guardian_approval_id=approval2_id)

    def test_expired_approval_rejects(self):
        spec, packet, attempt = self._fixture()
        root, child = create_guardian_chain(self.store)

        approval_id = make_approval(
            self.store, spec, self.accepted, attempt, (root, child),
            child.guardian_id, command_id="guardian-approval-expired",
            expires_after_seconds=1)

        import time
        time.sleep(2)

        with self.assertRaises(ExecutionGuardError):
            self.store.reserve_dispatch(
                packet, attempt, "test-owner", "cmd-expired", 2,
                guardian_approval_id=approval_id)

    def test_revoked_ancestor_rejects(self):
        spec, packet, attempt = self._fixture()
        root, child = create_guardian_chain(self.store)

        self.store.cascade_revocation(root.guardian_id, "operator revoked", command_id="revoke-root")

        approval_id = make_approval(
            self.store, spec, self.accepted, attempt, (root, child),
            child.guardian_id, command_id="guardian-approval-revoked")

        with self.assertRaises(ExecutionGuardError):
            self.store.reserve_dispatch(
                packet, attempt, "test-owner", "cmd-revoked", 2,
                guardian_approval_id=approval_id)

    def test_missing_preaccepted_packet_rejects(self):
        spec, packet, attempt = self._fixture()
        root, child = create_guardian_chain(self.store)

        payload = guardian_approval_payload(
            task_id=spec.task_id, task_revision=1, attempt_id=attempt.attempt_id,
            accepted_packet_id="non-existent", packet_digest=packet.packet_digest(),
            guardian_id=child.guardian_id, chain=(root, child))

        approval_id = make_approval(
            self.store, spec, packet, attempt, (root, child),
            child.guardian_id, command_id="guardian-approval-missing",
            accepted_packet_id="non-existent", packet_digest=packet.packet_digest())

        with self.assertRaises(ExecutionGuardError):
            self.store.reserve_dispatch(
                packet, attempt, "test-owner", "cmd-missing", 2,
                guardian_approval_id=approval_id)

    def test_unscoped_launch_unchanged_zero_assignments(self):
        spec, packet, attempt = self._fixture()

        claim, bound = self.store.reserve_dispatch(
            packet, attempt, "test-owner", "cmd-unscoped", 2)

        records = self.store.evidence(spec.task_id)
        assignments = [item for item in records if item.kind == GUARDIAN_ASSIGN_EVIDENCE]
        self.assertEqual(len(assignments), 0)

    def test_scoped_launch_with_fresh_accept_then_switch_rejects(self):
        spec, packet, attempt = self._fixture()
        root, child = create_guardian_chain(self.store)

        approval_id = make_approval(
            self.store, spec, self.accepted, attempt, (root, child),
            child.guardian_id, command_id="guardian-approval-switch")

        packet_b = replace(packet, attempt_id="c" * 32)
        attempt_b = replace(attempt, attempt_id="c" * 32)

        with self.assertRaises(ConflictError):
            self.store.reserve_dispatch(
                packet_b, attempt_b, "test-owner", "cmd-switch", 2,
                guardian_approval_id=approval_id)

    def test_dual_concurrent_approvals_one_shot(self):
        import threading
        spec, packet, attempt = self._fixture()
        root, child_a = create_guardian_chain(self.store)

        child_b = GuardianScope(
            guardian_id="child-b", parent_guardian_id=root.guardian_id, depth=1,
            owned_paths=("workspace/other/",), network_access="denied",
            execution_policy="readonly", allowed_tools=("read",),
            max_memory_bytes=512 * 1024, timeout_seconds=30.0,
            token_hmac="child-b-token")
        self.store.delegate_child(root.guardian_id, child_b, command_id="cmd-child-b")

        def make_approval_local(guardian, cmd_suffix):
            payload = guardian_approval_payload(
                task_id=spec.task_id, task_revision=1, attempt_id=attempt.attempt_id,
                accepted_packet_id=self.accepted.accepted_packet_id,
                packet_digest=self.accepted.packet_digest,
                guardian_id=guardian.guardian_id, chain=(root, guardian))
            return self.store.create_guardian_assign_approval(
                agent_id="controller", task_id=spec.task_id, attempt_id=attempt.attempt_id,
                payload=payload, requested_permissions=["launch"],
                policy_reason=f"concurrent-{cmd_suffix}",
                operator_id="human:operator-1", presence_token="presence-token",
                command_id=f"guardian-approval-{cmd_suffix}")

        approval_a = make_approval_local(child_a, "concurrent-a")
        approval_b = make_approval_local(child_b, "concurrent-b")

        results, errors = [], []
        barrier = threading.Barrier(2)

        def race(approval, owner, cmd):
            barrier.wait()
            try:
                claim, _ = self.store.reserve_dispatch(
                    packet, attempt, owner, cmd, 2,
                    guardian_approval_id=approval["approval_id"])
                results.append(claim)
            except Exception as e:
                errors.append(e)

        t1 = threading.Thread(target=race, args=(approval_a, "owner-a", "cmd-race-a"))
        t2 = threading.Thread(target=race, args=(approval_b, "owner-b", "cmd-race-b"))
        t1.start(); t2.start()
        t1.join(timeout=30); t2.join(timeout=30)

        self.assertEqual(len(results), 1, f"One thread must succeed; errors: {errors}")
        self.assertEqual(len(errors), 1)
        receipts = [item for item in self.store.evidence(spec.task_id)
                    if item.kind == GUARDIAN_ASSIGN_EVIDENCE]
        self.assertEqual(len(receipts), 1)

    def test_depth_2_guardian_chain_and_tampered_middle_rejects(self):
        spec, packet, attempt = self._fixture()
        root, mid = create_guardian_chain(self.store)
        leaf = GuardianScope(
            guardian_id="leaf-g", parent_guardian_id=mid.guardian_id, depth=2,
            owned_paths=("workspace/child/leaf/",), network_access="denied",
            execution_policy="readonly", allowed_tools=("read",),
            max_memory_bytes=256 * 1024, timeout_seconds=15.0, token_hmac="leaf-token")
        self.store.delegate_child(mid.guardian_id, leaf, command_id="cmd-leaf")

        approval_id = make_approval(
            self.store, spec, self.accepted, attempt, (root, mid, leaf),
            leaf.guardian_id, command_id="guardian-depth2")
        claim, _ = self.store.reserve_dispatch(
            packet, attempt, "test-owner", "cmd-depth2", 2, guardian_approval_id=approval_id)
        self.assertEqual(claim.claim_id, attempt.attempt_id)

        # Second task: tamper middle guardian's scope_json after approval
        spec2, packet2, attempt2, accepted2 = add_task_fixture(
            self.project, self.store, self.metadata, "1" * 32, "d" * 32)
        approval2_id = make_approval(
            self.store, spec2, accepted2, attempt2, (root, mid, leaf),
            leaf.guardian_id, command_id="guardian-depth2-tamper")
        with self.store._connection(write=True) as conn:
            tampered = json.loads(conn.execute(
                "SELECT scope_json FROM fractal_guardians WHERE guardian_id=?",
                (mid.guardian_id,)).fetchone()[0])
            tampered["timeout_seconds"] = 25.0
            from diamond.validation import canonical_json
            conn.execute("UPDATE fractal_guardians SET scope_json=? WHERE guardian_id=?",
                         (canonical_json(tampered), mid.guardian_id))
        with self.assertRaises(ExecutionGuardError):
            self.store.reserve_dispatch(
                packet2, attempt2, "test-owner", "cmd-depth2-tamper", 2, guardian_approval_id=approval2_id)

    def test_reopen_store_replays_exact_assignment_and_conflicts_omitted_added(self):
        from diamond.errors import CommandConflictError
        from diamond.store import EventStore
        spec, packet, attempt = self._fixture()
        root, child = create_guardian_chain(self.store)
        approval_id = make_approval(
            self.store, spec, self.accepted, attempt, (root, child),
            child.guardian_id, command_id="guardian-reopen")
        claim, bound = self.store.reserve_dispatch(
            packet, attempt, "test-owner", "cmd-reopen", 2, guardian_approval_id=approval_id)

        reopened = EventStore(self.store.database)
        claim2, bound2 = reopened.reserve_dispatch(
            packet, attempt, "test-owner", "cmd-reopen", 2, guardian_approval_id=approval_id)
        self.assertEqual(claim2, claim)
        self.assertEqual(bound2, bound)
        receipts = [r for r in reopened.evidence(spec.task_id) if r.kind == GUARDIAN_ASSIGN_EVIDENCE]
        self.assertEqual(len(receipts), 1)
        self.assertEqual(reopened.get_approval(approval_id)["approval_status"], "CONSUMED")

        with self.assertRaises(CommandConflictError):
            reopened.reserve_dispatch(packet, attempt, "test-owner", "cmd-reopen", 2, guardian_approval_id=None)

        # Unscoped task cannot later add guardian_approval_id on same command_id
        spec_u, packet_u, attempt_u, _ = add_task_fixture(
            self.project, self.store, self.metadata, "2" * 32, "e" * 32, accept=False)
        reopened.reserve_dispatch(packet_u, attempt_u, "test-owner", "cmd-unscoped-reopen", 2)
        with self.assertRaises(CommandConflictError):
            reopened.reserve_dispatch(
                packet_u, attempt_u, "test-owner", "cmd-unscoped-reopen", 2, guardian_approval_id=approval_id)

    def test_absent_guardian_table_rejects_scoped_launch(self):
        spec, packet, attempt = self._fixture()
        root, child = root_guardian(), child_guardian("root-g")
        approval_id = make_approval(
            self.store, spec, self.accepted, attempt, (root, child),
            child.guardian_id, command_id="guardian-no-table")
        with self.assertRaises(ExecutionGuardError):
            self.store.reserve_dispatch(
                packet, attempt, "test-owner", "cmd-no-table", 2, guardian_approval_id=approval_id)

    def test_unscoped_same_command_id_retry_rejects_stray_receipt(self):
        from uuid import uuid4
        from diamond.evidence import EvidenceRecord, digest_text
        from diamond.validation import canonical_json, utc_now
        spec, packet, attempt = self._fixture()
        self.store.reserve_dispatch(packet, attempt, "test-owner", "cmd-u-retry", 2)
        payload = canonical_json({"operation": "guardian.assign", "attempt_id": attempt.attempt_id})
        stray = EvidenceRecord(uuid4().hex, attempt.attempt_id, GUARDIAN_ASSIGN_EVIDENCE,
                               utc_now(), payload, digest_text(payload))
        self.store.record_evidence(stray, "inject-stray-receipt")
        with self.assertRaises(ConflictError):
            self.store.reserve_dispatch(packet, attempt, "test-owner", "cmd-u-retry", 2)


if __name__ == "__main__":
    unittest.main()
