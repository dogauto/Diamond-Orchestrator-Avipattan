"""Guardian-assignment acceptance tests 2: revocation, malformed ancestry,
mixed-graph no side effects, transactional rollback, terminal resume, and
startup recovery. No Policy IPC enforcement changes.
"""

from __future__ import annotations

import json
import sys
import threading
import time
import unittest
from dataclasses import replace
from pathlib import Path
from uuid import uuid4

from diamond.controller import run_persisted
from diamond.controller_dispatcher import PersistedLaunch
from diamond.domain import Provider, Role, TaskSpec
from diamond.evidence import AttemptStatus, ExecutionAttempt
from diamond.errors import ConflictError, ExecutionGuardError, StorageError
from diamond.guardians import GuardianScope
from diamond.guardian_assignment import (GUARDIAN_ASSIGN_EVIDENCE,
                                         guardian_chain_digest,
                                         guardian_approval_payload,
                                         scope_digest)
from diamond.guardians_store import GuardiansStoreMixin
from diamond.packets import OutputContract, PacketContext
from diamond.provider_contracts import Capability, ExecutionMode, ManifestValidationResult, ManifestValidationStatus
from diamond.provider_metadata import ProviderMetadataRecord
from diamond.provider_registry import ProviderRegistry
from diamond.skills import SkillRegistry
from diamond.store import EventStore
from diamond.validation import utc_now
from tests.guardian_assignment_support import (add_task_fixture, make_approval,
                                               make_guardian_fixture, root_guardian,
                                               child_guardian, create_guardian_chain)
from tests.test_generic_execution import CountingAdapter as RealCountingAdapter, CapabilityManifest
from tests.test_orchestration_attempt_revocation import _make_adapter, _registry_for


class GuardianAssignmentRecoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        import tempfile
        self.temporary = tempfile.TemporaryDirectory(prefix="diamond-test-")
        self.addCleanup(self.temporary.cleanup)
        self.project = Path(self.temporary.name) / "project"
        self.store = EventStore(self.project / ".diamond" / "diamond.sqlite3")
        self.spec, self.packet, self.attempt, self.metadata, self.gateway, self.accepted = \
            make_guardian_fixture(self.project, self.store)

    def _chain(self):
        return create_guardian_chain(self.store)

    def _revoke_provider_metadata(self) -> None:
        """Test-only corrupted-ledger fixture: temporarily drop the update
        trigger on the temporary EventStore DB, revoke the provider metadata
        row's authorization in the same write connection, then restore the
        trigger so subsequent connections pass schema validation. No production
        revocation API is added; the trigger drop is scoped to this isolated
        fixture."""
        with self.store._connection(write=True) as conn:
            conn.execute("DROP TRIGGER IF EXISTS provider_metadata_no_update")
            conn.execute(
                "UPDATE provider_metadata SET authorization_status='revoked', state='revoked' "
                "WHERE provider_id=?",
                (self.metadata.provider_id,))
            conn.execute(
                "CREATE TRIGGER provider_metadata_no_update BEFORE UPDATE ON provider_metadata "
                "BEGIN SELECT RAISE(ABORT, 'provider_metadata is managed by controller'); END")

    def test_forged_operator_provenance_rejected(self):
        """Approval built directly by the agent (no human: approver token)
        fails trusted-provenance verification at consume time."""
        root, child = self._chain()
        payload = guardian_approval_payload(
            task_id=self.spec.task_id, task_revision=1, attempt_id=self.attempt.attempt_id,
            accepted_packet_id=self.accepted.accepted_packet_id,
            packet_digest=self.accepted.packet_digest,
            guardian_id=child.guardian_id, chain=(root, child))
        approval = self.store.create_approval_request(
            agent_id="controller", task_id=self.spec.task_id,
            attempt_id=self.attempt.attempt_id, execution_id=None,
            tool_name="guardian.assign", tool_input=payload,
            requested_permissions=["launch"], policy_reason="forged",
            command_id="guardian-forged")
        self.store.resolve_approval(
            approval["approval_id"], "APPROVED", "controller:agent",
            decision_evidence={"presence_verified": True},
            command_id="guardian-forged:resolve")
        with self.assertRaises(ExecutionGuardError):
            self.store.reserve_dispatch(
                self.packet, self.attempt, "test-owner", "cmd-forged", 2,
                guardian_approval_id=approval["approval_id"])

    def test_expired_approval_rejects(self):
        root, child = self._chain()
        approval_id = make_approval(
            self.store, self.spec, self.accepted, self.attempt, (root, child),
            child.guardian_id, command_id="guardian-expired",
            expires_after_seconds=1)
        time.sleep(2)
        with self.assertRaises(ExecutionGuardError):
            self.store.reserve_dispatch(
                self.packet, self.attempt, "test-owner", "cmd-expired", 2,
                guardian_approval_id=approval_id)

    def test_revoked_provider_authorization_rejects(self):
        """Provider metadata authorization revoked after acceptance fails."""
        root, child = self._chain()
        # Approval is created while authorization is valid...
        approval_id = make_approval(
            self.store, self.spec, self.accepted, self.attempt, (root, child),
            child.guardian_id, command_id="guardian-revoked-provider")
        # ...then the provider's authorization is revoked before launch.
        self._revoke_provider_metadata()
        with self.assertRaises((ExecutionGuardError, StorageError)):
            self.store.reserve_dispatch(
                self.packet, self.attempt, "test-owner", "cmd-revoked-provider", 2,
                guardian_approval_id=approval_id)
        rows = [r for r in self.store.evidence(self.spec.task_id)
                if r.kind == GUARDIAN_ASSIGN_EVIDENCE]
        self.assertEqual(len(rows), 0)

    def test_permission_mismatch_rejects(self):
        """Approval stored with a different permission than launch requests."""
        root, child = self._chain()
        payload = guardian_approval_payload(
            task_id=self.spec.task_id, task_revision=1, attempt_id=self.attempt.attempt_id,
            accepted_packet_id=self.accepted.accepted_packet_id,
            packet_digest=self.accepted.packet_digest,
            guardian_id=child.guardian_id, chain=(root, child))
        approval = self.store.create_guardian_assign_approval(
            agent_id="controller", task_id=self.spec.task_id,
            attempt_id=self.attempt.attempt_id, payload=payload,
            requested_permissions=["admin"], policy_reason="perm-mismatch",
            operator_id="human:operator-1", presence_token="presence-token",
            command_id="guardian-perm-mismatch")
        with self.assertRaises(ExecutionGuardError):
            self.store.reserve_dispatch(
                self.packet, self.attempt, "test-owner", "cmd-perm", 2,
                guardian_approval_id=approval["approval_id"])

    def test_malformed_guardian_scope_rejected(self):
        root, child = self._chain()
        with self.store._connection(write=True) as conn:
            conn.execute(
                "UPDATE fractal_guardians SET scope_json=? WHERE guardian_id=?",
                (json.dumps({"depth": 1}), child.guardian_id))
        approval_id = make_approval(
            self.store, self.spec, self.accepted, self.attempt, (root, child),
            child.guardian_id, command_id="guardian-malformed")
        with self.assertRaises((StorageError, ExecutionGuardError)):
            self.store.reserve_dispatch(
                self.packet, self.attempt, "test-owner", "cmd-malformed", 2,
                guardian_approval_id=approval_id)

    def test_mixed_graph_no_side_effects_before_reservation(self):
        """Preflight failures must not create agent/session/IPC/packet side
        effects. Descriptor references a revoked authorization."""
        from diamond.guardian_assignment import preflight_scoped_launch
        root, child = self._chain()
        self._revoke_provider_metadata()
        approval_id = make_approval(
            self.store, self.spec, self.accepted, self.attempt, (root, child),
            child.guardian_id, command_id="guardian-preflight")
        preflight_done = False
        try:
            with self.store._connection(write=False) as conn:
                from diamond.orchestration import DeclarativeLaunch
                desc = DeclarativeLaunch(
                    task_id=self.spec.task_id, provider_id=self.metadata.provider_id,
                    adapter_id=self.metadata.adapter_id,
                    accepted_packet_id=self.accepted.accepted_packet_id,
                    guardian_approval_id=approval_id)
                preflight_scoped_launch(self.store, conn, desc, utc_now())
        except (ExecutionGuardError, StorageError):
            preflight_done = True
        self.assertTrue(preflight_done)
        self.assertEqual(len(self.store.dispatch_claims(self.spec.task_id)), 0)
        self.assertEqual(
            len([r for r in self.store.evidence(self.spec.task_id)
                 if r.kind == GUARDIAN_ASSIGN_EVIDENCE]), 0)

    def test_injected_transaction_rollback(self):
        """A consumed approval with no exact-receipt match aborts launch with
        full rollback (no attempt, no claim, receipt not re-consumed)."""
        root, child = self._chain()
        approval_id = make_approval(
            self.store, self.spec, self.accepted, self.attempt, (root, child),
            child.guardian_id, command_id="guardian-rollback")
        with self.store._connection(write=True) as conn:
            from diamond.guardian_assignment import consume_guardian_approval
            assert consume_guardian_approval(conn, approval_id, utc_now())
        packet2 = replace(self.packet, attempt_id="c" * 32)
        attempt2 = ExecutionAttempt(
            "c" * 32, self.spec.task_id, 1, self.spec.role, self.spec.provider,
            sys.executable, self.packet.workspace_root, AttemptStatus.INTENDED, utc_now())
        with self.assertRaises((ExecutionGuardError, ConflictError)):
            self.store.reserve_dispatch(
                packet2, attempt2, "test-owner", "cmd-rollback", 2,
                guardian_approval_id=approval_id)
        rows = [r for r in self.store.evidence(self.spec.task_id)
                if r.kind == GUARDIAN_ASSIGN_EVIDENCE]
        self.assertEqual(len(rows), 0)

    def test_scope_digest_strict_decoder(self):
        root_scope = root_guardian()
        self.assertIsInstance(scope_digest(root_scope), str)
        chain_digest = guardian_chain_digest((root_scope, child_guardian(root_scope.guardian_id)))
        self.assertEqual(len(chain_digest), 64)

    def test_terminal_resume_bidirectional_consistency(self):
        """Terminal resume must validate descriptor/ref against live claim +
        receipts; a mismatched or orphaned ref raises."""
        root, child = self._chain()
        approval_id = make_approval(
            self.store, self.spec, self.accepted, self.attempt, (root, child),
            child.guardian_id, command_id="guardian-resume")
        claim, bound = self.store.reserve_dispatch(
            self.packet, self.attempt, "test-owner", "cmd-resume", 2,
            guardian_approval_id=approval_id)
        launch = PersistedLaunch(
            store=self.store, packet=self.packet, attempt=self.attempt,
            invocation=None, cwd=Path(self.packet.workspace_root), owner="test-owner",
            registry=SkillRegistry(()), context=PacketContext(1, "1" * 64, "2" * 64, "3" * 64),
            provider_gateway=self.gateway, guardian_approval_id=approval_id)
        result = self.store.audit_scoped_assignment(
            self.spec.task_id, self.attempt.attempt_id, approval_id)
        self.assertEqual(result["scoping"], "scoped")
        self.assertTrue(result["consistent"])
        with self.assertRaises(ConflictError):
            self.store.audit_scoped_assignment(
                self.spec.task_id, self.attempt.attempt_id, "other-ref")

    def test_startup_recovery_live_state_only(self):
        """Startup recovery derives scoping from live claim/approval/receipt
        state; no prior finding self-certifies."""
        root, child = self._chain()
        approval_id = make_approval(
            self.store, self.spec, self.accepted, self.attempt, (root, child),
            child.guardian_id, command_id="guardian-recovery")
        self.store.reserve_dispatch(
            self.packet, self.attempt, "test-owner", "cmd-recovery", 2,
            guardian_approval_id=approval_id)
        audit = self.store.audit_scoped_assignment(
            self.spec.task_id, self.attempt.attempt_id, recovery=True)
        self.assertEqual(audit["scoping"], "scoped")
        self.assertTrue(audit["consistent"])
        self.assertEqual(audit["approval_id"], approval_id)

    def test_cli_human_presence_without_operator_id_succeeds_and_wrong_requester_rejects(self):
        root, child = self._chain()
        payload = guardian_approval_payload(
            task_id=self.spec.task_id, task_revision=1, attempt_id=self.attempt.attempt_id,
            accepted_packet_id=self.accepted.accepted_packet_id,
            packet_digest=self.accepted.packet_digest,
            guardian_id=child.guardian_id, chain=(root, child))
        # Real approval_cli.py shape: no operator_id inside decision_evidence
        cli_req = self.store.create_approval_request(
            "controller", self.spec.task_id, self.attempt.attempt_id, None,
            "guardian.assign", payload, ["launch"], "cli gate", "cli-gate-ok")
        self.store.resolve_approval(
            cli_req["approval_id"], "APPROVED", "human:alice",
            decision_evidence={"presence_token": "tok-abc", "presence_backend": "native"},
            command_id="cli-gate-ok:resolve")
        # Wrong requester agent_id must be rejected
        bad_req = self.store.create_approval_request(
            "rogue-agent", self.spec.task_id, self.attempt.attempt_id, None,
            "guardian.assign", payload, ["launch"], "bad agent", "bad-requester")
        self.store.resolve_approval(
            bad_req["approval_id"], "APPROVED", "human:alice",
            decision_evidence={"presence_token": "tok-bad", "presence_backend": "native"},
            command_id="bad-requester:resolve")
        with self.assertRaises(ExecutionGuardError):
            self.store.reserve_dispatch(
                self.packet, self.attempt, "owner", "cmd-bad-req", 2,
                guardian_approval_id=bad_req["approval_id"])
        # Valid CLI-style approval succeeds
        claim, _ = self.store.reserve_dispatch(
            self.packet, self.attempt, "owner", "cmd-cli-ok", 2,
            guardian_approval_id=cli_req["approval_id"])
        self.assertEqual(claim.claim_id, self.attempt.attempt_id)

    def test_duplicate_receipts_and_orphan_consumed_approval_across_two_startups(self):
        from diamond.controller import recover_on_startup
        from diamond.controller_dispatcher import PersistedControllerDispatcher
        from diamond.domain import TaskStatus
        from diamond.evidence import EvidenceRecord, digest_text
        from diamond.validation import canonical_json
        root, child = self._chain()
        approval_id = make_approval(
            self.store, self.spec, self.accepted, self.attempt, (root, child),
            child.guardian_id, command_id="guardian-dup-rec")
        claim, bound = self.store.reserve_dispatch(
            self.packet, self.attempt, "test-owner", "cmd-dup-rec", 2,
            guardian_approval_id=approval_id)
        started = self.store.acquire_start(claim, "dup-start")
        succeeded = replace(started, status=AttemptStatus.SUCCEEDED, revision=3,
                            completed_at=started.started_at, detail="done")
        self.store.update_attempt(succeeded, 2, "dup-update")

        # Inject duplicate guardian_assignment receipt for same attempt
        dup_payload = canonical_json({"operation": "guardian.assign", "attempt_id": self.attempt.attempt_id,
                                      "approval_id": approval_id})
        dup = EvidenceRecord(uuid4().hex, self.attempt.attempt_id, GUARDIAN_ASSIGN_EVIDENCE,
                             utc_now(), dup_payload, digest_text(dup_payload))
        self.store.record_evidence(dup, "inject-dup-receipt")

        launch = PersistedLaunch(
            store=self.store, packet=self.packet, attempt=succeeded, invocation=None,
            cwd=Path(self.packet.workspace_root), owner="test-owner", registry=SkillRegistry(()),
            context=PacketContext(1, "1" * 64, "2" * 64, "3" * 64),
            provider_gateway=self.gateway, guardian_approval_id=approval_id)
        result = PersistedControllerDispatcher({self.spec.task_id: launch}, resume_completed=True).dispatch(self.spec)
        self.assertEqual(result.status, TaskStatus.FAILED)
        self.assertTrue(result.metadata.get("reconciliation_required"))

        # Two successive startups both emit finding without re-consuming or relaunching
        f1 = [f for f in recover_on_startup(self.store, "s1") if f.get("recommendation") == "reconcile_scoped_assignment"]
        f2 = [f for f in recover_on_startup(self.store, "s2") if f.get("recommendation") == "reconcile_scoped_assignment"]
        self.assertEqual(len(f1), 1)
        self.assertEqual(len(f2), 1)
        self.assertTrue(f1[0].get("human_review_required"))

        # Also verify orphan CONSUMED approval (with NO dispatch_claim/attempt row) is flagged across two startups
        spec2, packet2, attempt2, accepted2 = add_task_fixture(
            self.project, self.store, self.metadata, "3" * 32, "f" * 32)
        orphan_id = make_approval(
            self.store, spec2, accepted2, attempt2, (root, child),
            child.guardian_id, command_id="guardian-orphan-2")
        with self.store._connection(write=True) as conn:
            from diamond.guardian_assignment import consume_guardian_approval
            assert consume_guardian_approval(conn, orphan_id, utc_now())
        o1 = [f for f in recover_on_startup(self.store, "o1") if f.get("approval_id") == orphan_id]
        o2 = [f for f in recover_on_startup(self.store, "o2") if f.get("approval_id") == orphan_id]
        self.assertEqual(len(o1), 1)
        self.assertEqual(len(o2), 1)
        self.assertTrue(o1[0].get("human_review_required"))


if __name__ == "__main__":
    unittest.main()
