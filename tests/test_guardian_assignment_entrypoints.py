"""Guardian-assignment acceptance tests: production entry points."""

from __future__ import annotations

import json
import sys
import sqlite3
import threading
import time
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from uuid import uuid4

from diamond.controller import run_persisted, recover_on_startup
from diamond.controller_dispatcher import PersistedLaunch, PersistedControllerDispatcher
from diamond.domain import Provider, Role, TaskSpec, TaskStatus
from diamond.evidence import AttemptStatus, ExecutionAttempt
from diamond.errors import ConflictError, ExecutionGuardError, StorageError
from diamond.guardians import GuardianScope
from diamond.guardian_assignment import (GUARDIAN_ASSIGN_EVIDENCE,
                                         guardian_chain_digest,
                                         guardian_approval_payload,
                                         scope_digest)
from diamond.orchestration import (DeclarativeLaunch, run_declarative_graph,
                                   OrchestrationRuntime, OrchestrationLifecycle)
from diamond.packets import OutputContract, PacketContext, TaskPacket
from diamond.policy_ipc import PolicyIPCServerContext
from diamond.provider_contracts import Capability, ExecutionMode, ManifestValidationResult, ManifestValidationStatus
from diamond.provider_discovery import DiscoveryRecord, DiscoveryState
from diamond.provider_metadata import ProviderMetadataRecord
from diamond.provider_registry import ProviderRegistry
from diamond.skills import SkillRegistry
from diamond.store import EventStore
from diamond.validation import utc_now, canonical_json
from diamond.evidence import digest_text
from tests.guardian_assignment_support import (make_approval, make_guardian_fixture,
                                               root_guardian, child_guardian,
                                               create_guardian_chain)
from tests.test_generic_execution import CountingAdapter as RealCountingAdapter
from tests.test_orchestration_attempt_revocation import _make_adapter, _registry_for


class GuardianAssignmentEntrypointTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="diamond-test-")
        self.addCleanup(self.temporary.cleanup)
        self.project = Path(self.temporary.name) / "project"
        self.store = EventStore(self.project / ".diamond" / "diamond.sqlite3")
        self.spec, self.packet, self.attempt, self.metadata, self.gateway, self.accepted = \
            make_guardian_fixture(self.project, self.store)

    def _chain(self):
        return create_guardian_chain(self.store)

    def test_phase0_a_DeclarativeLaunch_from_dict_optional_guardian_approval(self):
        """(a) DeclarativeLaunch.from_dict: omitted=legacy accepted, explicit None/unknown key rejected."""
        from diamond.orchestration import DeclarativeLaunch
        from diamond.validation import ValidationError

        # Omitted → accepted (legacy)
        d1 = {"task_id": "a" * 32, "provider_id": "p", "adapter_id": "a", "accepted_packet_id": "pkt"}
        launch1 = DeclarativeLaunch.from_dict(d1)
        self.assertIsNone(launch1.guardian_approval_id)

        # Explicit None key → ValidationError (null not allowed; legacy path uses absence)
        d2 = dict(d1, guardian_approval_id=None)
        with self.assertRaises(ValidationError):
            DeclarativeLaunch.from_dict(d2)

        # Unknown extra key and invalid approval characters rejected
        with self.assertRaises(ValidationError):
            DeclarativeLaunch.from_dict(dict(d1, unexpected="extra"))
        with self.assertRaises(ValidationError):
            DeclarativeLaunch.from_dict(dict(d1, guardian_approval_id="???"))

        # Explicit value → accepted
        d4 = dict(d1, guardian_approval_id="guard-ref-123")
        launch4 = DeclarativeLaunch.from_dict(d4)
        self.assertEqual(launch4.guardian_approval_id, "guard-ref-123")

    def test_phase0_b_preflight_before_any_side_effects(self):
        """(b) Mixed valid+invalid graph: failure before recover_on_startup/runtime/agent/IPC/side effects.
        Accept both packets while provider metadata is authorized, then tamper it
        so the preflight detects the revoked state — failure must occur before any
        agent identity, session, IPC socket, or accepted-packet side effect is created."""
        import tempfile
        from pathlib import Path
        from diamond.store import EventStore
        from diamond.orchestration import DeclarativeLaunch, run_declarative_graph, OrchestrationRuntime, OrchestrationLifecycle
        from diamond.provider_registry import ProviderRegistry
        from diamond.provider_gateway import ProviderExecutionGateway
        from diamond.skills import SkillRegistry
        from tests.test_generic_execution import CountingAdapter as RealCountingAdapter

        # Create a fresh store for this test
        with tempfile.TemporaryDirectory(prefix="phase0-b-") as tmpdir:
            project = Path(tmpdir) / "project"
            store = EventStore(project / ".diamond" / "diamond.sqlite3")

            adapter = RealCountingAdapter()
            registry = ProviderRegistry()
            registry.register(adapter.manifest, sys.executable, adapter.adapter_id, adapter)
            registry.record_discovery(DiscoveryRecord(
                adapter.provider_id, adapter.adapter_id, sys.executable, sys.executable,
                DiscoveryState.DISCOVERED, version="1.0.0", returncode=0))
            registry.record_validation(
                adapter.provider_id,
                ManifestValidationResult(True, ManifestValidationStatus.VALIDATED, "validated"),
                (Capability.ONE_SHOT_EXECUTION, Capability.TIMEOUT_ENFORCEMENT))
            registry.mark_available(adapter.provider_id)
            registry.record_authorization(adapter.provider_id, True, ("fake auth",))
            gateway = ProviderExecutionGateway(registry)
            metadata = ProviderMetadataRecord.from_descriptor(registry.get(adapter.provider_id), utc_now())
            store.register_provider_metadata(metadata, "meta")

            # Two tasks: first valid (scoped), second will be revoked after acceptance
            spec1 = TaskSpec("1" * 32, "valid scoped task", Role.QA, Provider.CLAUDE,
                            allowed_tools=(sys.executable,), timeout_seconds=10)
            spec2 = TaskSpec("2" * 32, "revoked task", Role.QA, Provider.CLAUDE,
                            allowed_tools=(sys.executable,), timeout_seconds=10)
            store.create(spec1, "create-1")
            store.create(spec2, "create-2")

            context = PacketContext(1, "1" * 64, "2" * 64, "3" * 64)
            packet1 = TaskPacket.from_task_spec(spec1, "b" * 32, project, 1,
                                               context.plan_digest, context.base_digest,
                                               context.config_digest, SkillRegistry(()), (),
                                               OutputContract("text", (), 4096))
            packet1 = replace(packet1, provider_id=adapter.provider_id, adapter_id=adapter.adapter_id,
                             execution_policy="read_only")
            accepted1 = store.accept_packet(packet1, metadata, "accept-1")

            # Accept spec2's packet while metadata is STILL authorized (before tampering)
            packet2 = TaskPacket.from_task_spec(spec2, "c" * 32, project, 1,
                                               context.plan_digest, context.base_digest,
                                               context.config_digest, SkillRegistry(()), (),
                                               OutputContract("text", (), 4096))
            packet2 = replace(packet2, provider_id=adapter.provider_id, adapter_id=adapter.adapter_id,
                             execution_policy="read_only")
            accepted2 = store.accept_packet(packet2, metadata, "accept-2")

            root, child = create_guardian_chain(store)

            approval1 = make_approval(store, spec1, accepted1,
                ExecutionAttempt(packet1.attempt_id, spec1.task_id, 1, spec1.role, spec1.provider,
                               sys.executable, packet1.workspace_root, AttemptStatus.INTENDED, utc_now()),
                (root, child), child.guardian_id, command_id="g1")

            approval2 = make_approval(store, spec2, accepted2,
                ExecutionAttempt(packet2.attempt_id, spec2.task_id, 1, spec2.role, spec2.provider,
                               sys.executable, packet2.workspace_root, AttemptStatus.INTENDED, utc_now()),
                (root, child), child.guardian_id, command_id="g2")

            descriptors = {
                spec1.task_id: DeclarativeLaunch(spec1.task_id, metadata.provider_id, metadata.adapter_id,
                                                accepted1.accepted_packet_id, approval1),
                spec2.task_id: DeclarativeLaunch(spec2.task_id, metadata.provider_id, metadata.adapter_id,
                                                accepted2.accepted_packet_id, approval2),
            }

            lifecycle = OrchestrationLifecycle()
            # Use project-local IPC socket path (short for macOS 104-byte limit)
            ipc_dir = project / ".diamond" / "ipc"
            ipc_dir.mkdir(parents=True, exist_ok=True)
            bootstrap_ipc = PolicyIPCServerContext(
                socket_path=ipc_dir / "p0.sock",
                store=store, agent_id="controller", task_id="bootstrap", attempt_id=None,
                command_prefix="bootstrap")
            bootstrap_ipc.start()
            lifecycle.ipc_context = bootstrap_ipc

            runtime = OrchestrationRuntime(registry, provider_gateway=gateway, lifecycle=lifecycle)

            # NOW tamper provider metadata AFTER acceptance
            with store._connection(write=True) as conn:
                conn.execute("DROP TRIGGER IF EXISTS provider_metadata_no_update")
                conn.execute(
                    "UPDATE provider_metadata SET authorization_status='revoked', state='revoked' "
                    "WHERE provider_id=?",
                    (metadata.provider_id,))
                conn.execute(
                    "CREATE TRIGGER provider_metadata_no_update BEFORE UPDATE ON provider_metadata "
                    "BEGIN SELECT RAISE(ABORT, 'provider_metadata is managed by controller'); END")

            # Preflight now fails because provider_metadata was tampered AFTER acceptance
            with self.assertRaises((ExecutionGuardError, StorageError)):
                run_declarative_graph(
                    {spec1.task_id: spec1, spec2.task_id: spec2},
                    descriptors, store=store, runtime=runtime, owner="test",
                    max_workers=1, concurrency_limit=1, resume_completed=False)

            # Zero claims, receipts, agent identities, sessions, extra sockets, new accepted packets, or provider calls
            self.assertEqual(len(store.dispatch_claims(spec1.task_id)), 0)
            self.assertEqual(len(store.dispatch_claims(spec2.task_id)), 0)
            self.assertEqual(len([e for e in store.evidence(spec1.task_id) if e.kind == GUARDIAN_ASSIGN_EVIDENCE]), 0)
            self.assertEqual(len([e for e in store.evidence(spec2.task_id) if e.kind == GUARDIAN_ASSIGN_EVIDENCE]), 0)
            self.assertEqual(store.agent_identities(), ())
            self.assertEqual(store.agent_sessions(), ())
            self.assertEqual(sorted(p.name for p in ipc_dir.glob("*.sock")), ["p0.sock"])
            self.assertEqual(adapter.execute_calls, 0)
            with store._connection(write=False) as check_conn:
                self.assertEqual(check_conn.execute("SELECT COUNT(*) FROM accepted_packets").fetchone()[0], 2)
                self.assertEqual(check_conn.execute("SELECT COUNT(*) FROM agent_runtime_events").fetchone()[0], 0)
            bootstrap_ipc.stop()

    def test_phase0_c_terminal_resume_scoped_claim_descriptor_ref_omitted_swapped(self):
        """(c) Terminal resume for scoped claim with omitted/swapped ref → FAILED + reconciliation, no relaunch.
        Use the real dispatcher entrypoint with a terminal SUCCEEDED attempt."""
        from diamond.controller_dispatcher import PersistedControllerDispatcher, PersistedLaunch
        from diamond.domain import TaskStatus

        root, child = self._chain()
        approval_id = make_approval(
            self.store, self.spec, self.accepted, self.attempt, (root, child),
            child.guardian_id, command_id="guardian-resume")

        claim, bound = self.store.reserve_dispatch(
            self.packet, self.attempt, "test-owner", "cmd-resume", 2,
            guardian_approval_id=approval_id)

        # Advance attempt to SUCCEEDED terminal state via store:
        # INTENDED -> STARTED (acquire_start, revision 2) -> SUCCEEDED (revision 3)
        from diamond.evidence import ExecutionAttempt, AttemptStatus
        started_attempt = self.store.acquire_start(claim, "terminal-start")
        succeeded_attempt = replace(started_attempt, status=AttemptStatus.SUCCEEDED,
                                    revision=3, completed_at=started_attempt.started_at,
                                    detail="completed")
        self.store.update_attempt(succeeded_attempt, 2, "terminal-update")

        # Use actual dispatcher production path through dispatch()
        launch_wrong = PersistedLaunch(
            store=self.store, packet=self.packet, attempt=succeeded_attempt,
            invocation=None, cwd=Path(self.packet.workspace_root), owner="test-owner",
            registry=SkillRegistry(()), context=PacketContext(1, "1" * 64, "2" * 64, "3" * 64),
            provider_gateway=self.gateway, guardian_approval_id="wrong-ref")

        dispatcher = PersistedControllerDispatcher(
            {self.spec.task_id: launch_wrong}, resume_completed=True)
        result = dispatcher.dispatch(self.spec)

        self.assertEqual(result.status, TaskStatus.FAILED)
        self.assertIn("reconcile", result.error.lower() if result.error else "")
        # No new claim/receipt
        self.assertEqual(len(self.store.dispatch_claims(self.spec.task_id)), 1)

        # Build launch with NO ref (omitted)
        launch_none = PersistedLaunch(
            store=self.store, packet=self.packet, attempt=succeeded_attempt,
            invocation=None, cwd=Path(self.packet.workspace_root), owner="test-owner",
            registry=SkillRegistry(()), context=PacketContext(1, "1" * 64, "2" * 64, "3" * 64),
            provider_gateway=self.gateway, guardian_approval_id=None)

        dispatcher2 = PersistedControllerDispatcher(
            {self.spec.task_id: launch_none}, resume_completed=True)
        result2 = dispatcher2.dispatch(self.spec)
        self.assertEqual(result2.status, TaskStatus.FAILED)

    def test_phase0_d_two_recover_on_startup_runs(self):
        """(d) Two recover_on_startup runs with valid/missing/conflicting guardian assignments.
        Assert valid assignment produces no human_review finding; live-state only."""
        root, child = self._chain()
        approval_id = make_approval(
            self.store, self.spec, self.accepted, self.attempt, (root, child),
            child.guardian_id, command_id="guardian-recovery")

        self.store.reserve_dispatch(
            self.packet, self.attempt, "test-owner", "cmd-recovery", 2,
            guardian_approval_id=approval_id)

        # First run
        findings1 = recover_on_startup(self.store, "first")
        # Second run must be idempotent
        findings2 = recover_on_startup(self.store, "second")

        # Valid assignment produces NO reconcile_scoped_assignment finding on either run
        # (no self-certification); only inconsistent/missing receipts trigger a finding.
        scoped1 = [f for f in findings1 if f.get("recommendation") == "reconcile_scoped_assignment"]
        scoped2 = [f for f in findings2 if f.get("recommendation") == "reconcile_scoped_assignment"]
        self.assertEqual(len(scoped1), 0)
        self.assertEqual(len(scoped2), 0)
        # No false self-certification: must be live live-state only

        # Now test that a conflict DOES produce a finding
        # Drop immutable trigger, corrupt receipt (payload+digest), restore trigger
        with self.store._connection(write=True) as conn:
            conn.execute("DROP TRIGGER IF EXISTS attempt_evidence_no_update")
            corrupted = canonical_json({"operation": "guardian.assign", "attempt_id": "corrupted"})
            conn.execute(
                "UPDATE attempt_evidence SET payload_json=?, digest_sha256=? WHERE kind=?",
                (corrupted, digest_text(corrupted), "guardian_assignment"))
            conn.execute("""CREATE TRIGGER attempt_evidence_no_update BEFORE UPDATE ON attempt_evidence
                BEGIN SELECT RAISE(ABORT, 'attempt evidence is immutable'); END""")
        findings3 = recover_on_startup(self.store, "third")
        scoped3 = [f for f in findings3 if f.get("recommendation") == "reconcile_scoped_assignment"]
        self.assertEqual(len(scoped3), 1)

    def test_phase0_e_sql_fault_injection_after_consume_before_commit(self):
        """(e) SQL fault injection: BEFORE INSERT ON attempt_evidence trigger raises
        during a fresh scoped reservation. Verify attempt/capability/claim/evidence
        rolled back and approval remains APPROVED (not consumed)."""
        import sqlite3
        root, child = self._chain()
        # Use existing packet/attempt but create a new approval for this test
        approval_id = make_approval(
            self.store, self.spec, self.accepted, self.attempt, (root, child),
            child.guardian_id, command_id="guardian-sql-fault")

        # Install BEFORE INSERT trigger on attempt_evidence that raises
        with self.store._connection(write=True) as conn:
            conn.execute("""
                CREATE TRIGGER test_fault_before_evidence
                BEFORE INSERT ON attempt_evidence
                BEGIN
                    SELECT RAISE(ABORT, 'injected SQL fault');
                END
            """)

        # Try a fresh scoped reservation (not a retry) with same packet/attempt
        # This will try to insert guardian_assignment receipt which fires the trigger
        with self.assertRaises(StorageError):
            self.store.reserve_dispatch(
                self.packet, self.attempt, "test-owner", "cmd-sql-fault", 2,
                guardian_approval_id=approval_id)

        # Full rollback: no claim, no attempt, no receipt
        self.assertEqual(len(self.store.dispatch_claims(self.spec.task_id)), 0)
        receipts = [e for e in self.store.evidence(self.spec.task_id) if e.kind == GUARDIAN_ASSIGN_EVIDENCE]
        self.assertEqual(len(receipts), 0)
        # Approval must remain APPROVED (not consumed)
        approval = self.store.get_approval(approval_id)
        self.assertEqual(approval["approval_status"], "APPROVED")

        # Clean up trigger
        with self.store._connection(write=True) as conn:
            conn.execute("DROP TRIGGER IF EXISTS test_fault_before_evidence")

    def test_phase0_f_unscoped_retry_rejects_stray_assignment_receipt(self):
        """(f) Unscoped retry with stray guardian_assignment receipt raises."""
        # First, do a scoped launch to create a receipt
        root, child = self._chain()
        approval_id = make_approval(
            self.store, self.spec, self.accepted, self.attempt, (root, child),
            child.guardian_id, command_id="guardian-scoped-first")
        claim, bound = self.store.reserve_dispatch(
            self.packet, self.attempt, "test-owner", "cmd-scoped", 2,
            guardian_approval_id=approval_id)

        # Now try UNSCOPED retry with a DIFFERENT attempt_id but same task
        packet2 = replace(self.packet, attempt_id="e" * 32)
        attempt2 = ExecutionAttempt(
            "e" * 32, self.spec.task_id, 1, self.spec.role, self.spec.provider,
            sys.executable, self.packet.workspace_root, AttemptStatus.INTENDED, utc_now())
        with self.assertRaises(ConflictError):
            self.store.reserve_dispatch(
                packet2, attempt2, "test-owner", "cmd-unscoped-retry", 2)

        # Original claim/receipt intact
        self.assertEqual(len(self.store.dispatch_claims(self.spec.task_id)), 1)
        receipts = [e for e in self.store.evidence(self.spec.task_id) if e.kind == GUARDIAN_ASSIGN_EVIDENCE]
        self.assertEqual(len(receipts), 1)

    def test_orchestrate_preflight_runs_before_recovery_and_runtime(self):
        """orchestrate_command rejects bad scoped graphs before recover_on_startup or build_trusted_runtime."""
        from types import SimpleNamespace
        from unittest.mock import patch
        from diamond.orchestration import orchestrate_command

        root, child = self._chain()
        approval_id = make_approval(
            self.store, self.spec, self.accepted, self.attempt, (root, child),
            child.guardian_id, command_id="guardian-cli-pre")
        self.store.cascade_revocation(root.guardian_id, "revoked before cli", command_id="cli-revoke")
        tasks_file = self.project / "tasks.json"
        launches_file = self.project / "launches.json"
        tasks_file.write_text(json.dumps({"schema_version": 1, "tasks": [self.spec.to_dict()]}), encoding="utf-8")
        launches_file.write_text(json.dumps({"schema_version": 1, "launches": [{
            "task_id": self.spec.task_id, "provider_id": self.metadata.provider_id,
            "adapter_id": self.metadata.adapter_id,
            "accepted_packet_id": self.accepted.accepted_packet_id,
            "guardian_approval_id": approval_id,
        }]}), encoding="utf-8")
        config_path = self.project / "diamond.json"
        config_path.write_text("{}", encoding="utf-8")
        cfg = SimpleNamespace(controller=SimpleNamespace(max_workers=1))
        args = SimpleNamespace(
            project=str(self.project), state_dir=None, orchestration_command="run",
            tasks=str(tasks_file), launches=str(launches_file),
            concurrency_limit=1, owner=None, resume_completed=False,
        )
        with patch("diamond.orchestration.recover_on_startup") as mock_rec, \
             patch("diamond.orchestration.build_trusted_runtime") as mock_rt:
            with self.assertRaises(ExecutionGuardError):
                orchestrate_command(args, config_path, cfg)
            mock_rec.assert_not_called()
            mock_rt.assert_not_called()

    def test_deferred_scoped_ipc_setup_race_and_zero_allow_execution(self):
        """Scoped launches defer agent/session/IPC until post-reserve and emit zero ALLOW events."""
        from diamond.orchestration import _trusted_launches
        from diamond.provider_gateway import ProviderExecutionGateway
        from diamond.validation import parse_canonical_json
        adapter = RealCountingAdapter()
        reg = ProviderRegistry()
        reg.register(adapter.manifest, sys.executable, adapter.adapter_id, adapter)
        reg.record_discovery(DiscoveryRecord(
            adapter.provider_id, adapter.adapter_id, sys.executable, sys.executable,
            DiscoveryState.DISCOVERED, version="1.0.0", returncode=0))
        reg.record_validation(
            adapter.provider_id,
            ManifestValidationResult(True, ManifestValidationStatus.VALIDATED, "validated"),
            (Capability.ONE_SHOT_EXECUTION, Capability.TIMEOUT_ENFORCEMENT))
        reg.mark_available(adapter.provider_id)
        reg.record_authorization(adapter.provider_id, True, ("auth",))
        gw = ProviderExecutionGateway(reg)
        sock_dir = tempfile.TemporaryDirectory(prefix="dg-", dir="/tmp")
        self.addCleanup(sock_dir.cleanup)
        lc = OrchestrationLifecycle()
        bootstrap = PolicyIPCServerContext(
            socket_path=Path(sock_dir.name) / "b.sock", store=self.store,
            agent_id="controller", task_id="bootstrap", attempt_id=None, command_prefix="boot")
        bootstrap.start()
        self.addCleanup(bootstrap.stop)
        lc.ipc_context = bootstrap
        rt = OrchestrationRuntime(reg, provider_gateway=gw, lifecycle=lc, _allow_synthetic_test=True)
        root, child = self._chain()
        payload = guardian_approval_payload(
            task_id=self.spec.task_id, task_revision=1, attempt_id=self.attempt.attempt_id,
            accepted_packet_id=self.accepted.accepted_packet_id,
            packet_digest=self.accepted.packet_digest,
            guardian_id=child.guardian_id, chain=(root, child))
        req = self.store.create_approval_request(
            "controller", self.spec.task_id, self.attempt.attempt_id, None,
            "guardian.assign", payload, ["launch"], "cli-style approval", "cli-req")
        self.store.resolve_approval(
            req["approval_id"], "APPROVED", "human:alice",
            decision_evidence={"presence_token": "tok-123", "presence_backend": "native"},
            command_id="cli-req:resolve")
        descs = {self.spec.task_id: DeclarativeLaunch(
            self.spec.task_id, self.metadata.provider_id, self.metadata.adapter_id,
            self.accepted.accepted_packet_id, req["approval_id"])}
        launches = _trusted_launches({self.spec.task_id: self.spec}, descs, self.store, rt, "owner", 1)
        # Deferred: nothing created eagerly for scoped launches before dispatch.reserve
        self.assertIsNone(launches[self.spec.task_id].agent_id)
        self.assertIsNone(launches[self.spec.task_id].session_id)
        self.assertIsNone(launches[self.spec.task_id].ipc_socket_path)
        self.assertEqual(self.store.agent_identities(), ())
        self.assertEqual(self.store.agent_sessions(), ())
        self.assertEqual(lc.active_attempt_ids(), ())

        # Race: revoke guardian between preflight/_trusted_launches and dispatch.reserve
        self.store.cascade_revocation(root.guardian_id, "raced revoke", command_id="race-revoke")
        from diamond.orchestration import run_persisted_graph
        race_result = run_persisted_graph({self.spec.task_id: self.spec}, launches, concurrency_limit=1)
        self.assertFalse(race_result.all_succeeded)
        self.assertEqual(race_result.results[self.spec.task_id].status, TaskStatus.FAILED)
        self.assertEqual(adapter.execute_calls, 0)
        self.assertEqual(self.store.agent_identities(), ())
        self.assertEqual(self.store.agent_sessions(), ())
        self.assertEqual(self.store.dispatch_claims(self.spec.task_id), ())
        self.assertEqual([e for e in self.store.evidence(self.spec.task_id) if e.kind == GUARDIAN_ASSIGN_EVIDENCE], [])
        self.assertEqual(self.store.get_approval(req["approval_id"])["approval_status"], "APPROVED")

        # Now run a clean active chain end-to-end through run_declarative_graph
        root2 = GuardianScope("root-2", None, 0, ("workspace/",), "loopback", "readonly", ("read",), 1024 * 1024, 60.0, "t1")
        child2 = GuardianScope("child-2", "root-2", 1, ("workspace/c/",), "denied", "readonly", ("read",), 512 * 1024, 30.0, "t2")
        self.store.create_guardian(None, root2, command_id="r2")
        self.store.delegate_child("root-2", child2, command_id="c2")
        payload2 = guardian_approval_payload(
            self.spec.task_id, 1, self.attempt.attempt_id,
            self.accepted.accepted_packet_id, self.accepted.packet_digest, "child-2", (root2, child2))
        req2 = self.store.create_approval_request(
            "controller", self.spec.task_id, self.attempt.attempt_id, None,
            "guardian.assign", payload2, ["launch"], "clean run", "cli-req-2")
        self.store.resolve_approval(
            req2["approval_id"], "APPROVED", "human:alice",
            decision_evidence={"presence_token": "tok-456", "presence_backend": "native"},
            command_id="cli-req-2:resolve")
        descs2 = {self.spec.task_id: DeclarativeLaunch(
            self.spec.task_id, self.metadata.provider_id, self.metadata.adapter_id,
            self.accepted.accepted_packet_id, req2["approval_id"])}
        result = run_declarative_graph(
            {self.spec.task_id: self.spec}, descs2, store=self.store, runtime=rt, owner="owner", max_workers=1)
        self.assertTrue(result.all_succeeded)
        self.assertEqual(adapter.execute_calls, 1)
        self.assertEqual(len(self.store.agent_identities(self.spec.task_id)), 1)
        self.assertEqual(self.store.get_approval(req2["approval_id"])["approval_status"], "CONSUMED")
        with self.store._connection(write=False) as conn:
            allow_count = conn.execute(
                "SELECT COUNT(*) FROM agent_runtime_events WHERE entity_type='policy_decision' AND event_type='ALLOW'"
            ).fetchone()[0]
            self.assertEqual(allow_count, 0)


if __name__ == "__main__":
    unittest.main()