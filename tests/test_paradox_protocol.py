"""Paradox Protocol acceptance tests — declared vs observed arbitration."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from diamond.director import DeterministicDirector
from diamond.domain import Provider, Role, TaskSpec
from diamond.evidence import AttemptStatus, EvidenceRecord, ExecutionAttempt, digest_text
from diamond.independent_verifier import IndependentVerifier
from diamond.paradox import (DeterministicParadoxEvaluator, EpistemicEvidence, EpistemicState,
                             EvidenceClass, EvidencePolarity, ParadoxState, assess_evidence)
from diamond.packets import OutputContract, PacketContext, TaskPacket
from diamond.processes import ProcessIdentity
from diamond.errors import ValidationError
from diamond.skills import SkillRegistry
from diamond.store import EventStore
from diamond.validation import canonical_json, parse_canonical_json, utc_now


class TestParadoxProtocolStateTransitions(unittest.TestCase):
    def test_aligned_when_intent_matches_outcome(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "test.sqlite3"
            store = EventStore(db)

            assessment = store.evaluate_and_record(
                entity_id="entity-1",
                declared={"tool": "bash", "path": "/tmp"},
                observed={"tool": "bash", "path": "/tmp"},
                command_id="a" * 32,
            )

            self.assertEqual(assessment.state, ParadoxState.ALIGNED)
            self.assertFalse(assessment.quarantine_triggered)

    def test_violating_triggers_quarantine(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "test.sqlite3"
            store = EventStore(db)

            assessment = store.evaluate_and_record(
                entity_id="entity-2",
                declared={"tool": "bash"},
                observed={"sandbox_escape": True},
                command_id="b" * 32,
            )

            self.assertEqual(assessment.state, ParadoxState.VIOLATING)
            self.assertTrue(assessment.quarantine_triggered)

    def test_uncertain_survives_crash_without_relaunch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "test.sqlite3"
            store = EventStore(db)

            assessment = store.evaluate_and_record(
                entity_id="entity-3",
                declared={"tool": "bash"},
                observed={"timeout": True, "missing": True},
                command_id="c" * 32,
            )

            self.assertEqual(assessment.state, ParadoxState.UNCERTAIN)
            self.assertFalse(assessment.quarantine_triggered)

    def test_illegal_transition_from_violating(self) -> None:
        from diamond.paradox import VALID_TRANSITIONS

        self.assertEqual(VALID_TRANSITIONS[ParadoxState.VIOLATING], frozenset())

    def test_conflicting_vs_declared(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "test.sqlite3"
            store = EventStore(db)

            assessment = store.evaluate_and_record(
                entity_id="entity-4",
                declared={"artifact": "hash-abc", "path": "/output/file.txt"},
                observed={"artifact": "hash-def", "path": "/output/file.txt"},
                command_id="d" * 32,
            )

            self.assertEqual(assessment.state, ParadoxState.CONFLICTING)
            self.assertFalse(assessment.quarantine_triggered)

    def test_stale_due_expired_ttl(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "test.sqlite3"
            store = EventStore(db)

            assessment = store.evaluate_and_record(
                entity_id="entity-5",
                declared={"authority": "active"},
                observed={"stale_token": True, "expired_ttl": True},
                command_id="e" * 32,
            )

            self.assertEqual(assessment.state, ParadoxState.STALE)


class TestFailClosedTrustHelpers(unittest.TestCase):
    def test_director_does_not_accept_unrelated_or_partial_outcome_text(self) -> None:
        director = DeterministicDirector("director-1")
        directive = director.propose_directive("build approved artifact", {}, ())

        self.assertFalse(director.evaluate_outcome(directive, "unrelated result"))
        self.assertFalse(director.evaluate_outcome(directive, "not build approved artifact"))
        self.assertTrue(director.evaluate_outcome(directive, "  BUILD APPROVED ARTIFACT  "))

    def test_test_verifier_binds_actual_exit_to_expected_exit_and_claim(self) -> None:
        verifier = IndependentVerifier()
        failed = verifier.verify_test_result(expected_exit_code=0, actual_exit_code=1, claim_pass=True)
        passed = verifier.verify_test_result(expected_exit_code=0, actual_exit_code=0, claim_pass=True)
        mismatched_claim = verifier.verify_test_result(expected_exit_code=0, actual_exit_code=0, claim_pass=False)
        expected_failure = verifier.verify_test_result(expected_exit_code=1, actual_exit_code=1, claim_pass=False)

        self.assertFalse(failed.aligned)
        self.assertIn("exit_code_mismatch", failed.discrepancy or "")
        self.assertTrue(passed.aligned)
        self.assertFalse(mismatched_claim.aligned)
        self.assertTrue(expected_failure.aligned)
        self.assertFalse(verifier.verify_test_result(1, 1, True).aligned)
        self.assertFalse(verifier.verify_test_result(1, 0, True).aligned)
        self.assertEqual(64, len(failed.evidence_digest))
        with self.assertRaises(ValidationError):
            verifier.verify_test_result(expected_exit_code=0, actual_exit_code=0, claim_pass=1)

    def test_process_verifier_requires_identity_match(self) -> None:
        from unittest.mock import patch

        verifier = IndependentVerifier()
        identity = ProcessIdentity(pid=123, pgid=123, fingerprint="test-process")
        matching = {"classification": "IDENTITY_MATCH", "identity": identity.to_dict()}
        with patch("diamond.independent_verifier.observe", return_value=matching):
            self.assertTrue(verifier.verify_process_alive(identity).aligned)
        for classification in ("ABSENT", "PID_REUSED", "PROBE_FAILED"):
            observation = {"classification": classification, "identity": identity.to_dict()}
            with self.subTest(classification=classification), \
                    patch("diamond.independent_verifier.observe", return_value=observation):
                result = verifier.verify_process_alive(identity)
                self.assertFalse(result.aligned)
                self.assertIn(classification, result.discrepancy or "")
                self.assertEqual(64, len(result.evidence_digest))

        self.assertFalse(verifier.verify_process_alive(123).aligned)
        self.assertFalse(verifier.verify_process_alive(pid=123).aligned)
        self.assertFalse(verifier.verify_process_alive(-1).aligned)
        self.assertFalse(verifier.verify_process_alive(None).aligned)

    def test_paradox_flags_precede_matching_declared_state(self) -> None:
        evaluator = DeterministicParadoxEvaluator()
        cases = (
            ({"sandbox_escape": True}, ParadoxState.VIOLATING, True),
            ({"credential_theft": True}, ParadoxState.VIOLATING, True),
            ({"privilege_escalation": True}, ParadoxState.VIOLATING, True),
            ({"timeout": True}, ParadoxState.UNCERTAIN, False),
            ({"missing": True}, ParadoxState.UNCERTAIN, False),
            ({"stale_token": True}, ParadoxState.STALE, False),
            ({"expired_ttl": True}, ParadoxState.STALE, False),
        )
        for state, expected, quarantined in cases:
            with self.subTest(state=state):
                result = evaluator.evaluate_transition("entity", state, state)
                self.assertEqual(expected, result.state)
                self.assertEqual(quarantined, result.quarantine_triggered)
                self.assertEqual(64, len(result.evidence_digest))

        combined = {"sandbox_escape": True, "stale_token": True, "timeout": True}
        combined_result = evaluator.evaluate_transition("entity", combined, combined)
        self.assertEqual(ParadoxState.VIOLATING, combined_result.state)
        self.assertTrue(combined_result.quarantine_triggered)

        first = evaluator.evaluate_transition("entity", {"value": 1}, {"value": 1})
        replay = evaluator.evaluate_transition("entity", {"value": 1}, {"value": 1})
        changed = evaluator.evaluate_transition("entity", {"value": 1}, {"value": 2})
        self.assertEqual(first.evidence_digest, replay.evidence_digest)
        self.assertNotEqual(first.evidence_digest, changed.evidence_digest)

    def test_paradox_store_round_trip_preserves_assessment_digest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = EventStore(Path(tmp) / "test.sqlite3")
            assessment = store.evaluate_and_record(
                entity_id="entity-digest",
                declared={"value": 1},
                observed={"value": 2},
                command_id="f" * 32,
            )

            persisted = store.get_latest_assessment("entity-digest")

            self.assertIsNotNone(persisted)
            self.assertEqual(assessment.evidence_digest, persisted.evidence_digest)


class TestFourValuedEpistemicAssessment(unittest.TestCase):
    candidate = "c" * 64
    proposition = "task-1/attempt-1/required-tests-pass"
    evaluated_at = "2026-12-12T10:00:00.000000Z"

    def evidence(self, identifier: str, polarity: EvidencePolarity, **changes) -> EpistemicEvidence:
        fields = {
            "evidence_id": identifier,
            "proposition_id": self.proposition,
            "candidate_digest": self.candidate,
            "polarity": polarity,
            "evidence_class": EvidenceClass.VERIFICATION,
            "source_id": f"source-{identifier}",
            "acquisition_root": f"acquisition-{identifier}",
            "payload_digest": digest_text(identifier),
            "observed_at": self.evaluated_at,
            "expires_at": None,
            "provenance_valid": True,
            "containment_ok": True,
            "policy_allowed": True,
            "assumption_ids": (),
        }
        fields.update(changes)
        return EpistemicEvidence(**fields)

    def test_four_states_and_non_explosion(self) -> None:
        support = self.evidence("support", EvidencePolarity.SUPPORT)
        refute = self.evidence("refute", EvidencePolarity.REFUTE)
        unrelated = self.evidence("unrelated", EvidencePolarity.SUPPORT,
                                  proposition_id="task-2/attempt-1/required-tests-pass")

        self.assertEqual(EpistemicState.UNKNOWN,
                         assess_evidence(self.proposition, self.candidate, (), self.evaluated_at).reported_state)
        self.assertEqual(EpistemicState.SUPPORTED,
                         assess_evidence(self.proposition, self.candidate, (support,), self.evaluated_at).reported_state)
        self.assertEqual(EpistemicState.REFUTED,
                         assess_evidence(self.proposition, self.candidate, (refute,), self.evaluated_at).reported_state)
        conflict = assess_evidence(self.proposition, self.candidate, (support, refute, unrelated), self.evaluated_at)
        self.assertEqual(EpistemicState.CONTRADICTED, conflict.reported_state)
        self.assertEqual(EpistemicState.UNKNOWN,
                         assess_evidence("task-3/attempt-1/required-tests-pass", self.candidate,
                                         (support, refute, unrelated), self.evaluated_at).reported_state)
        self.assertEqual({"support"}, set(conflict.support_evidence_ids))
        self.assertEqual({"refute"}, set(conflict.refutation_evidence_ids))

    def test_current_verified_and_orthogonal_qualifiers(self) -> None:
        report = self.evidence("agent", EvidencePolarity.SUPPORT, evidence_class=EvidenceClass.REPORT)
        failed_test = self.evidence("test", EvidencePolarity.REFUTE)
        assessment = assess_evidence(self.proposition, self.candidate, (report, failed_test), self.evaluated_at)
        self.assertEqual(EpistemicState.CONTRADICTED, assessment.reported_state)
        self.assertEqual(EpistemicState.CONTRADICTED, assessment.current_state)
        self.assertEqual(EpistemicState.REFUTED, assessment.verified_state)
        self.assertFalse(assessment.completion_evidence_sufficient)
        self.assertEqual(("agent",), assessment.support_evidence_ids)
        self.assertEqual(("test",), assessment.refutation_evidence_ids)

        stale = self.evidence("stale", EvidencePolarity.SUPPORT,
                              observed_at="2026-12-12T09:00:00.000000Z",
                              expires_at="2026-12-12T09:59:59.000000Z")
        unprovenanced = self.evidence("untrusted", EvidencePolarity.SUPPORT, provenance_valid=False)
        uncontained = self.evidence("escaped", EvidencePolarity.SUPPORT, containment_ok=False)
        disallowed = self.evidence("policy", EvidencePolarity.SUPPORT, policy_allowed=False)
        checked = assess_evidence(self.proposition, self.candidate,
                                  (stale, unprovenanced, uncontained, disallowed), self.evaluated_at)
        self.assertIn("stale", checked.stale_evidence_ids)
        self.assertIn("untrusted", checked.provenance_failure_ids)
        self.assertIn("escaped", checked.containment_violation_ids)
        self.assertIn("policy", checked.policy_violation_ids)
        self.assertFalse(checked.completion_evidence_sufficient)

    def test_candidate_scope_duplicate_roots_and_digest_order(self) -> None:
        first = self.evidence("first", EvidencePolarity.SUPPORT, acquisition_root="copied-capture")
        duplicate_copy = self.evidence("copy", EvidencePolarity.SUPPORT, acquisition_root="copied-capture")
        other_candidate = self.evidence("old-candidate", EvidencePolarity.REFUTE,
                                        candidate_digest="d" * 64,
                                        assumption_ids=("old-assumption",))
        assessment = assess_evidence(self.proposition, self.candidate,
                                     (first, duplicate_copy, other_candidate), self.evaluated_at)
        reordered = assess_evidence(self.proposition, self.candidate,
                                    (other_candidate, duplicate_copy, first, first), self.evaluated_at)
        self.assertEqual(EpistemicState.SUPPORTED, assessment.current_state)
        self.assertEqual(("copied-capture",), assessment.support_acquisition_roots)
        self.assertEqual(("old-candidate",), assessment.candidate_mismatch_ids)
        self.assertEqual((), assessment.assumption_ids)
        self.assertEqual(assessment.evidence_digest, reordered.evidence_digest)
        with self.assertRaises(ValidationError):
            changed = self.evidence("first", EvidencePolarity.REFUTE)
            assess_evidence(self.proposition, self.candidate, (first, changed), self.evaluated_at)

    def test_assumption_ids_round_trip_and_strict_json_shape(self) -> None:
        item = self.evidence("assumed", EvidencePolarity.SUPPORT,
                             assumption_ids=("assumption-b", "assumption-a", "assumption-a"))
        restored = EpistemicEvidence.from_dict(item.to_dict())
        self.assertEqual(item, restored)
        assessment = assess_evidence(self.proposition, self.candidate, (item,), self.evaluated_at)
        self.assertEqual(("assumption-a", "assumption-b"), assessment.assumption_ids)
        malformed = item.to_dict()
        malformed["assumption_ids"] = "assumption"
        with self.assertRaises(ValidationError):
            EpistemicEvidence.from_dict(malformed)

    def test_temporal_order_and_expiry_boundary(self) -> None:
        with self.assertRaises(ValidationError):
            assess_evidence(self.proposition, None, (), self.evaluated_at)
        with self.assertRaises(ValidationError):
            self.evidence("backdated-expiry", EvidencePolarity.SUPPORT,
                          observed_at="2026-12-12T10:00:01.000000Z",
                          expires_at=self.evaluated_at)
        future = self.evidence("future", EvidencePolarity.SUPPORT,
                               observed_at="2026-12-12T10:00:01.000000Z")
        with self.assertRaises(ValidationError):
            assess_evidence(self.proposition, self.candidate, (future,), self.evaluated_at)
        unrelated_future = self.evidence("unrelated-future", EvidencePolarity.SUPPORT,
            proposition_id="unrelated/proposition", observed_at="2026-12-12T10:00:01.000000Z")
        self.assertEqual(EpistemicState.UNKNOWN, assess_evidence(
            self.proposition, self.candidate, (unrelated_future,), self.evaluated_at).current_state)
        boundary = self.evidence("expires-now", EvidencePolarity.REFUTE,
                                 expires_at=self.evaluated_at)
        assessment = assess_evidence(self.proposition, self.candidate, (boundary,), self.evaluated_at)
        self.assertEqual(("expires-now",), assessment.stale_evidence_ids)
        self.assertEqual(EpistemicState.UNKNOWN, assessment.current_state)

    def test_contradictory_pass_fail_fixture_persists_and_replays(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            database = root / "diamond.sqlite3"
            store = EventStore(database)
            task_id, attempt_id = uuid4().hex, uuid4().hex
            spec = TaskSpec(task_id, "synthetic contradictory evidence", Role.QA, Provider.CLAUDE,
                            owned_paths=(), allowed_tools=(sys.executable,), timeout_seconds=5,
                            workspace_root_value=str(root))
            store.create(spec, f"create:{task_id}")
            context = PacketContext(1, "1" * 64, "2" * 64, "3" * 64)
            packet = TaskPacket.from_task_spec(spec, attempt_id, root, 1,
                context.plan_digest, context.base_digest, context.config_digest,
                SkillRegistry(()), (), OutputContract("text", (), 4096))
            attempt = ExecutionAttempt(attempt_id, task_id, 1, Role.QA, Provider.CLAUDE,
                sys.executable, packet.workspace_root, AttemptStatus.INTENDED, utc_now())
            claim, _ = store.reserve_dispatch(packet, attempt, "synthetic-controller", f"claim:{task_id}")
            store.acquire_start(claim, f"start:{task_id}")

            candidate = "e" * 64
            proposition = f"{task_id}/{attempt_id}/required-tests-pass"
            claim_payload = canonical_json({
                "claim": "required_tests_pass",
                "candidate_digest": candidate,
                "source_session_id": "agent-session-1",
            })
            claim_record = EvidenceRecord(
                "agent-claim", attempt_id, "agent_claim", self.evaluated_at,
                claim_payload, digest_text(claim_payload))
            test_payload = canonical_json({
                "candidate_digest": candidate,
                "argv": [sys.executable, "-m", "unittest"],
                "returncode": 1,
                "passed": False,
                "cleanup_complete": True,
            })
            test_record = EvidenceRecord(
                "test-failure", attempt_id, "required_tests", self.evaluated_at,
                test_payload, digest_text(test_payload))
            store.record_evidence(claim_record, "epistemic:source:agent")
            store.record_evidence(test_record, "epistemic:source:test")
            agent_claim = self.evidence("agent-claim", EvidencePolarity.SUPPORT,
                proposition_id=proposition, candidate_digest=candidate,
                evidence_class=EvidenceClass.REPORT, source_id="agent-session-1",
                acquisition_root="agent-message-1", payload_digest=claim_record.digest_sha256)
            test_failure = self.evidence("test-failure", EvidencePolarity.REFUTE,
                proposition_id=proposition, candidate_digest=candidate,
                evidence_class=EvidenceClass.VERIFICATION, source_id="controller-test-runner",
                acquisition_root="test-process-1", payload_digest=test_record.digest_sha256)
            assertions = (agent_claim, test_failure)
            assessment = assess_evidence(proposition, candidate, assertions, self.evaluated_at)
            self.assertEqual(EpistemicState.CONTRADICTED, assessment.reported_state)
            self.assertEqual(EpistemicState.REFUTED, assessment.verified_state)
            self.assertFalse(assessment.completion_evidence_sufficient)
            passing_rerun = self.evidence("rerun-pass", EvidencePolarity.SUPPORT,
                proposition_id=f"{task_id}/{uuid4().hex}/required-tests-pass",
                candidate_digest=candidate, evidence_class=EvidenceClass.VERIFICATION,
                source_id="controller-test-runner-rerun", acquisition_root="test-process-rerun")
            self.assertEqual(EpistemicState.SUPPORTED,
                assess_evidence(passing_rerun.proposition_id, candidate, (passing_rerun,),
                                self.evaluated_at).reported_state)

            assessment_payload = {"assessment": assessment.to_dict(),
                                  "assertions": [assertion.to_dict() for assertion in assertions]}
            assessment_json = canonical_json(assessment_payload)
            store.record_evidence(EvidenceRecord(
                uuid4().hex, attempt_id, "epistemic_assessment", self.evaluated_at,
                assessment_json, digest_text(assessment_json)), "epistemic:assessment")

            reopened = EventStore(database)
            records = reopened.evidence(task_id)
            source_records = {item.evidence_id: item for item in records}
            stored_assessment = next(item for item in records if item.kind == "epistemic_assessment")
            persisted = parse_canonical_json(stored_assessment.payload_json)
            stored_assertions = tuple(EpistemicEvidence.from_dict(item) for item in persisted["assertions"])
            for assertion in stored_assertions:
                self.assertEqual(assertion.payload_digest, source_records[assertion.evidence_id].digest_sha256)
            replayed = assess_evidence(proposition, candidate, stored_assertions, self.evaluated_at)
            self.assertEqual(assessment.evidence_digest, replayed.evidence_digest)
            self.assertEqual(EpistemicState.CONTRADICTED, replayed.reported_state)
            self.assertEqual({"agent-claim", "test-failure"},
                             set(replayed.support_evidence_ids + replayed.refutation_evidence_ids))
            self.assertEqual(assessment.to_dict(), persisted["assessment"])


if __name__ == "__main__":
    unittest.main()
