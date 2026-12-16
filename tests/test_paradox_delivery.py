import asyncio
import json
import sys
from uuid import uuid4

from diamond.delivery import run_discriminating_experiment
from diamond.delivery_contracts import DeliveryStatus
from diamond.domain import Role
from diamond.errors import ConflictError, ExecutionGuardError, ValidationError
from diamond.paradox import EpistemicEvidence, assess_evidence
from diamond.validation import canonical_json, parse_canonical_json
from diamond.workflow_contracts import TestCommand
from tests.test_delivery import DeliveryFixture


class DiscriminatingDeliveryExperimentTests(DeliveryFixture):
    def test_provider_pass_conflicts_with_failed_test_and_approved_rerun_is_recorded(self) -> None:
        failure_switch = self.base.resolve() / f"stage-test-failure-{uuid4().hex}"
        code = ("from pathlib import Path; raise SystemExit(1 if Path(" +
                repr(str(failure_switch)) + ").exists() else 0)")
        self.tests = (TestCommand("bounded stage-sensitive fixture", (sys.executable, "-B", "-c", code)),)
        self.requirements = canonical_json({"value-contract": {
            "description": "value() must return 42", "tests": ["bounded stage-sensitive fixture"]}})
        integrated = self.step(self.create(self.component()))
        self.assertEqual(integrated.status, DeliveryStatus.INTEGRATED, integrated.detail)
        failure_switch.write_text("make the next deterministic test invocation fail")
        rejected = self.step(integrated, self.provider(verdict="PASS"))
        self.assertEqual(rejected.status, DeliveryStatus.REJECTED)
        report = json.loads(rejected.reports_json)["qa"]
        self.assertEqual(report["epistemic_assessment"]["current_state"], "CONTRADICTED")
        self.assertEqual(report["epistemic_assessment"]["verified_state"], "REFUTED")
        self.assertEqual(self.deliveries.replay(rejected.spec.delivery_id), rejected)

        approval_count = len(self.ledger.list_approvals())
        with self.assertRaises(ValidationError):
            self.deliveries.request_discriminating_test_approval(
                rejected.spec.delivery_id, rejected.revision, Role.QA,
                "undeclared", "invalid test", "bad-experiment")
        proposal = ("bounded stage-sensitive fixture",
                    "Check whether the recorded failure is repeatable on the same candidate.")
        approval = self.deliveries.request_discriminating_test_approval(
            rejected.spec.delivery_id, rejected.revision, Role.QA, *proposal, "qa-discriminating-test")
        duplicate = self.deliveries.request_discriminating_test_approval(
            rejected.spec.delivery_id, rejected.revision, Role.QA, *proposal, "qa-discriminating-test")
        self.assertEqual(duplicate["approval_id"], approval["approval_id"])
        approval = self.ledger.get_approval(approval["approval_id"])
        self.assertEqual(approval["approval_status"], "PENDING")
        self.assertEqual(approval["requested_permissions"], ["run_declared_delivery_test"])
        operation = approval["request"]["tool_input"]
        self.assertEqual(operation["candidate_digest"], report["candidate_digest"])
        self.assertEqual(operation["tests_evidence_id"], report["tests_evidence_id"])
        self.assertEqual(operation["test_argv"], list(self.tests[0].argv))
        self.assertEqual(len(self.ledger.list_approvals()), approval_count + 1)
        self.assertEqual(self.deliveries.replay(rejected.spec.delivery_id), rejected)

        self.ledger.resolve_approval(
            approval["approval_id"], "APPROVED", "human:test",
            decision_evidence={"presence_token": "test-presence-token", "presence_backend": "mock_approve"},
            command_id="approve-qa-experiment")
        experiment = asyncio.run(run_discriminating_experiment(
            self.ledger, rejected.spec.delivery_id, rejected.revision,
            approval["approval_id"], "consume-qa-experiment"))
        self.assertEqual(experiment["assessment"]["current_state"], "CONTRADICTED")
        self.assertEqual(experiment["assessment"]["verified_state"], "REFUTED")
        self.assertEqual(self.ledger.get_approval(approval["approval_id"])["approval_status"], "CONSUMED")
        records = self.ledger.evidence(rejected.active_task_id)
        authorization = next(item for item in records if item.kind == "paradox_experiment_authorization")
        self.assertEqual(parse_canonical_json(authorization.payload_json)["approval_id"], approval["approval_id"])
        experiment_record = next(item for item in records if item.evidence_id == experiment["experiment_evidence_id"])
        self.assertEqual(parse_canonical_json(experiment_record.payload_json)["authorization_evidence_id"],
                         authorization.evidence_id)
        stored = next(item for item in self.ledger.evidence(rejected.active_task_id)
                      if item.evidence_id == experiment["experiment_evidence_id"])
        payload = parse_canonical_json(stored.payload_json)
        assertions = tuple(EpistemicEvidence.from_dict(item) for item in payload["assertions"])
        replayed = assess_evidence(payload["assessment"]["proposition_id"],
                                   payload["assessment"]["candidate_digest"], assertions,
                                   payload["assessment"]["evaluated_at"])
        self.assertEqual(replayed.evidence_digest, payload["assessment"]["evidence_digest"])
        self.assertEqual(self.deliveries.replay(rejected.spec.delivery_id), rejected)
        result_count = len([item for item in self.ledger.evidence(rejected.active_task_id)
                            if item.kind == "required_tests"])
        with self.assertRaises(ExecutionGuardError):
            asyncio.run(run_discriminating_experiment(
                self.ledger, rejected.spec.delivery_id, rejected.revision,
                approval["approval_id"], "duplicate-consume"))
        self.assertEqual(len([item for item in self.ledger.evidence(rejected.active_task_id)
                              if item.kind == "required_tests"]), result_count)
        with self.assertRaises(ConflictError):
            self.deliveries.request_discriminating_test_approval(
                rejected.spec.delivery_id, rejected.revision, Role.QA,
                "bounded stage-sensitive fixture", "another experiment is disallowed for this rejected stage",
                "second-qa-experiment")
