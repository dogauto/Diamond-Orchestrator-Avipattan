import sys
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from diamond.domain import Provider, Role, TaskSpec
from diamond.errors import StorageError, ValidationError
from diamond.evidence import AttemptStatus, EvidenceRecord, ExecutionAttempt, digest_text
from diamond.improvement_store import ImprovementStore, source_manifest
from diamond.learning_recall import recall_history
from diamond.schema import SCHEMA_STATEMENTS
from diamond.store import EventStore
from diamond.validation import canonical_json, utc_now
from diamond.workflow_contracts import TestCommand as TrustedTest, WorkflowSpec
from diamond.workflow_store import WorkflowStore
from support import ProjectCase


class LearningRecallTests(ProjectCase):
    def setUp(self):
        super().setUp()
        self.project = self.project.resolve()
        self.ledger = EventStore(self.base.resolve() / "state/ledger.sqlite3")

    def record(self, index, root, kind, payload, *, identities=None, created_at=None):
        task, attempt = identities or (f"{index:032x}", f"{index + 100:032x}")
        self.ledger.create(TaskSpec(task, "Private task prompt", Role.BUILDER, Provider.CLAUDE), f"task:{index}")
        self.ledger.begin_attempt(ExecutionAttempt(attempt, task, 1, Role.BUILDER, Provider.CLAUDE,
            sys.executable, str(root), AttemptStatus.INTENDED, utc_now()), f"attempt:{index}")
        encoded = canonical_json(payload)
        record = EvidenceRecord(f"{index + 1000:032x}", attempt, kind, created_at or utc_now(), encoded, digest_text(encoded))
        return self.ledger.record_evidence(record, f"evidence:{index}")

    def test_matches_test_names_and_returns_only_safe_metadata(self):
        record = self.record(1, self.project, "required_tests", {"passed": False, "tests": [
            {"name": "dependency verification", "passed": False, "stderr": "private terminal data"}]})
        self.record(2, self.base.resolve(), "required_tests", {"passed": False, "tests": [
            {"name": "dependency verification", "passed": False}]})
        summary, = recall_history(self.ledger, self.project, "dependency FAILED")
        self.assertEqual(summary["evidence_id"], record.evidence_id)
        self.assertEqual(summary["summary"], "Required tests: failed")
        self.assertNotIn("private terminal data", str(summary))
        self.assertNotIn("dependency verification", str(summary))
        self.assertEqual(recall_history(self.ledger, self.project, "Private task prompt"), [])
        self.assertEqual(recall_history(self.ledger, self.project, "' OR 1=1 --"), [])

    def test_resolves_checkpoint_attempts_to_their_registered_project(self):
        shadow = self.base.resolve() / "checkpoint"
        shadow.mkdir()
        workflow_id = "a" * 32
        config_digest = "0" * 64
        spec = WorkflowSpec(workflow_id, "Private workflow prompt", str(shadow), ("src/value.py",),
                            (TrustedTest("value", (sys.executable, "-V")),), Provider.CLAUDE,
                            Provider.CODEX, config_digest, "{}")
        workflows = WorkflowStore(self.ledger)
        workflows.create(spec, "workflow:create")
        ImprovementStore(self.ledger).register(workflow_id, self.project, source_manifest(self.project), config_digest)
        active = workflows.start(workflow_id, 1, "workflow:start")
        record = self.record(1, shadow, "workflow_verification", {"passed": True},
                             identities=(active.active_task_id, active.active_attempt_id))
        summary, = recall_history(self.ledger, self.project, "workflow passed")
        self.assertEqual((summary["evidence_id"], summary["workflow_id"]), (record.evidence_id, workflow_id))
        self.assertEqual(recall_history(self.ledger, shadow, "workflow passed"), [])
        self.assertEqual(recall_history(self.ledger, shadow, "workflow passed", scoped_attempts=(record.attempt_id,)), [])

        review = self.base.resolve() / "review"
        review.mkdir()
        delivery_id = "b" * 32
        report = self.record(2, review, "delivery_gate", {"passed": True, "response": "private output"})
        # Seed the delivery projection consumed by the recall query. Delivery workflow validation has its own tests.
        components = canonical_json([{"workflow_id": workflow_id}])
        snapshot = canonical_json({"spec": {"components_json": components}})
        with self.ledger._connection(write=True) as connection:
            connection.execute("INSERT INTO deliveries VALUES (?,?,?,?)", (delivery_id, 2, "INTEGRATING", snapshot))
            connection.execute("INSERT INTO delivery_events VALUES (?,?,?,?,?,?)", (delivery_id, 2, "STARTED", utc_now(),
                "delivery:start", canonical_json({"attempt_id": report.attempt_id})))
        summary, = recall_history(self.ledger, self.project, "delivery passed")
        self.assertEqual((summary["evidence_id"], summary["delivery_id"]), (report.evidence_id, delivery_id))
        self.assertNotIn("private output", str(summary))
        self.assertEqual(recall_history(self.ledger, review, "delivery passed"), [])
        self.assertEqual(recall_history(self.ledger, review, "delivery passed", scoped_attempts=(report.attempt_id,)), [])

    def test_trusted_attempt_scope_covers_detached_workspaces_without_hiding_local_history(self):
        detached = self.record(1, self.base.resolve(), "provider_result", {"execution_status": "succeeded"})
        local = self.record(2, self.project, "provider_result", {"execution_status": "succeeded"})
        self.assertEqual([row["evidence_id"] for row in recall_history(self.ledger, self.project, "provider")],
                         [local.evidence_id])
        associated = recall_history(self.ledger, self.project, "provider", scoped_attempts=(detached.attempt_id,))
        self.assertEqual([row["evidence_id"] for row in associated], [local.evidence_id, detached.evidence_id])
        with self.assertRaises(ValidationError):
            recall_history(self.ledger, self.project, "provider", scoped_attempts=("invalid",))

    def test_verifies_evidence_integrity_before_using_it_in_recall(self):
        record = self.record(1, self.project, "workflow_verification", {"passed": True})
        trigger = next(statement for statement in SCHEMA_STATEMENTS
                       if statement.startswith("CREATE TRIGGER attempt_evidence_no_update"))
        with closing(sqlite3.connect(self.ledger.database)) as connection:
            connection.execute("DROP TRIGGER attempt_evidence_no_update")
            connection.execute("UPDATE attempt_evidence SET digest_sha256=? WHERE evidence_id=?", ("0" * 64, record.evidence_id))
            connection.execute(trigger)
            connection.commit()
        with self.assertRaises(StorageError):
            recall_history(self.ledger, self.project, "verified")

    def test_honors_limit_and_scan_budget_and_excludes_future_rows(self):
        self.assertEqual(recall_history(self.ledger, self.project, "provider"), [])
        self.assertFalse(self.ledger.database.exists())
        first = self.record(1, self.project, "provider_result", {"execution_status": "succeeded"})
        second = self.record(2, self.project, "provider_result", {"execution_status": "succeeded"})
        future = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(timespec="microseconds").replace("+00:00", "Z")
        self.record(3, self.project, "provider_result", {"execution_status": "succeeded"}, created_at=future)
        entries = recall_history(self.ledger, self.project, "succeeded")
        self.assertEqual([row["evidence_id"] for row in entries], [second.evidence_id, first.evidence_id])
        self.assertEqual(recall_history(self.ledger, self.project, "succeeded", limit=1), entries[:1])
        self.record(4, self.base.resolve(), "provider_result", {"execution_status": "succeeded"})
        with patch("diamond.learning_recall._MAX_ROWS", 1):
            self.assertEqual(recall_history(self.ledger, self.project, "succeeded"), [])
        with self.assertRaises(ValidationError):
            recall_history(self.ledger, self.project, "succeeded", limit=51)
