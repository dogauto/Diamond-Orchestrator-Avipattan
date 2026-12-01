from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from diamond.errors import CommandConflictError, ConflictError, ValidationError
from diamond.learning import LearningStore
from diamond.learning_cli import stage_evidence_lessons
from support import ProjectCase


class LearningTests(ProjectCase):
    def setUp(self):
        super().setUp()
        self.state = self.base.resolve() / "learning-state"
        self.learning = LearningStore(self.state, self.project)

    def add(self, name, body, *, kind="skill"):
        self.learning.propose(name, kind, "SQLite verification", body, f"stage:{name}")
        return self.learning.change(name, "approve", f"approve:{name}", expected=1)

    def test_read_only_empty_scope_and_cli_approval(self):
        self.assertEqual(self.learning.list(), [])
        self.assertFalse(self.state.exists())
        draft = self.cli_process("--state-dir", str(self.state), "--json", "learning", "propose", "operator-style",
            "--kind", "preference", "--title", "Output style", "--body", "Keep summaries short", "--command-id", "create")
        self.assertEqual(draft.returncode, 0, draft.stdout)
        self.assertEqual(self.learning.context("anything"), [])
        approved = self.cli_process("--state-dir", str(self.state), "--json", "learning", "approve", "operator-style",
            "--expected-revision", "1", "--command-id", "review")
        self.assertEqual(approved.returncode, 0, approved.stdout)
        self.assertEqual(self.learning.context("anything")[0]["body"], "Keep summaries short")
        self.assertEqual(LearningStore(self.state, self.base.resolve()).list(), [])

    def test_revisions_are_gated_and_rollback_stages_review(self):
        base = self.add("sqlite-checks", "Check SQLite transactions against the baseline.")
        new = ("sqlite-checks", "skill", "SQLite verification", "Check SQLite migrations.", "next")
        draft = self.learning.propose(*new, expected=base["revision"])
        self.assertEqual(self.learning.propose(*new, expected=2), draft)
        with self.assertRaises(CommandConflictError):
            self.learning.propose(*new, expected=1)
        with self.assertRaises(ConflictError):
            self.learning.change("sqlite-checks", "approve", "stale", expected=2)
        self.assertIn("baseline", self.learning.context("SQLite")[0]["body"])
        self.learning.change("sqlite-checks", "approve", "revise", expected=3)
        self.learning.change("sqlite-checks", "rollback", "revert", expected=4, previous=2)
        self.assertIn("migrations", self.learning.context("SQLite")[0]["body"])
        self.learning.change("sqlite-checks", "approve", "revert-approved", expected=5)
        self.assertIn("baseline", self.learning.context("SQLite")[0]["body"])
        self.assertEqual(len(self.learning.history("sqlite-checks")), 6)

    def test_curator_archives_only_eligible_unused_skills(self):
        old = (datetime.now(timezone.utc) - timedelta(days=45)).isoformat(timespec="microseconds")
        with patch("diamond.learning.utc_now", return_value=old):
            for name in ("unused", "pinned", "locked", "recently-used"):
                self.add(name, "Check SQLite migrations before opening production database transactions.")
        self.learning.change("pinned", "pin", "pin", expected=2)
        self.learning.change("locked", "lock", "lock", expected=2)
        with self.assertRaises(ConflictError):
            self.learning.change("locked", "archive", "no-archive", expected=3)
        selected = [entry for entry in self.learning.context("sqlite") if entry["name"] == "recently-used"]
        self.learning.record_use(selected, "a" * 32)
        self.learning.record_use(selected, "a" * 32)
        preview = self.learning.curate(14, 30)
        self.assertIn(["recently-used", "unused"], preview["consolidation_candidates"])
        self.assertEqual(self.learning.curate(14, 30, apply=True)["archived"], ["unused"])
        self.assertEqual(self.learning.curate(14, 30, apply=True)["archived"], [])
        restored = self.learning.change("unused", "restore", "restore", expected=3)
        self.assertFalse(restored["archived"])
        self.assertEqual(self.learning.scoped_attempts(), ("a" * 32,))
        self.assertEqual(next(item["uses"] for item in self.learning.list() if item["name"] == "recently-used"), 1)

    def test_consolidation_records_approved_sources_and_preserves_them(self):
        self.add("test-one", "Check SQLite test one")
        self.add("test-two", "Check SQLite test two")
        draft = self.learning.propose("combined", "skill", "SQLite tests", "Run both checks", "merge",
            source="consolidation", source_skills=(("test-one", 2), ("test-two", 2)))
        self.assertEqual(draft["draft"]["references"], ["skill:test-one:2", "skill:test-two:2"])
        self.assertEqual({entry["name"] for entry in self.learning.context("SQLite")}, {"test-one", "test-two"})
        with self.assertRaises(ConflictError):
            self.learning.propose("stale", "skill", "SQLite tests", "Run both checks", "merge-stale",
                source="consolidation", source_skills=(("test-one", 1), ("test-two", 2)))

    def test_evidence_review_stages_only_correlated_later_passes(self):
        row = {"adjudication": "later_pass_observed", "category": "test_failure", "known_task_lineages": 2,
               "signature": "b" * 64, "evidence_ids": ["c" * 32], "resolution_evidence_ids": ["d" * 32]}
        report = {"read_window": {"truncated": False}, "historical_candidates": [
            {**row, "signature": "e" * 64, "known_task_lineages": 1}, row]}
        staged, = stage_evidence_lessons(self.learning, report, 5)
        self.assertEqual(staged["draft"]["source"], "evidence_review")
        self.assertEqual(len(self.learning.list()), 1)
        self.assertEqual(self.learning.context("test failure"), [])
        self.assertEqual(stage_evidence_lessons(self.learning, report, 5), [])
        report["read_window"]["truncated"] = True
        with self.assertRaises(ValidationError):
            stage_evidence_lessons(self.learning, report, 5)

    def test_credential_like_values_are_rejected(self):
        with patch.dict("os.environ", {"DIAMOND_TEST_TOKEN": "sample-credential-value"}):
            with self.assertRaises(ValidationError):
                self.learning.propose("unsafe", "skill", "Sample", "Used sample-credential-value", "unsafe")
        self.assertFalse(self.state.exists())
