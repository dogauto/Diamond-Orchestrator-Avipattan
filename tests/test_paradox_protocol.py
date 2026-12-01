"""Paradox Protocol acceptance tests — declared vs observed arbitration."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from diamond.paradox import ParadoxState
from diamond.store import EventStore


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


if __name__ == "__main__":
    unittest.main()
