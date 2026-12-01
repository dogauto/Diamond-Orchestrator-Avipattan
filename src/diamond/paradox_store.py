"""EventStore mixin for the Diamond Paradox Protocol."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from uuid import uuid4

from .errors import NotFoundError, StorageError, ValidationError
from .paradox import ParadoxAssessment, ParadoxState, DeterministicParadoxEvaluator
from .evidence import digest_text
from .validation import canonical_json, command_id as validate_command_id, text, utc_now
import json


@dataclass(frozen=True)
class ParadoxRecord:
    evaluation_id: str
    entity_id: str
    state: ParadoxState
    declared_state: dict[str, Any]
    observed_state: dict[str, Any]
    discrepancy_detail: str
    evidence_digest: str
    quarantine_triggered: bool
    created_at: str
    command_id: str


class ParadoxStoreMixin:
    """Persistence operations for Paradox Protocol evaluations."""

    def _get_evaluator(self) -> DeterministicParadoxEvaluator:
        # Create evaluator on demand (no __init__ to avoid instance conflicts)
        if not hasattr(self, '_paradox_evaluator'):
            self._paradox_evaluator = DeterministicParadoxEvaluator()
        return self._paradox_evaluator

    def evaluate_and_record(
        self,
        entity_id: str,
        declared: dict[str, Any],
        observed: dict[str, Any],
        command_id: str,
    ) -> ParadoxAssessment:
        validate_command_id(command_id)
        evaluator = self._get_evaluator()
        assessment = evaluator.evaluate_transition(entity_id, declared, observed)

        evidence_digest = digest_text(canonical_json(assessment.observed_state))
        record = ParadoxRecord(
            evaluation_id=uuid4().hex,
            entity_id=entity_id,
            state=assessment.state,
            declared_state=assessment.declared_state,
            observed_state=assessment.observed_state,
            discrepancy_detail=assessment.discrepancy_detail,
            evidence_digest=evidence_digest,
            quarantine_triggered=assessment.quarantine_triggered,
            created_at=utc_now(),
            command_id=command_id,
        )

        request_json = canonical_json({
            "operation": "record_paradox",
            "assessment": {
                "evaluation_id": record.evaluation_id,
                "entity_id": record.entity_id,
                "state": record.state.value,
                "declared_state": record.declared_state,
                "observed_state": record.observed_state,
                "discrepancy_detail": record.discrepancy_detail,
                "evidence_digest": record.evidence_digest,
                "quarantine_triggered": record.quarantine_triggered,
                "created_at": record.created_at,
            }
        })
        with self._connection(write=True) as connection:
            previous = connection.execute(
                "SELECT request_json FROM agent_runtime_commands WHERE command_id=?", (command_id,)
            ).fetchone()
            if previous:
                if previous["request_json"] != request_json:
                    raise StorageError(f"command {command_id} already committed different input")

            connection.execute(
                "CREATE TABLE IF NOT EXISTS paradox_evaluations ("
                "evaluation_id TEXT PRIMARY KEY, entity_id TEXT NOT NULL,"
                "state TEXT NOT NULL, declared_state_json TEXT NOT NULL,"
                "observed_state_json TEXT NOT NULL, discrepancy_detail TEXT NOT NULL,"
                "evidence_digest TEXT NOT NULL, quarantine_triggered INTEGER NOT NULL,"
                "created_at TEXT NOT NULL, command_id TEXT NOT NULL UNIQUE,"
                "request_json TEXT NOT NULL) WITHOUT ROWID"
            )
            connection.execute(
                """INSERT INTO paradox_evaluations
                (evaluation_id, entity_id, state, declared_state_json, observed_state_json,
                 discrepancy_detail, evidence_digest, quarantine_triggered, created_at, command_id, request_json)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    record.evaluation_id,
                    record.entity_id,
                    record.state.value,
                    canonical_json(record.declared_state),
                    canonical_json(record.observed_state),
                    record.discrepancy_detail,
                    record.evidence_digest,
                    1 if record.quarantine_triggered else 0,
                    record.created_at,
                    record.command_id,
                    request_json,
                ),
            )
        return assessment

    def get_latest_assessment(self, entity_id: str) -> ParadoxAssessment | None:
        with self._connection(write=False) as connection:
            row = connection.execute(
                """SELECT * FROM paradox_evaluations WHERE entity_id=? ORDER BY created_at DESC LIMIT 1""",
                (entity_id,),
            ).fetchone()
            if not row:
                return None
            return ParadoxAssessment(
                entity_id=row["entity_id"],
                state=ParadoxState(row["state"]),
                declared_state=json.loads(row["declared_state_json"]),
                observed_state=json.loads(row["observed_state_json"]),
                discrepancy_detail=row["discrepancy_detail"],
                evidence_digest=row["evidence_digest"],
                quarantine_triggered=bool(row["quarantine_triggered"]),
            )