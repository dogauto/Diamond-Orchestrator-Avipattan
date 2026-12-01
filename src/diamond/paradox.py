"""Diamond Paradox Protocol — declared-vs-observed state arbitration."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol


class ParadoxState(str, Enum):
    ALIGNED = "ALIGNED"
    UNCERTAIN = "UNCERTAIN"
    CONFLICTING = "CONFLICTING"
    VIOLATING = "VIOLATING"
    STALE = "STALE"


@dataclass(frozen=True)
class ParadoxAssessment:
    entity_id: str
    state: ParadoxState
    declared_state: dict[str, Any]
    observed_state: dict[str, Any]
    discrepancy_detail: str
    evidence_digest: str
    quarantine_triggered: bool = False


class ParadoxEvaluator(Protocol):
    def evaluate_transition(
        self,
        entity_id: str,
        declared: dict[str, Any],
        observed: dict[str, Any],
    ) -> ParadoxAssessment: ...


VALID_TRANSITIONS: dict[ParadoxState, frozenset[ParadoxState]] = {
    ParadoxState.UNCERTAIN: frozenset({ParadoxState.ALIGNED, ParadoxState.VIOLATING, ParadoxState.UNCERTAIN}),
    ParadoxState.ALIGNED: frozenset({
        ParadoxState.ALIGNED,
        ParadoxState.CONFLICTING,
        ParadoxState.VIOLATING,
        ParadoxState.STALE,
    }),
    ParadoxState.CONFLICTING: frozenset({
        ParadoxState.VIOLATING,
        ParadoxState.UNCERTAIN,
    }),
    ParadoxState.VIOLATING: frozenset(),
    ParadoxState.STALE: frozenset({ParadoxState.UNCERTAIN, ParadoxState.ALIGNED}),
}


def _is_alike(a: dict[str, Any], b: dict[str, Any]) -> tuple[bool, str]:
    keys_a = set(a.keys())
    keys_b = set(b.keys())
    if keys_a != keys_b:
        return False, f"key mismatch: {keys_a ^ keys_b}"
    diffs = [k for k in keys_a if a[k] != b.get(k)]
    if diffs:
        return False, f"value diff on {diffs}"
    return True, ""


class DeterministicParadoxEvaluator:
    def evaluate_transition(
        self,
        entity_id: str,
        declared: dict[str, Any],
        observed: dict[str, Any],
    ) -> ParadoxAssessment:
        aligned, detail = _is_alike(declared, observed)
        if aligned:
            return ParadoxAssessment(
                entity_id=entity_id,
                state=ParadoxState.ALIGNED,
                declared_state=declared,
                observed_state=observed,
                discrepancy_detail="",
                evidence_digest="",
            )
        if observed.get("timeout") or observed.get("missing"):
            return ParadoxAssessment(
                entity_id=entity_id,
                state=ParadoxState.UNCERTAIN,
                declared_state=declared,
                observed_state=observed,
                discrepancy_detail=detail,
                evidence_digest="",
            )
        if any(observed.get(k) for k in ("sandbox_escape", "credential_theft", "privilege_escalation")):
            return ParadoxAssessment(
                entity_id=entity_id,
                state=ParadoxState.VIOLATING,
                declared_state=declared,
                observed_state=observed,
                discrepancy_detail=f"security invariant breach: {detail}",
                evidence_digest="",
                quarantine_triggered=True,
            )
        if observed.get("stale_token") or observed.get("expired_ttl"):
            return ParadoxAssessment(
                entity_id=entity_id,
                state=ParadoxState.STALE,
                declared_state=declared,
                observed_state=observed,
                discrepancy_detail=detail,
                evidence_digest="",
            )
        return ParadoxAssessment(
            entity_id=entity_id,
            state=ParadoxState.CONFLICTING,
            declared_state=declared,
            observed_state=observed,
            discrepancy_detail=detail,
            evidence_digest="",
        )
