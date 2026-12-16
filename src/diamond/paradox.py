"""Diamond Paradox Protocol — declared-vs-observed state arbitration."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol

from .errors import ValidationError
from .validation import canonical_json, text, utc_timestamp


class EvidencePolarity(str, Enum):
    SUPPORT = "support"
    REFUTE = "refute"


class EvidenceClass(str, Enum):
    REPORT = "report"
    OBSERVATION = "observation"
    VERIFICATION = "verification"


class EpistemicState(str, Enum):
    UNKNOWN = "UNKNOWN"
    SUPPORTED = "SUPPORTED"
    REFUTED = "REFUTED"
    CONTRADICTED = "CONTRADICTED"


@dataclass(frozen=True)
class EpistemicEvidence:
    """One scoped assertion that references existing Diamond evidence by ID and digest."""

    evidence_id: str
    proposition_id: str
    candidate_digest: str
    polarity: EvidencePolarity
    evidence_class: EvidenceClass
    source_id: str
    acquisition_root: str
    payload_digest: str
    observed_at: str
    expires_at: str | None = None
    provenance_valid: bool = False
    containment_ok: bool = True
    policy_allowed: bool = True
    assumption_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        text(self.evidence_id, "epistemic evidence ID", 256)
        text(self.proposition_id, "epistemic proposition ID", 512)
        text(self.source_id, "epistemic source ID", 256)
        text(self.acquisition_root, "evidence acquisition root", 256)
        if type(self.polarity) is not EvidencePolarity or type(self.evidence_class) is not EvidenceClass:
            raise ValidationError("epistemic polarity and evidence class must be typed enums")
        for value, name in ((self.candidate_digest, "candidate digest"),
                            (self.payload_digest, "evidence payload digest")):
            if type(value) is not str or re.fullmatch(r"[0-9a-f]{64}", value) is None:
                raise ValidationError(f"{name} must be a lowercase SHA-256 digest")
        utc_timestamp(self.observed_at)
        if self.expires_at is not None:
            utc_timestamp(self.expires_at)
            if self.expires_at < self.observed_at:
                raise ValidationError("evidence cannot expire before it was observed")
        for name in ("provenance_valid", "containment_ok", "policy_allowed"):
            if type(getattr(self, name)) is not bool:
                raise ValidationError(f"{name} must be a boolean")
        if type(self.assumption_ids) is not tuple or len(self.assumption_ids) > 256:
            raise ValidationError("assumption_ids must be a bounded immutable tuple")
        for assumption_id in self.assumption_ids:
            text(assumption_id, "assumption ID", 256)

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "proposition_id": self.proposition_id,
            "candidate_digest": self.candidate_digest,
            "polarity": self.polarity.value,
            "evidence_class": self.evidence_class.value,
            "source_id": self.source_id,
            "acquisition_root": self.acquisition_root,
            "payload_digest": self.payload_digest,
            "observed_at": self.observed_at,
            "expires_at": self.expires_at,
            "provenance_valid": self.provenance_valid,
            "containment_ok": self.containment_ok,
            "policy_allowed": self.policy_allowed,
            "assumption_ids": list(self.assumption_ids),
        }

    @classmethod
    def from_dict(cls, value: object) -> "EpistemicEvidence":
        if type(value) is not dict:
            raise ValidationError("epistemic evidence must be a JSON object")
        required = {"evidence_id", "proposition_id", "candidate_digest", "polarity", "evidence_class",
                    "source_id", "acquisition_root", "payload_digest", "observed_at", "expires_at",
                    "provenance_valid", "containment_ok", "policy_allowed", "assumption_ids"}
        if set(value) != required:
            raise ValidationError("epistemic evidence fields do not match the contract")
        try:
            return cls(
                evidence_id=value["evidence_id"],
                proposition_id=value["proposition_id"],
                candidate_digest=value["candidate_digest"],
                polarity=EvidencePolarity(value["polarity"]),
                evidence_class=EvidenceClass(value["evidence_class"]),
                source_id=value["source_id"],
                acquisition_root=value["acquisition_root"],
                payload_digest=value["payload_digest"],
                observed_at=value["observed_at"],
                expires_at=value["expires_at"],
                provenance_valid=value["provenance_valid"],
                containment_ok=value["containment_ok"],
                policy_allowed=value["policy_allowed"],
                assumption_ids=tuple(value["assumption_ids"])
                if type(value["assumption_ids"]) is list else value["assumption_ids"],
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ValidationError(f"invalid epistemic evidence: {exc}") from exc


@dataclass(frozen=True)
class EpistemicAssessment:
    """Four-valued evidence projection; its sufficiency flag is not execution authority."""

    proposition_id: str
    candidate_digest: str
    evaluated_at: str
    reported_state: EpistemicState
    current_state: EpistemicState
    verified_state: EpistemicState
    support_evidence_ids: tuple[str, ...]
    refutation_evidence_ids: tuple[str, ...]
    verified_support_ids: tuple[str, ...]
    verified_refutation_ids: tuple[str, ...]
    candidate_mismatch_ids: tuple[str, ...]
    stale_evidence_ids: tuple[str, ...]
    provenance_failure_ids: tuple[str, ...]
    containment_violation_ids: tuple[str, ...]
    policy_violation_ids: tuple[str, ...]
    support_acquisition_roots: tuple[str, ...]
    refutation_acquisition_roots: tuple[str, ...]
    assumption_ids: tuple[str, ...]
    completion_evidence_sufficient: bool
    evidence_digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "proposition_id": self.proposition_id,
            "candidate_digest": self.candidate_digest,
            "evaluated_at": self.evaluated_at,
            "reported_state": self.reported_state.value,
            "current_state": self.current_state.value,
            "verified_state": self.verified_state.value,
            "support_evidence_ids": list(self.support_evidence_ids),
            "refutation_evidence_ids": list(self.refutation_evidence_ids),
            "verified_support_ids": list(self.verified_support_ids),
            "verified_refutation_ids": list(self.verified_refutation_ids),
            "candidate_mismatch_ids": list(self.candidate_mismatch_ids),
            "stale_evidence_ids": list(self.stale_evidence_ids),
            "provenance_failure_ids": list(self.provenance_failure_ids),
            "containment_violation_ids": list(self.containment_violation_ids),
            "policy_violation_ids": list(self.policy_violation_ids),
            "support_acquisition_roots": list(self.support_acquisition_roots),
            "refutation_acquisition_roots": list(self.refutation_acquisition_roots),
            "assumption_ids": list(self.assumption_ids),
            "completion_evidence_sufficient": self.completion_evidence_sufficient,
            "evidence_digest": self.evidence_digest,
        }


def _epistemic_state(support: set[str], refute: set[str]) -> EpistemicState:
    if support and refute:
        return EpistemicState.CONTRADICTED
    if support:
        return EpistemicState.SUPPORTED
    if refute:
        return EpistemicState.REFUTED
    return EpistemicState.UNKNOWN


def assess_evidence(
    proposition_id: str,
    candidate_digest: str,
    assertions: tuple[EpistemicEvidence, ...],
    evaluated_at: str,
) -> EpistemicAssessment:
    """Project signed evidence for one exact proposition/candidate without inference.

    Reported, current, and verified states are separate projections. Provenance,
    acquisition roots, freshness, containment, policy, and assumptions remain
    visible as separate dimensions. The returned digest is unkeyed content
    integrity only; this function grants no authority.
    """
    text(proposition_id, "epistemic proposition ID", 512)
    if type(candidate_digest) is not str or re.fullmatch(r"[0-9a-f]{64}", candidate_digest) is None:
        raise ValidationError("candidate digest must be a lowercase SHA-256 digest")
    utc_timestamp(evaluated_at)
    if type(assertions) is not tuple or len(assertions) > 4096:
        raise ValidationError("assertions must be a bounded immutable tuple")
    by_id: dict[str, EpistemicEvidence] = {}
    for assertion in assertions:
        if not isinstance(assertion, EpistemicEvidence):
            raise ValidationError("assertions must contain EpistemicEvidence")
        existing = by_id.get(assertion.evidence_id)
        if existing is not None and existing != assertion:
            raise ValidationError("evidence ID equivocation: ID is bound to different assertion content")
        by_id[assertion.evidence_id] = assertion

    scoped = tuple(sorted((item for item in by_id.values() if item.proposition_id == proposition_id),
                          key=lambda item: item.evidence_id))
    mismatched_candidate = tuple(item for item in scoped if item.candidate_digest != candidate_digest)
    candidate_scoped = tuple(item for item in scoped if item.candidate_digest == candidate_digest)
    if any(item.observed_at > evaluated_at for item in candidate_scoped):
        raise ValidationError("evidence cannot be observed after the assessment time")
    stale = tuple(item for item in candidate_scoped if item.expires_at is not None and item.expires_at <= evaluated_at)
    current = tuple(item for item in candidate_scoped if item not in stale)
    verified = tuple(item for item in current if item.evidence_class is EvidenceClass.VERIFICATION
                     and item.provenance_valid and item.containment_ok and item.policy_allowed)

    def ids(items: tuple[EpistemicEvidence, ...], polarity: EvidencePolarity) -> tuple[str, ...]:
        return tuple(item.evidence_id for item in items if item.polarity is polarity)

    reported_support = set(ids(candidate_scoped, EvidencePolarity.SUPPORT))
    reported_refute = set(ids(candidate_scoped, EvidencePolarity.REFUTE))
    current_support = set(ids(current, EvidencePolarity.SUPPORT))
    current_refute = set(ids(current, EvidencePolarity.REFUTE))
    verified_support = set(ids(verified, EvidencePolarity.SUPPORT))
    verified_refute = set(ids(verified, EvidencePolarity.REFUTE))
    provenance_failures = tuple(item.evidence_id for item in candidate_scoped if not item.provenance_valid)
    containment_violations = tuple(item.evidence_id for item in candidate_scoped if not item.containment_ok)
    policy_violations = tuple(item.evidence_id for item in candidate_scoped if not item.policy_allowed)
    support_roots = tuple(sorted({item.acquisition_root for item in candidate_scoped
                                  if item.polarity is EvidencePolarity.SUPPORT}))
    refute_roots = tuple(sorted({item.acquisition_root for item in candidate_scoped
                                 if item.polarity is EvidencePolarity.REFUTE}))
    assumptions = tuple(sorted({assumption for item in candidate_scoped for assumption in item.assumption_ids}))
    reported_state = _epistemic_state(reported_support, reported_refute)
    current_state = _epistemic_state(current_support, current_refute)
    verified_state = _epistemic_state(verified_support, verified_refute)
    sufficient = (verified_state is EpistemicState.SUPPORTED
                  and current_state is EpistemicState.SUPPORTED
                  and not containment_violations and not policy_violations)
    digest_payload = {
        "proposition_id": proposition_id,
        "candidate_digest": candidate_digest,
        "evaluated_at": evaluated_at,
        "assertions": [item.to_dict() for item in scoped],
        "candidate_mismatch_ids": [item.evidence_id for item in mismatched_candidate],
        "reported_state": reported_state.value,
        "current_state": current_state.value,
        "verified_state": verified_state.value,
    }
    digest = hashlib.sha256(canonical_json(digest_payload).encode("utf-8")).hexdigest()
    return EpistemicAssessment(
        proposition_id=proposition_id,
        candidate_digest=candidate_digest,
        evaluated_at=evaluated_at,
        reported_state=reported_state,
        current_state=current_state,
        verified_state=verified_state,
        support_evidence_ids=tuple(sorted(reported_support)),
        refutation_evidence_ids=tuple(sorted(reported_refute)),
        verified_support_ids=tuple(sorted(verified_support)),
        verified_refutation_ids=tuple(sorted(verified_refute)),
        candidate_mismatch_ids=tuple(item.evidence_id for item in mismatched_candidate),
        stale_evidence_ids=tuple(item.evidence_id for item in stale),
        provenance_failure_ids=provenance_failures,
        containment_violation_ids=containment_violations,
        policy_violation_ids=policy_violations,
        support_acquisition_roots=support_roots,
        refutation_acquisition_roots=refute_roots,
        assumption_ids=assumptions,
        completion_evidence_sufficient=sufficient,
        evidence_digest=digest,
    )

def assessment_digest(entity_id: str, declared: dict[str, Any],
                      observed: dict[str, Any], state: "ParadoxState") -> str:
    """Digest canonical assessment content; it does not authenticate evidence origin."""
    payload = canonical_json(
        {"entity_id": entity_id, "declared_state": declared, "observed_state": observed,
         "state": state.value})
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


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
        def _assessment(state: ParadoxState, detail: str,
                        quarantine: bool = False) -> ParadoxAssessment:
            return ParadoxAssessment(
                entity_id=entity_id,
                state=state,
                declared_state=declared,
                observed_state=observed,
                discrepancy_detail=detail,
                evidence_digest=assessment_digest(entity_id, declared, observed, state),
                quarantine_triggered=quarantine,
            )

        # Priorities: security violations over stale over incomplete/timeout/
        # missing over dict equality. Equal dicts do not clear a violation.
        security_breaches = [k for k in ("sandbox_escape", "credential_theft",
                                         "privilege_escalation") if observed.get(k)]
        if security_breaches:
            return _assessment(ParadoxState.VIOLATING,
                               f"security invariant breach: {sorted(security_breaches)}",
                               quarantine=True)
        if observed.get("stale_token") or observed.get("expired_ttl"):
            return _assessment(ParadoxState.STALE, "declared authority is stale")
        if observed.get("timeout") or observed.get("missing"):
            aligned, detail = _is_alike(declared, observed)
            return _assessment(ParadoxState.UNCERTAIN,
                               detail if not aligned else "observation incomplete")
        aligned, detail = _is_alike(declared, observed)
        if aligned:
            return _assessment(ParadoxState.ALIGNED, "")
        return _assessment(ParadoxState.CONFLICTING, detail)
