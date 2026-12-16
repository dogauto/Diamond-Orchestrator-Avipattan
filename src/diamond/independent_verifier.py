"""Independent Verifier — re-validates claimed outcomes."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .dispatch import DispatchClaim
from .domain import TaskSnapshot, TaskStatus
from .errors import ValidationError
from .evidence import AttemptStatus, EvidenceRecord, ExecutionAttempt
from .packets import TaskPacket
from .processes import ProcessIdentity, observe
from .validation import canonical_json, parse_canonical_json


@dataclass(frozen=True)
class VerificationResult:
    entity_id: str
    claim_type: str
    aligned: bool
    discrepancy: str | None
    evidence_digest: str


class IndependentVerifier:
    """Cross-check supplied evidence; callers remain responsible for its provenance."""

    def verify_artifact(self, expected_digest: str, actual_path: Path) -> VerificationResult:
        if not actual_path.exists():
            return VerificationResult(
                entity_id=str(actual_path),
                claim_type="artifact",
                aligned=False,
                discrepancy=f"file missing: {actual_path}",
                evidence_digest="",
            )
        content = actual_path.read_bytes()
        actual_digest = hashlib.sha256(content).hexdigest()
        aligned = actual_digest == expected_digest
        return VerificationResult(
            entity_id=str(actual_path),
            claim_type="artifact",
            aligned=aligned,
            discrepancy=None if aligned else f"digest mismatch: expected={expected_digest}, got={actual_digest}",
            evidence_digest=actual_digest,
        )

    def verify_test_result(self, expected_exit_code: int, actual_exit_code: int,
                           claim_pass: bool) -> VerificationResult:
        """Check consistency of a test claim against supplied receipt fields.

        This does not authenticate the receipt or prove which process produced it.
        """
        if (type(expected_exit_code) is not int or type(actual_exit_code) is not int
                or type(claim_pass) is not bool):
            raise ValidationError("test verification requires integer exit codes and a boolean claim")
        actual_success = actual_exit_code == 0
        reasons: list[str] = []
        if expected_exit_code != actual_exit_code:
            reasons.append("exit_code_mismatch")
        if claim_pass != actual_success:
            reasons.append("claim_pass_mismatches_actual_success")
        aligned = not reasons
        evidence = {"expected_exit_code": expected_exit_code,
                    "actual_exit_code": actual_exit_code,
                    "claim_pass": claim_pass,
                    "actual_success": actual_success}
        discrepancy: str | None = None
        if not aligned:
            discrepancy = canonical_json(dict(evidence, reasons=reasons))
        digest = hashlib.sha256(canonical_json(evidence).encode("utf-8")).hexdigest()
        return VerificationResult(
            entity_id="test",
            claim_type="test_verification",
            aligned=aligned,
            discrepancy=discrepancy,
            evidence_digest=digest,
        )

    def verify_provider_completion(self, packet: TaskPacket, resume_evidence: object) -> VerificationResult:
        """Recheck resumed completion against the exact packet and committed ledger receipt."""
        if not isinstance(packet, TaskPacket):
            raise ValidationError("provider completion verification requires a TaskPacket")
        bundle = resume_evidence if type(resume_evidence) is dict else {}
        reasons: list[str] = []
        task, attempt = bundle.get("task"), bundle.get("attempt")
        claim, result = bundle.get("dispatch_claim"), bundle.get("provider_result")
        completion, command_id = bundle.get("completion_request"), bundle.get("completion_command_id")
        if (not isinstance(task, TaskSnapshot) or task.spec.task_id != packet.task_id
                or task.status is not TaskStatus.CREATED or task.spec.role is not packet.role
                or task.spec.provider is not packet.provider or task.spec.objective != packet.objective):
            reasons.append("task_identity_mismatch")
        if not isinstance(attempt, ExecutionAttempt):
            reasons.append("attempt_missing")
        elif ((attempt.task_id, attempt.attempt_id, attempt.task_revision, attempt.role, attempt.provider,
               attempt.requested_model, attempt.workspace_root) !=
              (packet.task_id, packet.attempt_id, packet.task_revision, packet.role, packet.provider,
               packet.requested_model, packet.workspace_root)):
            reasons.append("attempt_packet_mismatch")
        elif (attempt.status is not AttemptStatus.SUCCEEDED or type(attempt.returncode) is not int
              or attempt.returncode != 0 or attempt.result_status != "valid"):
            reasons.append("attempt_not_successful")
        if (not isinstance(claim, DispatchClaim)
                or (claim.task_id, claim.attempt_id, claim.task_revision, claim.packet_digest) !=
                   (packet.task_id, packet.attempt_id, packet.task_revision, packet.packet_digest())):
            reasons.append("dispatch_claim_packet_mismatch")
        if bundle.get("packet_json") != packet.canonical_json():
            reasons.append("persisted_packet_mismatch")
        if (type(command_id) is not str or not command_id or type(completion) is not dict
                or completion.get("operation") != "attempt_complete"):
            reasons.append("completion_command_missing")
        elif (not isinstance(attempt, ExecutionAttempt)
              or completion.get("attempt") != attempt.to_dict()
              or completion.get("expected_revision") != attempt.revision - 1):
            reasons.append("completion_command_attempt_mismatch")

        payload: dict[str, Any] = {}
        if (not isinstance(result, EvidenceRecord) or result.kind != "provider_result"
                or result.attempt_id != packet.attempt_id or type(completion) is not dict
                or completion.get("evidence") != result.to_dict()):
            reasons.append("provider_result_not_linked_to_completion")
        else:
            try:
                payload = parse_canonical_json(result.payload_json)
            except (TypeError, ValueError, RecursionError):
                reasons.append("provider_result_malformed")
            else:
                if (payload.get("execution_status") != "succeeded"
                        or type(payload.get("returncode")) is not int or payload["returncode"] != 0
                        or payload.get("cleanup_complete") is not True
                        or payload.get("artifacts_verified") is not True
                        or payload.get("artifact_error") is not None):
                    reasons.append("provider_receipt_not_successful_or_clean")
                if isinstance(attempt, ExecutionAttempt) and (
                        payload.get("stdout_sha256") != attempt.stdout_sha256
                        or payload.get("stderr_sha256") != attempt.stderr_sha256
                        or payload.get("session_id") != attempt.provider_session_id):
                    reasons.append("provider_output_or_session_mismatch")
                if payload.get("execution_path") == "provider_gateway":
                    normalized = payload.get("normalized_result")
                    identity = payload.get("execution_identity")
                    if (type(normalized) is not dict or type(identity) is not dict
                            or normalized.get("task_id") != packet.task_id
                            or normalized.get("outcome") != "succeeded"
                            or normalized.get("provider_id") != packet.stable_provider_id
                            or normalized.get("correlation_id") != payload.get("correlation_id")
                            or identity.get("attempt_id") != packet.attempt_id):
                        reasons.append("gateway_result_identity_or_outcome_mismatch")
                elif (payload.get("provider") != packet.provider.value
                      or payload.get("cwd") != packet.workspace_root
                      or payload.get("result_status") != "valid"):
                    reasons.append("cli_result_identity_or_parse_status_mismatch")

        cleanup_failures = bundle.get("cleanup_failures", ())
        if type(cleanup_failures) not in (tuple, list) or cleanup_failures:
            reasons.append("cleanup_failure_receipt")
        summary = {
            "packet_digest": packet.packet_digest(),
            "attempt_id": packet.attempt_id,
            "claim_id": claim.claim_id if isinstance(claim, DispatchClaim) else None,
            "completion_command_id": command_id,
            "provider_result_id": result.evidence_id if isinstance(result, EvidenceRecord) else None,
            "provider_result_digest": result.digest_sha256 if isinstance(result, EvidenceRecord) else None,
            "cleanup_failure_ids": [item.evidence_id for item in cleanup_failures
                                    if isinstance(item, EvidenceRecord)] if isinstance(cleanup_failures, (tuple, list)) else [],
            "reasons": sorted(set(reasons)),
        }
        serialized = canonical_json(summary)
        return VerificationResult(packet.attempt_id, "provider_completion", not reasons,
                                 None if not reasons else serialized,
                                 hashlib.sha256(serialized.encode("utf-8")).hexdigest())

    def verify_process_alive(self, pid: int | ProcessIdentity | None) -> VerificationResult:
        """Fail-closed liveness check through the existing ProcessIdentity/observe mechanism.

        Only an IDENTITY_MATCH observation aligns; ABSENT, PID_REUSED,
        PROBE_FAILED, an unbound integer PID, and an unspecified process all
        report misalignment.
        """
        identity = pid if isinstance(pid, ProcessIdentity) else None
        if identity is not None:
            observation = observe(identity)
        elif type(pid) is int and pid > 0:
            # Without a previously bound ProcessIdentity, the current occupant
            # of a PID cannot be proven to be the process the caller intended.
            observation = {"classification": "UNBOUND_PID", "pid": pid,
                           "relaunch_allowed": False, "signalled": False}
        elif type(pid) is int:
            observation = {"classification": "INVALID_PID", "pid": pid,
                           "relaunch_allowed": False, "signalled": False}
        else:
            observation = observe(None)
        classification = str(observation.get("classification", "UNKNOWN"))
        aligned = classification == "IDENTITY_MATCH"
        discrepancy = None
        if not aligned:
            discrepancy = canonical_json(
                {"classification": classification,
                 "identity": identity.to_dict() if identity is not None else None,
                 "supplied_pid": pid if type(pid) is int else None,
                 "observation": observation})
        digest = hashlib.sha256(canonical_json(observation).encode("utf-8")).hexdigest()
        return VerificationResult(
            entity_id=(f"pid-{identity.pid}" if identity is not None else
                       f"pid-{pid}" if type(pid) is int else "pid-unspecified"),
            claim_type="process_alive",
            aligned=aligned,
            discrepancy=discrepancy,
            evidence_digest=digest,
        )
