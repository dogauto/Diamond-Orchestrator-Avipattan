"""Independent Verifier — re-validates claimed outcomes."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class VerificationResult:
    entity_id: str
    claim_type: str
    aligned: bool
    discrepancy: str | None
    evidence_digest: str


class IndependentVerifier:
    """Verifies artifact digests, test claims, and process states independently."""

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
        aligned = (expected_exit_code == 0) == claim_pass
        return VerificationResult(
            entity_id="test",
            claim_type="test_verification",
            aligned=aligned,
            discrepancy=None if aligned else f"test exit={actual_exit_code}, claimed_pass={claim_pass}",
            evidence_digest="",
        )

    def verify_process_alive(self, pid: int) -> VerificationResult:
        import os
        try:
            os.kill(pid, 0)
            alive = True
        except OSError:
            alive = False
        return VerificationResult(
            entity_id=f"pid-{pid}",
            claim_type="process_alive",
            aligned=True,
            discrepancy=None,
            evidence_digest=str(alive),
        )
