"""Search bounded, project-scoped summaries of retained execution evidence."""

import re
import sqlite3
from pathlib import Path
from typing import Any, cast

from .domain import Provider, Role
from .errors import StorageError, ValidationError
from .evidence import AttemptStatus, EvidenceRecord
from .results import ParseStatus
from .store import EventStore
from .supervisor import ExecutionStatus
from .validation import bounded_int, canonical_json, parse_canonical_json, task_id, text, utc_now


_MAX_ROWS = 250
_MAX_SCOPED_ATTEMPTS = 250
_MAX_PAYLOAD_BYTES = 256 * 1024
_EXECUTION_STATUSES = frozenset(item.value for item in ExecutionStatus)
_PARSE_STATUSES = frozenset(item.value for item in ParseStatus)
_LABELS = {
    "provider_result": "Provider execution",
    "test_result": "Individual test",
    "required_tests": "Required tests",
    "workflow_verification": "Workflow verification",
    "delivery_gate": "Delivery gate",
}
_QUERY = """
WITH recent AS MATERIALIZED (
    SELECT evidence_id, attempt_id, created_at, kind
    FROM attempt_evidence INDEXED BY evidence_window
    WHERE created_at <= ?
    ORDER BY created_at DESC, evidence_id DESC LIMIT ?
)
SELECT e.evidence_id, e.attempt_id, e.kind, e.created_at, e.digest_sha256, e.schema_version,
       CASE WHEN length(CAST(e.payload_json AS BLOB)) <= ? THEN e.payload_json END AS payload_json,
       a.task_id, a.role, a.provider, a.status,
       we.workflow_id, de.delivery_id
FROM recent r
JOIN attempt_evidence e ON e.evidence_id=r.evidence_id
JOIN attempts a ON a.attempt_id=r.attempt_id
LEFT JOIN workflow_events we ON we.event_type='STARTED' AND json_extract(we.payload_json,'$.attempt_id')=a.attempt_id
LEFT JOIN improvement_checkpoints cp ON cp.workflow_id=we.workflow_id
LEFT JOIN delivery_events de ON de.event_type='STARTED' AND json_extract(de.payload_json,'$.attempt_id')=a.attempt_id
LEFT JOIN deliveries d ON d.delivery_id=de.delivery_id
LEFT JOIN improvement_checkpoints dc ON dc.workflow_id=json_extract(json_extract(d.snapshot_json,'$.spec.components_json'),'$[0].workflow_id')
    AND json_array_length(json_extract(d.snapshot_json,'$.spec.components_json'))=1
WHERE (coalesce(cp.project_root, dc.project_root)=?
    OR (cp.project_root IS NULL AND dc.project_root IS NULL
        AND (a.workspace_root=? OR a.attempt_id IN (SELECT value FROM json_each(?)))))
    AND r.kind IN ('provider_result', 'test_result', 'required_tests', 'workflow_verification', 'delivery_gate')
ORDER BY r.created_at DESC, r.evidence_id DESC
"""


def _summary(row: sqlite3.Row) -> tuple[dict[str, Any], tuple[str, ...]]:
    try:
        record = EvidenceRecord(row["evidence_id"], row["attempt_id"], row["kind"], row["created_at"],
                                row["payload_json"], row["digest_sha256"], row["schema_version"])
        payload = cast(dict[str, Any], parse_canonical_json(record.payload_json))
        result: dict[str, Any] = {
            "evidence_id": task_id(record.evidence_id), "attempt_id": record.attempt_id,
            "task_id": task_id(row["task_id"]), "kind": record.kind, "created_at": record.created_at,
            "provider": Provider(row["provider"]).value, "role": Role(row["role"]).value,
            "attempt_status": AttemptStatus(row["status"]).value, "digest_sha256": record.digest_sha256,
        }
        for key in ("workflow_id", "delivery_id"):
            result[key] = task_id(row[key]) if row[key] is not None else None
    except (ValidationError, TypeError, ValueError) as exc:
        raise StorageError("invalid retained evidence for learning recall") from exc

    outcome = "unknown"
    test_names: tuple[str, ...] = ()
    if record.kind == "provider_result":
        execution, parsed = payload.get("execution_status"), payload.get("result_status")
        if isinstance(execution, str) and execution in _EXECUTION_STATUSES:
            outcome = execution
        if isinstance(parsed, str) and parsed in _PARSE_STATUSES:
            result["result_status"] = parsed
    else:
        test = payload.get("outcome")
        tests = payload.get("tests")
        if record.kind == "test_result" and isinstance(test, dict):
            tests = [test]
            payload = test
        if isinstance(tests, list):
            test_names = tuple(test["name"] for test in tests[:32] if isinstance(test, dict)
                               and isinstance(test.get("name"), str) and len(test["name"]) <= 128)
        if type(payload.get("passed")) is bool:
            outcome = "passed" if payload["passed"] else "failed"
    result.update(outcome=outcome, summary=f"{_LABELS[record.kind]}: {outcome}")
    return result, test_names


def recall_history(ledger: EventStore, project: Path, query: str, *, limit: int = 10,
                   scoped_attempts: tuple[str, ...] = ()) -> list[dict[str, Any]]:
    """Match retained metadata using controller-recorded associations for detached attempts."""
    bounded_int(limit, "history recall limit", 1, 50)
    if type(scoped_attempts) is not tuple or len(scoped_attempts) > _MAX_SCOPED_ATTEMPTS:
        raise ValidationError(f"scoped attempts must be a tuple of at most {_MAX_SCOPED_ATTEMPTS} attempt IDs")
    identifiers = canonical_json([task_id(identifier) for identifier in scoped_attempts])
    terms = tuple(re.findall(r"[\w.-]+", text(query, "history recall query", 256).casefold()))
    if not terms:
        raise ValidationError("history recall query must contain searchable text")
    if not isinstance(project, Path):
        raise ValidationError("history recall project must be a path")
    try:
        root = project.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValidationError("history recall project cannot be resolved") from exc
    if not root.is_dir():
        raise ValidationError("history recall project must be a directory")
    if not ledger._database_present():
        return []

    matches = []
    with ledger._connection(write=False) as connection:
        for row in connection.execute(_QUERY, (utc_now(), _MAX_ROWS, _MAX_PAYLOAD_BYTES, str(root), str(root), identifiers)):
            if row["payload_json"] is None:
                continue
            summary, test_names = _summary(row)
            searchable = " ".join(value for value in (*summary.values(), *test_names)
                                  if isinstance(value, str)).casefold()
            if all(term in searchable for term in terms):
                matches.append(summary)
                if len(matches) == limit:
                    break
    return matches
