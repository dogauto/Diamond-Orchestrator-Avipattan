"""Durable opt-in Guardian assignment between a declarative launch and an existing
Guardian. Not Policy IPC enforcement; records one trusted human approval as a
durable attempt_evidence receipt on the reserved write connection. All helpers run
on one reserved SQLite connection and never open a nested connection."""

from __future__ import annotations

import hashlib
import json
import math
import sqlite3
from dataclasses import replace
from typing import Any

from .evidence import EvidenceRecord, digest_text
from .errors import ConflictError, DiamondError, ExecutionGuardError, NotFoundError, StorageError, ValidationError
from .guardians import GuardianScope, NETWORK_ORDER, POLICY_ORDER, _is_narrower
from .validation import canonical_json, parse_canonical_json, text, utc_now, utc_timestamp

GUARDIAN_ASSIGN_TOOL = "guardian.assign"
GUARDIAN_ASSIGN_EVIDENCE = "guardian_assignment"
GUARDIAN_ASSIGN_PERMISSIONS = ("launch",)
GUARDIAN_ASSIGN_REQUESTER = "controller"
_PAYLOAD_KEYS = frozenset({
    "operation", "task_id", "task_revision", "attempt_id",
    "accepted_packet_id", "packet_digest", "guardian_id",
    "guardian_chain_digest",
})
_SCOPE_KEYS = frozenset({
    "owned_paths", "network_access", "execution_policy", "allowed_tools",
    "max_memory_bytes", "timeout_seconds", "token_hmac", "depth",
})


def _operation_hash(tool_input: object) -> str:
    if tool_input is None:
        return hashlib.sha256(b"null").hexdigest()
    return hashlib.sha256(canonical_json(tool_input).encode()).hexdigest()


def scope_digest(scope: GuardianScope) -> str:
    return digest_text(canonical_json({
        "owned_paths": list(scope.owned_paths),
        "network_access": scope.network_access,
        "execution_policy": scope.execution_policy,
        "allowed_tools": list(scope.allowed_tools),
        "max_memory_bytes": scope.max_memory_bytes,
        "timeout_seconds": scope.timeout_seconds,
        "depth": scope.depth,
    }))


def guardian_chain_digest(chain: tuple[GuardianScope, ...]) -> str:
    entries = [
        {"guardian_id": item.guardian_id, "parent_guardian_id": item.parent_guardian_id,
         "scope_digest": scope_digest(item)}
        for item in chain
    ]
    return digest_text(canonical_json(entries))


def guardian_approval_payload(
    task_id: str, task_revision: int, attempt_id: str,
    accepted_packet_id: str, packet_digest: str, guardian_id: str,
    chain: tuple[GuardianScope, ...],
) -> dict[str, Any]:
    return {
        "operation": GUARDIAN_ASSIGN_TOOL,
        "task_id": task_id, "task_revision": task_revision, "attempt_id": attempt_id,
        "accepted_packet_id": accepted_packet_id, "packet_digest": packet_digest,
        "guardian_id": guardian_id,
        "guardian_chain_digest": guardian_chain_digest(chain),
    }


def _approval_row(connection: sqlite3.Connection, approval_id: str) -> sqlite3.Row:
    row = connection.execute(
        "SELECT * FROM agent_approval_state WHERE approval_id=?", (approval_id,)).fetchone()
    if row is None:
        raise NotFoundError(f"guardian approval {approval_id} not found")
    return row


def _payload_from_row(row: sqlite3.Row) -> dict[str, Any]:
    request = parse_canonical_json(row["request_json"])
    tool_input = request.get("tool_input")
    if type(tool_input) is not dict or tool_input.get("operation") != GUARDIAN_ASSIGN_TOOL:
        raise ValidationError("approval is not a guardian.assign payload")
    return tool_input


def _decode_guardian_scope(guardian_id: str, parent_guardian_id: str | None,
                           scope: Any) -> GuardianScope:
    """Strictly decode one persisted Guardian scope; fail closed on drift."""
    if type(scope) is not dict or set(scope) != _SCOPE_KEYS:
        raise StorageError(f"guardian {guardian_id} scope keys or object type are invalid")
    if (type(scope["owned_paths"]) is not list
            or any(type(p) is not str or not p for p in scope["owned_paths"])
            or type(scope["allowed_tools"]) is not list
            or any(type(t) is not str or not t for t in scope["allowed_tools"])
            or type(scope["depth"]) is not int or scope["depth"] < 0
            or type(scope["max_memory_bytes"]) is not int or scope["max_memory_bytes"] <= 0
            or type(scope["timeout_seconds"]) not in (int, float)
            or not math.isfinite(scope["timeout_seconds"]) or scope["timeout_seconds"] <= 0
            or type(scope["network_access"]) is not str
            or type(scope["execution_policy"]) is not str
            or type(scope["token_hmac"]) is not str):
        raise StorageError(f"guardian {guardian_id} scope field types or limits are invalid")
    if scope["network_access"] not in NETWORK_ORDER or scope["execution_policy"] not in POLICY_ORDER:
        raise ExecutionGuardError(f"guardian {guardian_id} has an unknown scope enum value")
    decoded = GuardianScope(
        guardian_id=guardian_id, parent_guardian_id=parent_guardian_id,
        depth=scope["depth"], owned_paths=tuple(scope["owned_paths"]),
        network_access=scope["network_access"], execution_policy=scope["execution_policy"],
        allowed_tools=tuple(scope["allowed_tools"]),
        max_memory_bytes=scope["max_memory_bytes"],
        timeout_seconds=float(scope["timeout_seconds"]), token_hmac=scope["token_hmac"])
    if parent_guardian_id is None and decoded.depth != 0:
        raise StorageError(f"root guardian {guardian_id} has nonzero depth")
    return decoded


def _guardian_chain(connection: sqlite3.Connection, guardian_id: str) -> tuple[GuardianScope, ...]:
    table = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='fractal_guardians'").fetchone()
    if table is None:
        raise ExecutionGuardError("fractal_guardians table is absent; no Guardian chain")
    chain: list[GuardianScope] = []
    visited: set[str] = set()
    current: str | None = guardian_id
    while current is not None:
        if current in visited:
            raise ExecutionGuardError("guardian ancestry contains a cycle")
        visited.add(current)
        row = connection.execute(
            "SELECT guardian_id, parent_guardian_id, scope_json, status FROM fractal_guardians WHERE guardian_id=?",
            (current,)).fetchone()
        if row is None:
            raise NotFoundError(f"guardian {current} not found in chain")
        if row["status"] != "ACTIVE":
            raise ExecutionGuardError(f"guardian {current} is not active (status={row['status']})")
        try:
            scope = parse_canonical_json(row["scope_json"])
        except Exception as exc:
            raise StorageError(f"guardian {current} scope is malformed: {exc}") from exc
        chain.append(_decode_guardian_scope(current, row["parent_guardian_id"], scope))
        current = row["parent_guardian_id"]
    ordered = tuple(reversed(chain))
    for index in range(1, len(ordered)):
        narrower, detail = _is_narrower(ordered[index], ordered[index - 1])
        if not narrower:
            raise ExecutionGuardError(f"guardian chain edge violates narrowing: {detail}")
    return ordered


def _verify_receipt_immutable(receipt: EvidenceRecord, approval_id: str,
                              attempt_id: str, expected_payload: dict[str, Any]) -> None:
    payload = parse_canonical_json(receipt.payload_json)
    if type(payload) is not dict or payload.get("operation") != GUARDIAN_ASSIGN_TOOL:
        raise StorageError("guardian assignment receipt payload is malformed")
    if receipt.digest_sha256 != digest_text(receipt.payload_json):
        raise StorageError("guardian assignment receipt digest does not match its payload")
    if receipt.attempt_id != attempt_id:
        raise ConflictError("guardian assignment receipt belongs to a different attempt")
    if receipt.evidence_id != guardian_assignment_evidence_id(attempt_id):
        raise StorageError("guardian assignment receipt is not the canonical evidence row")
    for key, expected in expected_payload.items():
        if payload.get(key) != expected:
            raise ConflictError(f"guardian assignment receipt field {key} no longer matches this launch")
    if payload.get("approval_id") != approval_id:
        raise ConflictError("guardian assignment receipt conflicts with the requested approval")


def _trusted_provenance(row: sqlite3.Row) -> None:
    approver = row["approver_identity"]
    if (not isinstance(approver, str) or not approver.startswith("human:")
            or len(approver) <= len("human:") or not approver[len("human:"):].strip()):
        raise ExecutionGuardError("guardian approval lacks a trusted human approver identity")
    decision_evidence = parse_canonical_json(row["decision_evidence_json"]) if row["decision_evidence_json"] else None
    if type(decision_evidence) is not dict:
        raise ExecutionGuardError("guardian approval lacks a human-presence decision record")
    token = decision_evidence.get("presence_token")
    if type(token) is not str or not token.strip():
        raise ExecutionGuardError("guardian approval decision evidence lacks a presence token")
    if "presence_verified" in decision_evidence and decision_evidence["presence_verified"] is not True:
        raise ExecutionGuardError("guardian approval presence verification is negative")
    if "operator_id" in decision_evidence and decision_evidence["operator_id"] != approver:
        raise ExecutionGuardError("guardian approval operator identity does not match the approver record")


def _validate_approval_binding(row: sqlite3.Row, payload: dict[str, Any],
                               task_id: str, attempt_id: str,
                               requested_permissions: tuple[str, ...] | None) -> None:
    if row["tool_name"] != GUARDIAN_ASSIGN_TOOL:
        raise ExecutionGuardError("approval is not a guardian.assign record")
    if row["agent_id"] != GUARDIAN_ASSIGN_REQUESTER:
        raise ExecutionGuardError("guardian approval requester is not the controller")
    if row["task_id"] != task_id or row["attempt_id"] != attempt_id:
        raise ExecutionGuardError("guardian approval task or attempt binding does not match launch")
    if _operation_hash(payload) != row["tool_input_hash"]:
        raise ExecutionGuardError("guardian approval operation hash does not match the record")
    if set(payload.keys()) != _PAYLOAD_KEYS:
        raise ExecutionGuardError("guardian approval payload keys do not match the required set")
    if type(payload.get("task_revision")) is not int:
        raise ExecutionGuardError("guardian approval task_revision must be a strict int")
    if requested_permissions is not None:
        stored = parse_canonical_json(row["requested_permissions_json"])
        if stored != list(requested_permissions):
            raise ExecutionGuardError("guardian approval permissions do not match the launch request")


def verify_guardian_approval(
    connection: sqlite3.Connection, approval_id: str,
    *, task_id: str, task_revision: int, attempt_id: str,
    accepted_packet_id: str, packet_digest: str,
    requested_permissions: tuple[str, ...] | None = None,
    now: str,
) -> dict[str, Any]:
    utc_timestamp(now)
    row = _approval_row(connection, approval_id)
    payload = _payload_from_row(row)
    _validate_approval_binding(row, payload, task_id, attempt_id, requested_permissions)
    if row["approval_status"] != "APPROVED":
        raise ExecutionGuardError(f"guardian approval is {row['approval_status']}, not APPROVED")
    if row["expires_at"] is not None and row["expires_at"] <= now:
        raise ExecutionGuardError("guardian approval has expired")
    _trusted_provenance(row)
    if payload["task_id"] != task_id or payload["task_revision"] != task_revision:
        raise ExecutionGuardError("guardian approval does not bind this task revision")
    if payload["attempt_id"] != attempt_id:
        raise ExecutionGuardError("guardian approval binds a different attempt")
    if payload["accepted_packet_id"] != accepted_packet_id or payload["packet_digest"] != packet_digest:
        raise ExecutionGuardError("guardian approval packet identity does not match the launch")
    task_row = connection.execute(
        "SELECT revision,status FROM tasks WHERE task_id=?", (task_id,)).fetchone()
    if task_row is None:
        raise NotFoundError(f"task {task_id} not found")
    if task_row["revision"] != task_revision:
        raise ExecutionGuardError("guardian approval task revision is stale")
    if task_row["status"] != "CREATED":
        raise ExecutionGuardError(f"task {task_id} is not in CREATED status for a fresh launch")
    packet_row = connection.execute(
        "SELECT accepted_packet_id, task_id, task_revision, packet_digest, attempt_id FROM accepted_packets WHERE accepted_packet_id=?",
        (accepted_packet_id,)).fetchone()
    if packet_row is None:
        raise NotFoundError(f"accepted packet {accepted_packet_id} is not persisted")
    if (packet_row["task_id"] != task_id or packet_row["task_revision"] != task_revision
            or packet_row["packet_digest"] != packet_digest or packet_row["attempt_id"] != attempt_id):
        raise ExecutionGuardError("persisted accepted packet does not match the approval")
    chain = _guardian_chain(connection, payload["guardian_id"])
    if guardian_chain_digest(chain) != payload["guardian_chain_digest"]:
        raise ExecutionGuardError("persisted Guardian ancestry digest does not match the approval")
    return payload


def consume_guardian_approval(
    connection: sqlite3.Connection, approval_id: str, now: str,
) -> bool:
    utc_timestamp(now)
    cursor = connection.execute(
        """UPDATE agent_approval_state SET approval_status='CONSUMED'
           WHERE approval_id=? AND approval_status='APPROVED'
             AND (expires_at IS NULL OR expires_at>?)""",
        (approval_id, now),
    )
    return cursor.rowcount == 1


def guardian_assignment_evidence_id(attempt_id: str) -> str:
    return hashlib.sha256(f"guardian_assignment:{attempt_id}".encode()).hexdigest()[:32]


def build_assignment_receipt(
    attempt_id: str, approval_id: str, payload: dict[str, Any], created_at: str,
) -> EvidenceRecord:
    record_payload = canonical_json({
        "operation": GUARDIAN_ASSIGN_TOOL,
        "attempt_id": attempt_id, "approval_id": approval_id,
        "task_id": payload["task_id"], "task_revision": payload["task_revision"],
        "accepted_packet_id": payload["accepted_packet_id"], "packet_digest": payload["packet_digest"],
        "guardian_id": payload["guardian_id"],
        "guardian_chain_digest": payload["guardian_chain_digest"],
        "recorded_at": created_at,
    })
    return EvidenceRecord(
        guardian_assignment_evidence_id(attempt_id), attempt_id, GUARDIAN_ASSIGN_EVIDENCE,
        created_at, record_payload, digest_text(record_payload))


def bind_preexisting_accepted_packet(store, connection: sqlite3.Connection, packet, attempt):
    accepted = store._verify_accepted_packet_connection(connection, packet, attempt.attempt_id)
    return replace(attempt,
                   accepted_packet_id=accepted.accepted_packet_id,
                   provider_binding_digest=accepted.binding.digest,
                   provider_id=accepted.binding.provider_id,
                   adapter_id=accepted.binding.adapter_id), accepted


def _approval_consumed(connection: sqlite3.Connection, approval_id: str) -> bool:
    row = connection.execute(
        "SELECT approval_status FROM agent_approval_state WHERE approval_id=?",
        (approval_id,)).fetchone()
    return row is not None and row["approval_status"] == "CONSUMED"


def apply_scoped_assignment(
    store, connection: sqlite3.Connection, packet, attempt,
    guardian_approval_id: str, command_id: str, now: str,
):
    text(guardian_approval_id, "guardian approval reference", 64)
    receipts = existing_assignment_receipts(connection, attempt.attempt_id)
    if receipts:
        raise ConflictError("fresh scoped dispatch cannot reuse an existing guardian receipt")
    payload = verify_guardian_approval(
        connection, guardian_approval_id,
        task_id=packet.task_id, task_revision=packet.task_revision, attempt_id=attempt.attempt_id,
        accepted_packet_id=attempt.accepted_packet_id, packet_digest=packet.packet_digest(),
        requested_permissions=GUARDIAN_ASSIGN_PERMISSIONS, now=now)
    receipt = build_assignment_receipt(attempt.attempt_id, guardian_approval_id, payload, now)
    store._insert_evidence(
        connection, receipt, f"{command_id}:guardian-assignment",
        canonical_json({"operation": GUARDIAN_ASSIGN_TOOL, "evidence": receipt.to_dict()}))
    if not consume_guardian_approval(connection, guardian_approval_id, now):
        raise ConflictError("guardian approval was not consumed atomically")
    return receipt


def _verify_consumed_assignment(
    connection: sqlite3.Connection, attempt_id: str, approval_id: str,
    *, task_id: str, task_revision: int | None = None,
    accepted_packet_id: str | None = None, packet_digest: str | None = None,
    check_live_chain: bool = False,
) -> dict[str, Any]:
    receipts = existing_assignment_receipts(connection, attempt_id)
    row = _approval_row(connection, approval_id)
    live_payload = _payload_from_row(row)
    _validate_approval_binding(row, live_payload, task_id, attempt_id, GUARDIAN_ASSIGN_PERMISSIONS)
    _trusted_provenance(row)
    if row["approval_status"] != "CONSUMED":
        raise ConflictError("scoped assignment expects a consumed guardian approval")
    if len(receipts) != 1:
        raise StorageError(f"scoped assignment expects exactly one guardian receipt, found {len(receipts)}")
    if live_payload["task_id"] != task_id:
        raise ConflictError("guardian approval task_id does not match attempt")
    if task_revision is not None and live_payload["task_revision"] != task_revision:
        raise ConflictError("guardian approval task_revision does not match launch")
    if accepted_packet_id is not None and live_payload["accepted_packet_id"] != accepted_packet_id:
        raise ConflictError("guardian approval accepted_packet_id does not match launch")
    if packet_digest is not None and live_payload["packet_digest"] != packet_digest:
        raise ConflictError("guardian approval packet_digest does not match launch")
    expected = {key: live_payload[key] for key in _PAYLOAD_KEYS}
    expected.update({"attempt_id": attempt_id, "approval_id": approval_id})
    _verify_receipt_immutable(receipts[0], approval_id, attempt_id, expected)
    if check_live_chain:
        live_chain = _guardian_chain(connection, live_payload["guardian_id"])
        if guardian_chain_digest(live_chain) != live_payload["guardian_chain_digest"]:
            raise ConflictError("guardian chain digest no longer matches the receipt")
    return live_payload


def scoped_retry_guard(
    connection: sqlite3.Connection, attempt_id: str, guardian_approval_id: str,
    *, task_id: str | None = None, task_revision: int | None = None,
    accepted_packet_id: str | None = None, packet_digest: str | None = None,
    check_live_chain: bool = True,
) -> None:
    text(guardian_approval_id, "guardian approval reference", 64)
    attempt_row = connection.execute(
        "SELECT task_id, task_revision, accepted_packet_id FROM attempts WHERE attempt_id=?",
        (attempt_id,)).fetchone()
    if attempt_row is None:
        raise StorageError("scoped retry points to missing attempt")
    _verify_consumed_assignment(
        connection, attempt_id, guardian_approval_id,
        task_id=task_id or attempt_row["task_id"],
        task_revision=task_revision if task_revision is not None else attempt_row["task_revision"],
        accepted_packet_id=accepted_packet_id or attempt_row["accepted_packet_id"],
        packet_digest=packet_digest,
        check_live_chain=check_live_chain,
    )


def existing_assignment_receipts(
    connection: sqlite3.Connection, attempt_id: str,
) -> list[EvidenceRecord]:
    rows = connection.execute(
        """SELECT evidence_id,attempt_id,kind,created_at,payload_json,digest_sha256,schema_version
           FROM attempt_evidence WHERE attempt_id=? AND kind=?""",
        (attempt_id, GUARDIAN_ASSIGN_EVIDENCE)).fetchall()
    return [EvidenceRecord(
        r["evidence_id"], r["attempt_id"], r["kind"], r["created_at"],
        r["payload_json"], r["digest_sha256"], r["schema_version"]) for r in rows]


def _claim_approval_ref(connection: sqlite3.Connection, attempt_id: str) -> str | None:
    row = connection.execute(
        "SELECT request_json FROM dispatch_claims WHERE attempt_id=? ORDER BY created_at DESC LIMIT 1",
        (attempt_id,)).fetchone()
    if row is None:
        return None
    data = parse_canonical_json(row["request_json"])
    if type(data) is not dict:
        return None
    ref = data.get("guardian_approval_id")
    return ref if type(ref) is str and ref else None


def preflight_scoped_launch(store, connection: sqlite3.Connection, descriptor,
                           now: str) -> None:
    accepted_row = connection.execute(
        "SELECT accepted_packet_id, task_id, task_revision, attempt_id, packet_digest, provider_id "
        "FROM accepted_packets WHERE accepted_packet_id=?",
        (descriptor.accepted_packet_id,)).fetchone()
    if accepted_row is None:
        raise ExecutionGuardError(f"launch references a missing accepted packet {descriptor.accepted_packet_id}")
    if accepted_row["task_id"] != descriptor.task_id:
        raise ExecutionGuardError("launch accepted packet belongs to a different task")
    meta_row = connection.execute(
        "SELECT * FROM provider_metadata WHERE provider_id=?",
        (accepted_row["provider_id"],)).fetchone()
    if meta_row is None:
        raise ExecutionGuardError("scoped launch requires registered provider metadata; auto-register forbidden")
    metadata = store._decode_provider_metadata(meta_row)
    if metadata.authorization_status != "authorized" or metadata.state != "execution_authorized":
        raise ExecutionGuardError("provider execution authorization was revoked")
    # Branch on the committed dispatch claim: a reserved (or terminally
    # resumed) scoped attempt re-validates through the retry guard, which
    # expects a consumed approval; a fresh reservation expects APPROVED.
    claim_ref = _claim_approval_ref(connection, accepted_row["attempt_id"])
    if claim_ref is not None:
        if claim_ref != descriptor.guardian_approval_id:
            raise ConflictError(
                "scoped launch guardian reference does not match its committed dispatch claim; reconcile")
        att = connection.execute(
            "SELECT status FROM attempts WHERE attempt_id=?", (accepted_row["attempt_id"],)).fetchone()
        is_terminal = att is not None and att["status"] in {"SUCCEEDED", "FAILED", "AMBIGUOUS", "CANCELLED"}
        scoped_retry_guard(
            connection, accepted_row["attempt_id"], descriptor.guardian_approval_id,
            task_id=descriptor.task_id, task_revision=accepted_row["task_revision"],
            accepted_packet_id=accepted_row["accepted_packet_id"],
            packet_digest=accepted_row["packet_digest"],
            check_live_chain=not is_terminal)
        return
    verify_guardian_approval(
        connection, descriptor.guardian_approval_id,
        task_id=descriptor.task_id, task_revision=accepted_row["task_revision"],
        attempt_id=accepted_row["attempt_id"],
        accepted_packet_id=accepted_row["accepted_packet_id"],
        packet_digest=accepted_row["packet_digest"],
        requested_permissions=GUARDIAN_ASSIGN_PERMISSIONS, now=now)


def _claim_packet_binding(connection: sqlite3.Connection, attempt_id: str) -> tuple[str | None, int | None, str | None]:
    claim_row = connection.execute(
        "SELECT task_id, task_revision, packet_digest FROM dispatch_claims WHERE attempt_id=?",
        (attempt_id,)).fetchone()
    if claim_row is None:
        return None, None, None
    return claim_row["task_id"], claim_row["task_revision"], claim_row["packet_digest"]


def audit_scoped_assignment(connection: sqlite3.Connection, attempt_id: str,
                            task_id: str, descriptor_ref: str | None,
                            *, recovery: bool = False) -> dict[str, Any]:
    text(attempt_id, "audit attempt ID")
    claim_ref = _claim_approval_ref(connection, attempt_id)
    receipts = existing_assignment_receipts(connection, attempt_id)
    claim_task_id, claim_rev, claim_digest = _claim_packet_binding(connection, attempt_id)
    if recovery:
        if claim_ref is None and not receipts:
            return {"scoping": "unscoped", "consistent": True, "approval_id": None}
        ref = claim_ref
        if ref is None:
            return {"scoping": "scoped", "consistent": False, "approval_id": None,
                    "reason": "orphan guardian receipt without a scoped claim"}
        try:
            _verify_consumed_assignment(
                connection, attempt_id, ref,
                task_id=claim_task_id or task_id, task_revision=claim_rev,
                packet_digest=claim_digest, check_live_chain=False)
        except DiamondError as exc:
            return {"scoping": "scoped", "consistent": False, "approval_id": ref,
                    "reason": str(exc)}
        return {"scoping": "scoped", "consistent": True, "approval_id": ref}
    if descriptor_ref is None:
        if claim_ref is not None or receipts:
            raise ConflictError(
                "scoped dispatch claim or guardian receipt resumed without a launch reference; reconcile")
        return {"scoping": "unscoped", "consistent": True, "approval_id": None}
    if claim_ref is None:
        raise ConflictError("launch reference present but the dispatch claim is unscoped")
    if claim_ref != descriptor_ref:
        raise ConflictError("launch guardian reference does not match the dispatch claim")
    _verify_consumed_assignment(
        connection, attempt_id, descriptor_ref,
        task_id=claim_task_id or task_id, task_revision=claim_rev,
        packet_digest=claim_digest, check_live_chain=False)
    return {"scoping": "scoped", "consistent": True, "approval_id": descriptor_ref}
