"""EventStore mixin for Fractal Guardians."""

from __future__ import annotations

import threading
import math
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

from .errors import CommandConflictError, ConflictError, ExecutionGuardError, NotFoundError, StorageError, ValidationError
from .guardians import GuardianScope, InMemoryFractalGuardian, RevocationReport, _is_narrower
from .evidence import digest_text
from .validation import canonical_json, command_id as validate_command_id, parse_canonical_json, text, utc_now


@dataclass(frozen=True)
class GuardianRecord:
    guardian_id: str
    parent_guardian_id: str | None
    scope_json: str
    status: str  # ACTIVE, REVOKED
    created_at: str
    revoked_at: str | None
    revocation_reason: str | None


class GuardiansStoreMixin:
    """Persistence operations for Fractal Guardians."""

    @staticmethod
    def _scope_data(scope: GuardianScope) -> dict[str, Any]:
        return {
            "owned_paths": list(scope.owned_paths), "network_access": scope.network_access,
            "execution_policy": scope.execution_policy, "allowed_tools": list(scope.allowed_tools),
            "max_memory_bytes": scope.max_memory_bytes, "timeout_seconds": scope.timeout_seconds,
            "token_hmac": scope.token_hmac, "depth": scope.depth,
        }

    @staticmethod
    def _scope_from_row(row) -> GuardianScope:
        try:
            data = parse_canonical_json(row["scope_json"])
            if type(data) is not dict or set(data) != {"owned_paths", "network_access", "execution_policy",
                    "allowed_tools", "max_memory_bytes", "timeout_seconds", "token_hmac", "depth"}:
                raise ValidationError("persisted guardian scope fields are invalid")
            if (not isinstance(row["guardian_id"], str)
                    or row["parent_guardian_id"] is not None and not isinstance(row["parent_guardian_id"], str)
                    or type(data["owned_paths"]) is not list
                    or any(not isinstance(path, str) for path in data["owned_paths"])
                    or type(data["allowed_tools"]) is not list
                    or any(not isinstance(tool, str) for tool in data["allowed_tools"])
                    or type(data["depth"]) is not int or data["depth"] < 0
                    or type(data["max_memory_bytes"]) is not int or data["max_memory_bytes"] < 0
                    or type(data["timeout_seconds"]) not in (int, float)
                    or not math.isfinite(data["timeout_seconds"]) or data["timeout_seconds"] <= 0
                    or not isinstance(data["network_access"], str)
                    or not isinstance(data["execution_policy"], str)
                    or not isinstance(data["token_hmac"], str)):
                raise ValidationError("persisted guardian scope scalar fields are invalid")
            return GuardianScope(
                guardian_id=row["guardian_id"], parent_guardian_id=row["parent_guardian_id"],
                depth=data["depth"], owned_paths=tuple(data["owned_paths"]),
                network_access=data["network_access"], execution_policy=data["execution_policy"],
                allowed_tools=tuple(data["allowed_tools"]), max_memory_bytes=data["max_memory_bytes"],
                timeout_seconds=data["timeout_seconds"], token_hmac=data["token_hmac"],
            )
        except Exception as exc:
            if isinstance(exc, StorageError):
                raise
            raise StorageError(f"persisted guardian scope is invalid: {exc}") from exc

    def _get_guardians(self, *, refresh: bool = False) -> dict[str, InMemoryFractalGuardian]:
        lock = getattr(self, "_fractal_guardians_lock", None)
        if lock is None:
            lock = threading.RLock()
            self._fractal_guardians_lock = lock
        with lock:
            if not refresh and getattr(self, "_fractal_guardians_loaded", False):
                return self._fractal_guardians
            guardians: dict[str, InMemoryFractalGuardian] = {}
            previous_guardians = getattr(self, "_fractal_guardians", {})
            rows = []
            if self._database_present():
                with self._connection(write=False) as connection:
                    exists = connection.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='fractal_guardians'").fetchone()
                    if exists:
                        rows = connection.execute(
                            "SELECT * FROM fractal_guardians ORDER BY created_at, guardian_id").fetchall()
            for row in rows:
                scope = self._scope_from_row(row)
                guardian = previous_guardians.get(scope.guardian_id)
                if guardian is None or guardian.scope != scope:
                    if guardian is not None:
                        guardian._revoked = True
                        guardian._reason = "persisted guardian scope changed"
                    guardian = InMemoryFractalGuardian(scope, self._guardian_is_active)
                guardian._children.clear()
                guardian._revoked = False
                guardian._reason = None
                if row["status"] == "REVOKED":
                    guardian._revoked = True
                    guardian._reason = row["revocation_reason"]
                elif row["status"] != "ACTIVE":
                    raise StorageError("persisted guardian has an unknown status")
                guardians[scope.guardian_id] = guardian
            for guardian_id, guardian in previous_guardians.items():
                if guardian_id not in guardians:
                    guardian._revoked = True
                    guardian._reason = "persisted guardian record is missing"
            for guardian_id in sorted(guardians, key=lambda item: guardians[item].scope.depth):
                guardian = guardians[guardian_id]
                parent_id = guardian.scope.parent_guardian_id
                if parent_id is None:
                    if guardian.scope.depth != 0:
                        raise StorageError("root guardian has nonzero depth")
                    continue
                parent = guardians.get(parent_id)
                if parent is None:
                    raise StorageError(f"guardian parent {parent_id} is missing")
                narrower, detail = _is_narrower(guardian.scope, parent.scope)
                if not narrower:
                    raise StorageError(f"persisted guardian scope violates its parent: {detail}")
                parent._children.append(guardian)
                if parent._revoked:
                    guardian._revoked = True
                    guardian._reason = parent._reason or "ancestor revoked"
            self._fractal_guardians = guardians
            self._fractal_guardians_loaded = True
            return guardians

    def _ensure_table(self, connection) -> None:
        connection.execute(
            "CREATE TABLE IF NOT EXISTS fractal_guardians ("
            "guardian_id TEXT PRIMARY KEY, parent_guardian_id TEXT,"
            "scope_json TEXT NOT NULL, status TEXT NOT NULL,"
            "created_at TEXT NOT NULL, revoked_at TEXT,"
            "revocation_reason TEXT, command_id TEXT NOT NULL UNIQUE,"
            "request_json TEXT NOT NULL) WITHOUT ROWID"
        )

    def _guardian_is_active(self, guardian_id: str) -> bool:
        """Check durable status at authorization time, including every ancestor."""
        if not self._database_present():
            return False
        visited: set[str] = set()
        with self._connection(write=False) as connection:
            current_id: str | None = guardian_id
            while current_id is not None:
                if current_id in visited:
                    return False
                visited.add(current_id)
                row = connection.execute(
                    "SELECT parent_guardian_id,status FROM fractal_guardians WHERE guardian_id=?",
                    (current_id,),
                ).fetchone()
                if row is None or row["status"] != "ACTIVE":
                    return False
                current_id = row["parent_guardian_id"]
        return True

    @staticmethod
    def _legacy_command_matches(row, *, guardian_id: str, parent_guardian_id: str | None,
                                scope_data: dict[str, Any], request_json: str) -> bool:
        return bool(
            row is not None
            and row["guardian_id"] == guardian_id
            and row["parent_guardian_id"] == parent_guardian_id
            and row["scope_json"] == canonical_json(scope_data)
            and row["request_json"] == request_json
        )

    def create_guardian(
        self,
        parent_guardian_id: str | None,
        scope: GuardianScope,
        command_id: str,
    ) -> InMemoryFractalGuardian:
        validate_command_id(command_id)
        guardians = self._get_guardians(refresh=True)
        if scope.parent_guardian_id != parent_guardian_id:
            raise ValidationError("guardian scope parent does not match create request")
        scope_data = self._scope_data(scope)
        # Keep the original command payload shape so retries from pre-ledger
        # Guardian writers remain byte-for-byte idempotent.
        request_json = canonical_json({"operation": "create_guardian", "scope": scope_data})
        now = utc_now()
        already_created = False
        with self._connection(write=True) as connection:
            self._ensure_table(connection)
            previous = connection.execute(
                "SELECT request_json FROM agent_runtime_commands WHERE command_id=?", (command_id,)
            ).fetchone()
            if previous:
                if previous["request_json"] != request_json:
                    raise CommandConflictError(f"command {command_id} already committed different guardian input")
            row = connection.execute("SELECT * FROM fractal_guardians WHERE command_id=?", (command_id,)).fetchone()
            if row is not None:
                if not self._legacy_command_matches(row, guardian_id=scope.guardian_id,
                        parent_guardian_id=parent_guardian_id, scope_data=scope_data,
                        request_json=request_json):
                    raise CommandConflictError(f"command {command_id} already committed different guardian input")
                if previous is None:
                    connection.execute("INSERT INTO agent_runtime_commands VALUES (?,?,?,?)",
                                       (command_id, "create_guardian", request_json,
                                        canonical_json({"guardian_id": scope.guardian_id})))
                already_created = True
            elif previous:
                raise StorageError("guardian command receipt has no matching guardian row")
            if not already_created:
                existing = connection.execute("SELECT 1 FROM fractal_guardians WHERE guardian_id=?",
                                              (scope.guardian_id,)).fetchone()
                if existing:
                    raise ValidationError(f"guardian {scope.guardian_id} already exists")
                if parent_guardian_id is None:
                    if scope.depth != 0:
                        raise ValidationError("root guardian must have depth zero")
                else:
                    parent_row = connection.execute("SELECT status FROM fractal_guardians WHERE guardian_id=?",
                                                    (parent_guardian_id,)).fetchone()
                    parent = guardians.get(parent_guardian_id)
                    if parent_row is None or parent is None:
                        raise NotFoundError(f"parent guardian {parent_guardian_id} not found")
                    if parent_row["status"] != "ACTIVE" or parent._revoked:
                        raise ExecutionGuardError("cannot create a guardian under a revoked parent")
                    narrower, detail = _is_narrower(scope, parent.scope)
                    if not narrower:
                        raise ValueError(f"privilege expansion denied: {detail}")
                connection.execute(
                """INSERT INTO fractal_guardians
                (guardian_id, parent_guardian_id, scope_json, status, created_at, revoked_at,
                 revocation_reason, command_id, request_json)
                VALUES (?,?,?,?,?,?,?,?,?)""",
                (
                    scope.guardian_id,
                    scope.parent_guardian_id,
                    canonical_json(scope_data),
                    "ACTIVE",
                    now,
                    None,
                    None,
                    command_id,
                    request_json,
                ),
                )
                connection.execute("INSERT INTO agent_runtime_commands VALUES (?,?,?,?)",
                                   (command_id, "create_guardian", request_json,
                                    canonical_json({"guardian_id": scope.guardian_id})))
        return self._get_guardians(refresh=True)[scope.guardian_id]

    def get_guardian(self, guardian_id: str) -> InMemoryFractalGuardian | None:
        return self._get_guardians(refresh=True).get(guardian_id)

    def delegate_child(
        self,
        parent_guardian_id: str,
        child_scope: GuardianScope,
        command_id: str,
    ) -> InMemoryFractalGuardian:
        validate_command_id(command_id)
        guardians = self._get_guardians(refresh=True)
        if child_scope.parent_guardian_id != parent_guardian_id:
            raise ValidationError("child guardian scope parent does not match delegation request")
        scope_data = self._scope_data(child_scope)
        request_json = canonical_json({"operation": "delegate_child", "parent": parent_guardian_id,
                                       "scope": scope_data})
        with self._connection(write=True) as connection:
            self._ensure_table(connection)
            previous = connection.execute(
                "SELECT request_json FROM agent_runtime_commands WHERE command_id=?", (command_id,)
            ).fetchone()
            if previous:
                if previous["request_json"] != request_json:
                    raise CommandConflictError(f"command {command_id} already committed different guardian input")
            row = connection.execute("SELECT * FROM fractal_guardians WHERE command_id=?",
                                     (command_id,)).fetchone()
            if row is not None:
                if not self._legacy_command_matches(row, guardian_id=child_scope.guardian_id,
                        parent_guardian_id=parent_guardian_id, scope_data=scope_data,
                        request_json=request_json):
                    raise CommandConflictError(f"command {command_id} already committed different guardian input")
                if previous is None:
                    connection.execute("INSERT INTO agent_runtime_commands VALUES (?,?,?,?)",
                                       (command_id, "delegate_child", request_json,
                                        canonical_json({"guardian_id": child_scope.guardian_id,
                                                       "parent_guardian_id": parent_guardian_id})))
            elif previous:
                raise StorageError("guardian delegation command has no matching child row")
            else:
                existing = connection.execute("SELECT 1 FROM fractal_guardians WHERE guardian_id=?",
                                              (child_scope.guardian_id,)).fetchone()
                if existing:
                    raise ValidationError(f"guardian {child_scope.guardian_id} already exists")
                parent_row = connection.execute("SELECT status FROM fractal_guardians WHERE guardian_id=?",
                                                (parent_guardian_id,)).fetchone()
                parent = guardians.get(parent_guardian_id)
                if parent_row is None or parent is None:
                    raise NotFoundError(f"parent guardian {parent_guardian_id} not found")
                if parent_row["status"] != "ACTIVE" or parent._revoked:
                    raise ExecutionGuardError("cannot delegate from a revoked parent guardian")
                narrower, detail = _is_narrower(child_scope, parent.scope)
                if not narrower:
                    raise ValueError(f"privilege expansion denied: {detail}")
                now = utc_now()
                connection.execute(
                    """INSERT INTO fractal_guardians
                    (guardian_id, parent_guardian_id, scope_json, status, created_at, revoked_at,
                     revocation_reason, command_id, request_json)
                    VALUES (?,?,?,?,?,?,?,?,?)""",
                    (child_scope.guardian_id, parent_guardian_id, canonical_json(scope_data), "ACTIVE",
                     now, None, None, command_id, request_json),
                )
                connection.execute("INSERT INTO agent_runtime_commands VALUES (?,?,?,?)",
                                   (command_id, "delegate_child", request_json,
                                    canonical_json({"guardian_id": child_scope.guardian_id,
                                                   "parent_guardian_id": parent_guardian_id})))
        return self._get_guardians(refresh=True)[child_scope.guardian_id]

    def cascade_revocation(self, guardian_id: str, reason: str, command_id: str) -> RevocationReport:
        validate_command_id(command_id)
        text(reason, "guardian revocation reason", 4096)
        guardians = self._get_guardians(refresh=True)
        guardian = guardians.get(guardian_id)
        if guardian is None:
            raise NotFoundError(f"guardian {guardian_id} not found")
        request_json = canonical_json({"operation": "cascade_revocation", "guardian_id": guardian_id,
                                       "reason": reason})
        existing_report = None
        with self._connection(write=True) as connection:
            self._ensure_table(connection)
            previous = connection.execute(
                "SELECT request_json,result_json FROM agent_runtime_commands WHERE command_id=?", (command_id,)
            ).fetchone()
            if previous is not None:
                if previous["request_json"] != request_json:
                    raise CommandConflictError(f"command {command_id} already committed different revocation input")
                existing_report = parse_canonical_json(previous["result_json"])
            else:
                rows = connection.execute(
                    """WITH RECURSIVE descendants(guardian_id) AS (
                           SELECT guardian_id FROM fractal_guardians WHERE guardian_id=?
                           UNION SELECT child.guardian_id FROM fractal_guardians child
                                 JOIN descendants parent ON child.parent_guardian_id=parent.guardian_id
                       ) SELECT guardian_id FROM descendants""", (guardian_id,),
                ).fetchall()
                if not rows:
                    raise NotFoundError(f"guardian {guardian_id} not found")
                now = utc_now()
                for row in rows:
                    connection.execute(
                        """UPDATE fractal_guardians
                           SET status='REVOKED', revoked_at=COALESCE(revoked_at,?),
                               revocation_reason=COALESCE(revocation_reason,?)
                           WHERE guardian_id=?""", (now, reason, row["guardian_id"]))
                existing_report = {"revoked_count": len(rows), "failed_cleanups": []}
                connection.execute("INSERT INTO agent_runtime_commands VALUES (?,?,?,?)",
                                   (command_id, "cascade_revocation", request_json, canonical_json(existing_report)))
        guardian = self._get_guardians(refresh=True).get(guardian_id)
        if guardian is None:
            raise StorageError("revoked guardian disappeared while reloading durable state")
        report = guardian.cascade_revocation(reason)
        if report.revoked_count != existing_report["revoked_count"]:
            raise StorageError("in-memory guardian tree differs from durable descendant count")
        return report
