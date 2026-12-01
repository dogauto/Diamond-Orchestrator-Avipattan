"""EventStore mixin for Fractal Guardians."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from uuid import uuid4

from .errors import NotFoundError, StorageError, ValidationError
from .guardians import GuardianScope, InMemoryFractalGuardian, RevocationReport
from .evidence import digest_text
from .validation import canonical_json, command_id as validate_command_id, text, utc_now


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

    def _get_guardians(self) -> dict[str, InMemoryFractalGuardian]:
        # Lazily create guardians dict (no __init__ to avoid instance conflicts)
        if not hasattr(self, '_fractal_guardians'):
            self._fractal_guardians = {}
        return self._fractal_guardians

    def _ensure_table(self, connection) -> None:
        connection.execute(
            "CREATE TABLE IF NOT EXISTS fractal_guardians ("
            "guardian_id TEXT PRIMARY KEY, parent_guardian_id TEXT,"
            "scope_json TEXT NOT NULL, status TEXT NOT NULL,"
            "created_at TEXT NOT NULL, revoked_at TEXT,"
            "revocation_reason TEXT, command_id TEXT NOT NULL UNIQUE,"
            "request_json TEXT NOT NULL) WITHOUT ROWID"
        )

    def create_guardian(
        self,
        parent_guardian_id: str | None,
        scope: GuardianScope,
        command_id: str,
    ) -> InMemoryFractalGuardian:
        validate_command_id(command_id)
        if scope.guardian_id in self._get_guardians():
            raise ValidationError(f"guardian {scope.guardian_id} already exists")

        with self._connection(write=True) as connection:
            self._ensure_table(connection)
            previous = connection.execute(
                "SELECT request_json FROM agent_runtime_commands WHERE command_id=?", (command_id,)
            ).fetchone()
            if previous:
                if previous["request_json"] != canonical_json({"operation": "create_guardian", "scope": scope.__dict__}):
                    raise StorageError(f"command {command_id} already committed different input")

            connection.execute(
                """INSERT INTO fractal_guardians
                (guardian_id, parent_guardian_id, scope_json, status, created_at, revoked_at,
                 revocation_reason, command_id, request_json)
                VALUES (?,?,?,?,?,?,?,?,?)""",
                (
                    scope.guardian_id,
                    scope.parent_guardian_id,
                    canonical_json({
                        "owned_paths": list(scope.owned_paths),
                        "network_access": scope.network_access,
                        "execution_policy": scope.execution_policy,
                        "allowed_tools": list(scope.allowed_tools),
                        "max_memory_bytes": scope.max_memory_bytes,
                        "timeout_seconds": scope.timeout_seconds,
                        "token_hmac": scope.token_hmac,
                        "depth": scope.depth,
                    }),
                    "ACTIVE",
                    utc_now(),
                    None,
                    None,
                    command_id,
                    canonical_json({"operation": "create_guardian", "scope": {
                        "owned_paths": list(scope.owned_paths),
                        "network_access": scope.network_access,
                        "execution_policy": scope.execution_policy,
                        "allowed_tools": list(scope.allowed_tools),
                        "max_memory_bytes": scope.max_memory_bytes,
                        "timeout_seconds": scope.timeout_seconds,
                        "token_hmac": scope.token_hmac,
                        "depth": scope.depth,
                    }}),
                ),
            )

        guardian = InMemoryFractalGuardian(scope)
        self._get_guardians()[scope.guardian_id] = guardian
        return guardian

    def get_guardian(self, guardian_id: str) -> InMemoryFractalGuardian | None:
        return self._get_guardians().get(guardian_id)

    def delegate_child(
        self,
        parent_guardian_id: str,
        child_scope: GuardianScope,
        command_id: str,
    ) -> InMemoryFractalGuardian:
        validate_command_id(command_id)
        parent = self._get_guardians().get(parent_guardian_id)
        if not parent:
            raise NotFoundError(f"parent guardian {parent_guardian_id} not found")

        child = parent.delegate_child(child_scope)
        self._get_guardians()[child_scope.guardian_id] = child

        with self._connection(write=True) as connection:
            self._ensure_table(connection)
            connection.execute(
                """INSERT INTO fractal_guardians
                (guardian_id, parent_guardian_id, scope_json, status, created_at, revoked_at,
                 revocation_reason, command_id, request_json)
                VALUES (?,?,?,?,?,?,?,?,?)""",
                (
                    child_scope.guardian_id,
                    parent_guardian_id,
                    canonical_json({
                        "owned_paths": list(child_scope.owned_paths),
                        "network_access": child_scope.network_access,
                        "execution_policy": child_scope.execution_policy,
                        "allowed_tools": list(child_scope.allowed_tools),
                        "max_memory_bytes": child_scope.max_memory_bytes,
                        "timeout_seconds": child_scope.timeout_seconds,
                        "token_hmac": child_scope.token_hmac,
                        "depth": child_scope.depth,
                    }),
                    "ACTIVE",
                    utc_now(),
                    None,
                    None,
                    command_id,
                    canonical_json({"operation": "delegate_child", "parent": parent_guardian_id, "scope": {
                        "owned_paths": list(child_scope.owned_paths),
                        "network_access": child_scope.network_access,
                        "execution_policy": child_scope.execution_policy,
                        "allowed_tools": list(child_scope.allowed_tools),
                        "max_memory_bytes": child_scope.max_memory_bytes,
                        "timeout_seconds": child_scope.timeout_seconds,
                        "token_hmac": child_scope.token_hmac,
                        "depth": child_scope.depth,
                    }}),
                ),
            )
        return child

    def cascade_revocation(self, guardian_id: str, reason: str, command_id: str) -> RevocationReport:
        validate_command_id(command_id)
        guardian = self._get_guardians().get(guardian_id)
        if not guardian:
            raise NotFoundError(f"guardian {guardian_id} not found")

        report = guardian.cascade_revocation(reason)

        with self._connection(write=True) as connection:
            self._ensure_table(connection)
            connection.execute(
                """UPDATE fractal_guardians SET status='REVOKED', revoked_at=?, revocation_reason=?
                WHERE guardian_id=? OR guardian_id IN (
                    SELECT guardian_id FROM fractal_guardians WHERE parent_guardian_id=?
                )""",
                (utc_now(), reason, guardian_id, guardian_id),
            )
        return report