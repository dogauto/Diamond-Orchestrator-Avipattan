"""EventStore mixin for the Diamond Universal Directory."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

from .errors import CommandConflictError, ConflictError, NotFoundError, StorageError, ValidationError
from .evidence import digest_text
from .validation import (
    bounded_int,
    canonical_json,
    command_id as validate_command_id,
    parse_canonical_json,
    text,
    utc_now,
)


@dataclass(frozen=True)
class DirectoryNode:
    node_id: str
    node_type: str
    parent_node_id: str | None
    depth: int
    lineage_path: str
    name: str
    owner_id: str
    provider: str | None
    runtime_session_id: str | None
    capability_binding_id: str | None
    parent_digest: str
    self_digest: str
    status: str
    created_at: str
    updated_at: str
    metadata: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "node_type": self.node_type,
            "parent_node_id": self.parent_node_id,
            "depth": self.depth,
            "lineage_path": self.lineage_path,
            "name": self.name,
            "owner_id": self.owner_id,
            "provider": self.provider,
            "runtime_session_id": self.runtime_session_id,
            "capability_binding_id": self.capability_binding_id,
            "parent_digest": self.parent_digest,
            "self_digest": self.self_digest,
            "status": self.status,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "metadata": self.metadata,
        }


@dataclass(frozen=True)
class DirectoryProcess:
    process_node_id: str
    attempt_id: str
    pid: int
    pgid: int
    fingerprint: str
    launcher_pid: int | None
    sandbox_profile: str
    started_at: str
    terminated_at: str | None
    exit_code: int | None
    exit_signal: int | None
    cleanup_verified: bool


@dataclass(frozen=True)
class DirectoryArtifact:
    artifact_id: str
    task_id: str
    attempt_id: str
    agent_id: str
    name: str
    relative_path: str
    digest_sha256: str
    size_bytes: int
    content_type: str
    derived_from_artifact_id: str | None
    created_at: str


VALID_NODE_TYPES = frozenset(
    {
        "DIRECTOR",
        "MAJOR_AGENT",
        "CLI_SUBAGENT",
        "SWARM",
        "SKILL",
        "TOOL",
        "PROCESS",
        "TASK",
        "ARTIFACT",
    }
)
VALID_STATUSES = frozenset(
    {"DECLARED", "ACTIVE", "COMPLETED", "REVOKED", "FAILED", "QUARANTINED"}
)


class UniversalDirectoryStoreMixin:
    """Persistence operations for the Universal Directory inside the existing EventStore ledger."""

    @staticmethod
    def _ud_command(connection, command: str, request: str) -> str | None:
        validate_command_id(command)
        row = connection.execute(
            "SELECT request_json, result_json FROM agent_runtime_commands WHERE command_id=?",
            (command,),
        ).fetchone()
        if row is None:
            return None
        if row["request_json"] != request:
            raise CommandConflictError(f"command {command} already committed different input")
        return row["result_json"]

    @staticmethod
    def _ud_save_command(connection, command: str, operation: str, request: str, result: object) -> None:
        connection.execute(
            "INSERT INTO agent_runtime_commands VALUES (?,?,?,?)",
            (command, operation, request, canonical_json(result)),
        )

    @staticmethod
    def _decode_directory_node(row) -> DirectoryNode:
        return DirectoryNode(
            node_id=row["node_id"],
            node_type=row["node_type"],
            parent_node_id=row["parent_node_id"],
            depth=row["depth"],
            lineage_path=row["lineage_path"],
            name=row["name"],
            owner_id=row["owner_id"],
            provider=row["provider"],
            runtime_session_id=row["runtime_session_id"],
            capability_binding_id=row["capability_binding_id"],
            parent_digest=row["parent_digest"],
            self_digest=row["self_digest"],
            status=row["status"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            metadata=json.loads(row["metadata_json"]),
        )

    def register_node(
        self,
        node_type: str,
        parent_node_id: str | None,
        name: str,
        owner_id: str,
        provider: str | None,
        runtime_session_id: str | None,
        capability_binding_id: str | None,
        metadata: dict[str, Any],
        command_id: str,
    ) -> DirectoryNode:
        if node_type not in VALID_NODE_TYPES:
            raise ValidationError(f"invalid node_type: {node_type}")
        if not parent_node_id and node_type != "DIRECTOR":
            raise ValidationError("non-root nodes must have a parent")
        if type(metadata) is not dict:
            raise ValidationError("directory metadata must be a JSON object")
        validate_command_id(command_id)
        text(name, "node name", 256)
        text(owner_id, "owner_id", 256)
        bounded_int(len(metadata) if metadata else 0, "metadata size", 0, 10_000)

        parent_digest = ""
        depth = 0
        lineage_path = f"/{name}"
        if parent_node_id:
            with self._connection(write=False) as conn:
                parent_row = conn.execute(
                    "SELECT self_digest, depth, lineage_path FROM universal_directory_nodes WHERE node_id=?",
                    (parent_node_id,),
                ).fetchone()
                if not parent_row:
                    raise NotFoundError(f"parent node {parent_node_id} not found")
                parent_digest = parent_row["self_digest"]
                depth = parent_row["depth"] + 1
                lineage_path = f"{parent_row['lineage_path']}/{name}"

        # Compute self_digest
        import hashlib
        canonical = canonical_json({
            "node_type": node_type,
            "name": name,
            "metadata": metadata,
            "parent_digest": parent_digest,
        })
        self_digest = hashlib.sha256(canonical.encode()).hexdigest()

        now = utc_now()
        node = DirectoryNode(
            node_id=uuid4().hex,
            node_type=node_type,
            parent_node_id=parent_node_id,
            depth=depth,
            lineage_path=lineage_path,
            name=name,
            owner_id=owner_id,
            provider=provider,
            runtime_session_id=runtime_session_id,
            capability_binding_id=capability_binding_id,
            parent_digest=parent_digest,
            self_digest=self_digest,
            status="DECLARED",
            created_at=now,
            updated_at=now,
            metadata=metadata,
        )

        request_json = canonical_json({"operation": "register_node", "node": node.to_dict()})
        with self._connection(write=True) as connection:
            # Check for existing node with same command_id (idempotency)
            existing = connection.execute(
                "SELECT * FROM universal_directory_nodes WHERE command_id=?", (command_id,)
            ).fetchone()
            if existing:
                saved = self._decode_directory_node(existing)
                if (saved.node_type, saved.parent_node_id, saved.name, saved.owner_id, saved.provider,
                    saved.runtime_session_id, saved.capability_binding_id, canonical_json(saved.metadata)) != (
                    node_type, parent_node_id, name, owner_id, provider, runtime_session_id,
                    capability_binding_id, canonical_json(metadata)):
                    raise CommandConflictError(f"directory command {command_id} was reused for changed node content")
                return saved

            # Check agent_runtime_commands for different request
            previous = connection.execute(
                "SELECT request_json FROM agent_runtime_commands WHERE command_id=?", (command_id,)
            ).fetchone()
            if previous:
                prior = parse_canonical_json(previous["request_json"])
                prior_node = prior.get("node") if type(prior) is dict else None
                if (type(prior_node) is not dict
                        or any(prior_node.get(key) != value for key, value in {
                            "node_type": node_type, "parent_node_id": parent_node_id, "name": name,
                            "owner_id": owner_id, "provider": provider, "runtime_session_id": runtime_session_id,
                            "capability_binding_id": capability_binding_id, "metadata": metadata,
                        }.items())):
                    raise CommandConflictError(f"command {command_id} already committed different directory input")
                raise StorageError(f"directory command {command_id} has no matching node projection")

            connection.execute(
                """INSERT INTO universal_directory_nodes
                (node_id, schema_version, node_type, parent_node_id, depth, lineage_path,
                 name, owner_id, provider, runtime_session_id, capability_binding_id,
                 parent_digest, self_digest, status, created_at, updated_at, metadata_json,
                 command_id, request_json)
                VALUES (?,1,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    node.node_id,
                    node.node_type,
                    node.parent_node_id,
                    node.depth,
                    node.lineage_path,
                    node.name,
                    node.owner_id,
                    node.provider,
                    node.runtime_session_id,
                    node.capability_binding_id,
                    node.parent_digest,
                    node.self_digest,
                    node.status,
                    node.created_at,
                    node.updated_at,
                    json.dumps(node.metadata),
                    command_id,
                    request_json,
                ),
            )
            # Save command for idempotency
            connection.execute(
                "INSERT INTO agent_runtime_commands VALUES (?,?,?,?)",
                (command_id, "register_node", request_json, canonical_json(node.to_dict())),
            )
        return node

    def resolve_node(self, node_id: str) -> DirectoryNode:
        with self._connection(write=False) as connection:
            row = connection.execute(
                "SELECT * FROM universal_directory_nodes WHERE node_id=?", (node_id,)
            ).fetchone()
            if not row:
                raise NotFoundError(f"node {node_id} not found")
            return self._decode_directory_node(row)

    def resolve_lineage(self, node_id: str) -> tuple[DirectoryNode, ...]:
        with self._connection(write=False) as connection:
            row = connection.execute(
                "SELECT * FROM universal_directory_nodes WHERE node_id=?", (node_id,)
            ).fetchone()
            if not row:
                raise NotFoundError(f"node {node_id} not found")
            lineage = []
            visited = set()
            child = row
            while child is not None:
                if child["node_id"] in visited:
                    raise StorageError("directory parent chain contains a cycle")
                visited.add(child["node_id"])
                lineage.append(self._decode_directory_node(child))
                parent_id = child["parent_node_id"]
                if parent_id is None:
                    if child["depth"] != 0 or child["lineage_path"] != f"/{child['name']}":
                        raise StorageError("directory root depth or lineage path is inconsistent")
                    break
                parent = connection.execute(
                    "SELECT * FROM universal_directory_nodes WHERE node_id=?", (parent_id,)
                ).fetchone()
                if parent is None:
                    raise StorageError("directory parent node is missing")
                if (child["depth"] != parent["depth"] + 1
                        or child["parent_digest"] != parent["self_digest"]
                        or child["lineage_path"] != f"{parent['lineage_path']}/{child['name']}"):
                    raise StorageError("directory parent relationship is inconsistent")
                child = parent
            return tuple(reversed(lineage))

    def get_children(self, parent_node_id: str) -> tuple[DirectoryNode, ...]:
        with self._connection(write=False) as connection:
            rows = connection.execute(
                "SELECT * FROM universal_directory_nodes WHERE parent_node_id=? ORDER BY name",
                (parent_node_id,),
            ).fetchall()
            return tuple(self._decode_directory_node(r) for r in rows)

    def record_process(
        self,
        process_node_id: str,
        attempt_id: str,
        pid: int,
        pgid: int,
        fingerprint: str,
        sandbox_profile: str,
        launcher_pid: int | None,
        command_id: str,
    ) -> None:
        validate_command_id(command_id)
        bounded_int(pid, "pid", 1, 2**31 - 1)
        bounded_int(pgid, "pgid", 1, 2**31 - 1)
        text(fingerprint, "fingerprint", 512)
        text(sandbox_profile, "sandbox_profile", 256)

        request_json = canonical_json(
            {
                "operation": "record_process",
                "process_node_id": process_node_id,
                "attempt_id": attempt_id,
                "pid": pid,
                "pgid": pgid,
                "fingerprint": fingerprint,
                "launcher_pid": launcher_pid,
                "sandbox_profile": sandbox_profile,
            }
        )
        with self._connection(write=True) as connection:
            previous = connection.execute(
                "SELECT request_json FROM agent_runtime_commands WHERE command_id=?", (command_id,)
            ).fetchone()
            if previous:
                if previous["request_json"] != request_json:
                    raise CommandConflictError(f"command {command_id} already committed different input")
                return

            connection.execute(
                """INSERT INTO directory_processes
                (process_node_id, attempt_id, pid, pgid, fingerprint, launcher_pid,
                 sandbox_profile, started_at, terminated_at, exit_code, exit_signal,
                 cleanup_verified, command_id, request_json)
                VALUES (?,?,?,?,?,?,?,?,NULL,NULL,NULL,0,?,?)""",
                (
                    process_node_id,
                    attempt_id,
                    pid,
                    pgid,
                    fingerprint,
                    launcher_pid,
                    sandbox_profile,
                    utc_now(),
                    command_id,
                    request_json,
                ),
            )

    def record_artifact(
        self,
        artifact_node_id: str,
        task_id: str,
        attempt_id: str,
        agent_id: str,
        relative_path: str,
        digest_sha256: str,
        size_bytes: int,
        content_type: str,
        derived_from_artifact_id: str | None,
        command_id: str,
    ) -> None:
        validate_command_id(command_id)
        text(relative_path, "relative_path", 1024)
        bounded_int(size_bytes, "size_bytes", 0, 2**63 - 1)

        request_json = canonical_json(
            {
                "operation": "record_artifact",
                "artifact_node_id": artifact_node_id,
                "task_id": task_id,
                "attempt_id": attempt_id,
                "agent_id": agent_id,
                "relative_path": relative_path,
                "digest_sha256": digest_sha256,
                "size_bytes": size_bytes,
                "content_type": content_type,
                "derived_from_artifact_id": derived_from_artifact_id,
            }
        )
        with self._connection(write=True) as connection:
            previous = connection.execute(
                "SELECT request_json FROM agent_runtime_commands WHERE command_id=?", (command_id,)
            ).fetchone()
            if previous:
                if previous["request_json"] != request_json:
                    raise CommandConflictError(f"command {command_id} already committed different input")
                return

            connection.execute(
                """INSERT INTO directory_artifacts
                (artifact_id, task_id, attempt_id, agent_id, name, relative_path,
                 digest_sha256, size_bytes, content_type, derived_from_artifact_id,
                 created_at, command_id, request_json)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    artifact_node_id,
                    task_id,
                    attempt_id,
                    agent_id,
                    Path(relative_path).name,
                    relative_path,
                    digest_sha256,
                    size_bytes,
                    content_type,
                    derived_from_artifact_id,
                    utc_now(),
                    command_id,
                    request_json,
                ),
            )
