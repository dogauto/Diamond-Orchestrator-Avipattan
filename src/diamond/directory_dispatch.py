"""Non-authoritative Universal Directory projection for persisted dispatch claims."""

from __future__ import annotations

from typing import Any

from .directory_store import DirectoryNode
from .errors import CommandConflictError, NotFoundError, StorageError, ValidationError
from .packets import TaskPacket
from .validation import parse_canonical_json, task_id as validate_task_id


class DispatchDirectoryIndexMixin:
    """Index existing EventStore dispatch claims in the existing Directory tables."""

    def index_dispatch_claim(self, claim_id: str) -> DirectoryNode:
        """Project one committed Controller reservation into the Directory."""
        validate_task_id(claim_id)
        with self._connection(write=False) as connection:
            row = connection.execute("SELECT * FROM dispatch_claims WHERE claim_id=?", (claim_id,)).fetchone()
            if row is None:
                raise NotFoundError(f"dispatch claim {claim_id} not found")
            claim = self._decode_claim(row)
            attempt = self._read_attempt(connection, claim.attempt_id)
            task = self._read_task(connection, claim.task_id)
            packet_json = row["packet_json"]
        packet = TaskPacket.from_dict(parse_canonical_json(packet_json))
        if (packet.canonical_json() != packet_json or packet.packet_digest() != claim.packet_digest
                or (packet.task_id, packet.attempt_id, packet.task_revision) !=
                (claim.task_id, claim.attempt_id, claim.task_revision)
                or (attempt.task_id, attempt.task_revision, attempt.role, attempt.provider) !=
                (claim.task_id, claim.task_revision, packet.role, packet.provider)
                or task.spec.task_id != claim.task_id):
            raise ValidationError("dispatch claim, packet, task, and attempt identities do not agree")

        root = self.register_node(
            "DIRECTOR", None, "Diamond Controller", "controller:diamond", None, None, None,
            {"projection": "dispatch_lineage", "schema_version": 1}, "directory:controller-root:v1",
        )
        metadata = {"task_id": claim.task_id, "task_revision": claim.task_revision,
                    "attempt_id": claim.attempt_id, "claim_id": claim.claim_id,
                    "packet_digest": claim.packet_digest}
        return self.register_node(
            "TASK", root.node_id, f"task-{claim.task_id}-revision-{claim.task_revision}",
            "controller:diamond", attempt.provider_id or attempt.provider.value, None,
            None, metadata, f"directory:dispatch-claim:{claim.claim_id}",
        )

    def task_lineage(self, task_id: str, *, rebuild: bool = False) -> dict[str, Any]:
        validate_task_id(task_id)
        if type(rebuild) is not bool:
            raise ValidationError("rebuild must be a boolean")
        self.get(task_id)
        claims = self.dispatch_claims(task_id)
        root_command = "directory:controller-root:v1"
        results: list[dict[str, Any]] = []
        for claim in claims:
            node_command = f"directory:dispatch-claim:{claim.claim_id}"
            if rebuild:
                try:
                    self.index_dispatch_claim(claim.claim_id)
                except (CommandConflictError, NotFoundError, StorageError, ValidationError) as exc:
                    results.append({"claim_id": claim.claim_id, "task_revision": claim.task_revision,
                                    "attempt_id": claim.attempt_id, "packet_digest": claim.packet_digest,
                                    "status": "conflict" if isinstance(exc, CommandConflictError) else "missing",
                                    "reason": str(exc)})
                    continue
            with self._connection(write=False) as connection:
                root_row = connection.execute(
                    "SELECT * FROM universal_directory_nodes WHERE command_id=?", (root_command,)).fetchone()
                node_row = connection.execute(
                    "SELECT * FROM universal_directory_nodes WHERE command_id=?", (node_command,)).fetchone()
                root = self._decode_directory_node(root_row) if root_row is not None else None
                node = self._decode_directory_node(node_row) if node_row is not None else None
            if root is None or node is None:
                results.append({"claim_id": claim.claim_id, "task_revision": claim.task_revision,
                                "attempt_id": claim.attempt_id, "packet_digest": claim.packet_digest,
                                "status": "missing"})
                continue
            expected = {"task_id": claim.task_id, "task_revision": claim.task_revision,
                        "attempt_id": claim.attempt_id, "claim_id": claim.claim_id,
                        "packet_digest": claim.packet_digest}
            if node.node_type != "TASK" or node.parent_node_id != root.node_id or node.metadata != expected:
                results.append({"claim_id": claim.claim_id, "task_revision": claim.task_revision,
                                "attempt_id": claim.attempt_id, "packet_digest": claim.packet_digest,
                                "status": "conflict", "node": node.to_dict()})
                continue
            results.append({"claim_id": claim.claim_id, "task_revision": claim.task_revision,
                            "attempt_id": claim.attempt_id, "packet_digest": claim.packet_digest,
                            "status": "indexed", "lineage": [root.to_dict(), node.to_dict()]})
        status = ("empty" if not claims else "indexed" if all(row["status"] == "indexed" for row in results)
                  else "conflict" if any(row["status"] == "conflict" for row in results) else "missing")
        return {"task_id": task_id, "status": status, "reservations": results, "rebuilt": rebuild}
