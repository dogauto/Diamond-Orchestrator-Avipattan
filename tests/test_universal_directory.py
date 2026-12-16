"""Universal Directory acceptance tests — declared vs observed state tracking."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from diamond.directory_schema import UNIVERSAL_DIRECTORY_OBJECTS
from diamond.domain import Provider, Role, TaskSpec
from diamond.errors import CommandConflictError, StorageError
from diamond.evidence import AttemptStatus, ExecutionAttempt
from diamond.packets import OutputContract, PacketContext, TaskPacket
from diamond.skills import SkillRegistry
from diamond.store import EventStore
from diamond.validation import utc_now


class TestUniversalDirectoryRegistration(unittest.TestCase):
    def test_root_director_node_registration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "test.sqlite3"
            store = EventStore(db)

            node = store.register_node(
                node_type="DIRECTOR",
                parent_node_id=None,
                name="director-1",
                owner_id="owner-1",
                provider=None,
                runtime_session_id=None,
                capability_binding_id=None,
                metadata={"role": "orchestrator"},
                command_id="a" * 32,
            )

            self.assertEqual(node.node_type, "DIRECTOR")
            self.assertIsNone(node.parent_node_id)
            self.assertEqual(node.depth, 0)
            self.assertEqual(node.lineage_path, "/director-1")
            self.assertEqual(node.status, "DECLARED")
            self.assertIsNotNone(node.self_digest)
            self.assertEqual(node.metadata, {"role": "orchestrator"})

    def test_register_node_exact_retry_is_idempotent_and_changed_input_conflicts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = EventStore(Path(tmp) / "directory.sqlite3")
            arguments = dict(node_type="DIRECTOR", parent_node_id=None, name="root", owner_id="controller",
                provider=None, runtime_session_id=None, capability_binding_id=None, metadata={"version": 1},
                command_id="directory-exact-retry")
            first = store.register_node(**arguments)
            repeated = store.register_node(**arguments)
            self.assertEqual(repeated.node_id, first.node_id)
            with self.assertRaises(CommandConflictError):
                store.register_node(**dict(arguments, metadata={"version": 2}))

    def test_child_node_with_parent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "test.sqlite3"
            store = EventStore(db)

            parent = store.register_node(
                node_type="DIRECTOR",
                parent_node_id=None,
                name="dir",
                owner_id="o",
                provider=None,
                runtime_session_id=None,
                capability_binding_id=None,
                metadata={},
                command_id="a" * 32,
            )

            child = store.register_node(
                node_type="MAJOR_AGENT",
                parent_node_id=parent.node_id,
                name="builder",
                owner_id="o",
                provider="claude",
                runtime_session_id=None,
                capability_binding_id=None,
                metadata={},
                command_id="b" * 32,
            )

            self.assertEqual(child.parent_node_id, parent.node_id)
            self.assertEqual(child.depth, 1)
            self.assertEqual(child.lineage_path, f"/dir/builder")

    def test_non_root_requires_parent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "test.sqlite3"
            store = EventStore(db)

            with self.assertRaises(Exception):
                store.register_node(
                    node_type="MAJOR_AGENT",
                    parent_node_id=None,
                    name="orphan",
                    owner_id="o",
                    provider=None,
                    runtime_session_id=None,
                    capability_binding_id=None,
                    metadata={},
                    command_id="a" * 32,
                )

    def test_resolve_by_node_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "test.sqlite3"
            store = EventStore(db)

            node = store.register_node(
                node_type="DIRECTOR",
                parent_node_id=None,
                name="root",
                owner_id="o",
                provider=None,
                runtime_session_id=None,
                capability_binding_id=None,
                metadata={},
                command_id="a" * 32,
            )

            resolved = store.resolve_node(node.node_id)
            self.assertEqual(resolved.name, "root")
            self.assertEqual(resolved.node_type, "DIRECTOR")

    def test_lineage_trace_to_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "test.sqlite3"
            store = EventStore(db)

            root = store.register_node(
                node_type="DIRECTOR",
                parent_node_id=None,
                name="root",
                owner_id="o",
                provider=None,
                runtime_session_id=None,
                capability_binding_id=None,
                metadata={},
                command_id="a" * 32,
            )

            level1 = store.register_node(
                node_type="MAJOR_AGENT",
                parent_node_id=root.node_id,
                name="agent-a",
                owner_id="o",
                provider="claude",
                runtime_session_id=None,
                capability_binding_id=None,
                metadata={},
                command_id="b" * 32,
            )

            level2 = store.register_node(
                node_type="CLI_SUBAGENT",
                parent_node_id=level1.node_id,
                name="sub-1",
                owner_id="o",
                provider=None,
                runtime_session_id=None,
                capability_binding_id=None,
                metadata={},
                command_id="c" * 32,
            )

            lineage = store.resolve_lineage(level2.node_id)
            names = [n.name for n in lineage]
            self.assertEqual(names, ["root", "agent-a", "sub-1"])
            depths = [n.depth for n in lineage]
            self.assertEqual(depths, [0, 1, 2])

    def test_lineage_uses_parent_ids_not_similar_path_prefixes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = EventStore(Path(tmp) / "lineage.sqlite3")
            root = store.register_node("DIRECTOR", None, "root", "controller", None, None, None, {}, "lineage-root")
            sibling = store.register_node("TASK", root.node_id, "task", "controller", None, None, None,
                                          {"task_id": "a" * 32}, "lineage-sibling")
            target = store.register_node("TASK", root.node_id, "task-child", "controller", None, None, None,
                                         {"task_id": "b" * 32}, "lineage-target")
            lineage = store.resolve_lineage(target.node_id)
            self.assertEqual([item.node_id for item in lineage], [root.node_id, target.node_id])
            self.assertNotIn(sibling.node_id, {item.node_id for item in lineage})

    def test_get_children_returns_only_direct(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "test.sqlite3"
            store = EventStore(db)

            root = store.register_node(
                node_type="DIRECTOR",
                parent_node_id=None,
                name="root",
                owner_id="o",
                provider=None,
                runtime_session_id=None,
                capability_binding_id=None,
                metadata={},
                command_id="a" * 32,
            )

            c1 = store.register_node(
                node_type="MAJOR_AGENT",
                parent_node_id=root.node_id,
                name="child-1",
                owner_id="o",
                provider="claude",
                runtime_session_id=None,
                capability_binding_id=None,
                metadata={},
                command_id="b" * 32,
            )

            c2 = store.register_node(
                node_type="MAJOR_AGENT",
                parent_node_id=root.node_id,
                name="child-2",
                owner_id="o",
                provider="codex",
                runtime_session_id=None,
                capability_binding_id=None,
                metadata={},
                command_id="d" * 32,
            )

            children = store.get_children(root.node_id)
            self.assertEqual(len(children), 2)
            child_names = sorted(c.name for c in children)
            self.assertEqual(child_names, ["child-1", "child-2"])

    def test_append_only_enforced_for_nodes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "test.sqlite3"
            store = EventStore(db)

            node = store.register_node(
                node_type="DIRECTOR",
                parent_node_id=None,
                name="immutable",
                owner_id="o",
                provider=None,
                runtime_session_id=None,
                capability_binding_id=None,
                metadata={"initial": True},
                command_id="a" * 32,
            )

            # Try to update (should fail due to trigger)
            with self.assertRaises(Exception):
                with store._connection(write=True) as conn:
                    conn.execute(
                        "UPDATE universal_directory_nodes SET name='changed' WHERE node_id=?",
                        (node.node_id,),
                    )

    def test_idempotency_via_command_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "test.sqlite3"
            store = EventStore(db)

            node1 = store.register_node(
                node_type="DIRECTOR",
                parent_node_id=None,
                name="root",
                owner_id="o",
                provider=None,
                runtime_session_id=None,
                capability_binding_id=None,
                metadata={},
                command_id="a" * 32,
            )

            # Same command_id returns same result
            node2 = store.register_node(
                node_type="DIRECTOR",
                parent_node_id=None,
                name="root",
                owner_id="o",
                provider=None,
                runtime_session_id=None,
                capability_binding_id=None,
                metadata={},
                command_id="a" * 32,
            )

            self.assertEqual(node1.node_id, node2.node_id)


class DispatchLineageProjectionTests(unittest.TestCase):
    def _reserved(self, store: EventStore, root: Path):
        task_id, attempt_id = uuid4().hex, uuid4().hex
        spec = TaskSpec(task_id, "directory lineage fixture", Role.QA, Provider.CLAUDE,
                        owned_paths=(), allowed_tools=(sys.executable,), timeout_seconds=5,
                        workspace_root_value=str(root))
        store.create(spec, f"lineage-task:{task_id}")
        packet = TaskPacket.from_task_spec(
            spec, attempt_id, root, 1, "1" * 64, "2" * 64, "3" * 64,
            SkillRegistry(()), (), OutputContract("text", (), 4096),
        )
        attempt = ExecutionAttempt(attempt_id, task_id, 1, Role.QA, Provider.CLAUDE,
            sys.executable, packet.workspace_root, AttemptStatus.INTENDED, utc_now())
        claim, intent = store.reserve_dispatch(packet, attempt, "directory-lineage-test", f"lineage-claim:{task_id}")
        return spec, packet, claim, intent

    def test_dispatch_reservation_is_indexed_without_launch_or_revision_change(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "workspace"
            root.mkdir()
            store = EventStore(Path(tmp) / "diamond.sqlite3")
            spec, packet, claim, intent = self._reserved(store, root)
            repeated_node = store.index_dispatch_claim(claim.claim_id)
            lineage = store.task_lineage(spec.task_id)
            self.assertEqual(lineage["status"], "indexed")
            node = lineage["reservations"][0]["lineage"][1]
            self.assertEqual(node["metadata"], {"task_id": spec.task_id, "task_revision": claim.task_revision,
                "attempt_id": intent.attempt_id, "claim_id": claim.claim_id, "packet_digest": packet.packet_digest()})
            self.assertEqual(store.get(spec.task_id).status.value, "CREATED")
            self.assertEqual(store.get_attempt(intent.attempt_id).status, AttemptStatus.INTENDED)
            self.assertEqual(repeated_node.node_id, node["node_id"])

    def test_projection_failure_leaves_visible_gap_and_rebuild_is_read_only_to_dispatch(self) -> None:
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "workspace"
            root.mkdir()
            store = EventStore(Path(tmp) / "diamond.sqlite3")
            with patch.object(store, "index_dispatch_claim", side_effect=StorageError("temporary projection failure")):
                spec, packet, claim, intent = self._reserved(store, root)
            self.assertEqual(store.task_lineage(spec.task_id)["status"], "missing")
            task_revision = store.get(spec.task_id).revision
            attempt = store.get_attempt(intent.attempt_id)
            rebuilt = store.task_lineage(spec.task_id, rebuild=True)
            self.assertEqual(rebuilt["status"], "indexed")
            self.assertEqual(store.get(spec.task_id).revision, task_revision)
            self.assertEqual(store.get_attempt(intent.attempt_id), attempt)
            self.assertEqual(rebuilt["reservations"][0]["packet_digest"], packet.packet_digest())


if __name__ == "__main__":
    unittest.main()
