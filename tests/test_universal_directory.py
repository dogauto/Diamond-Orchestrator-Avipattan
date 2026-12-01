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


if __name__ == "__main__":
    unittest.main()
