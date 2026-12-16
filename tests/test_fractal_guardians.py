"""Fractal Guardians acceptance tests — monotonic privilege narrowing."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from diamond.guardians import GuardianScope, InMemoryFractalGuardian
from diamond.errors import CommandConflictError, ExecutionGuardError, StorageError
from diamond.guardians_store import GuardiansStoreMixin
from diamond.schema import SCHEMA_VERSION
from diamond.store import EventStore
from diamond.validation import canonical_json, utc_now


class TestFractalGuardiansPrivilegeNarrowing(unittest.TestCase):
    def test_revocation_is_checked_by_retained_handles_across_live_stores(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            database = Path(tmp) / "guardians.sqlite3"
            store_a = EventStore(database)
            root = GuardianScope("root", None, 0, ("workspace/",), "loopback", "readonly",
                                 ("read",), 1024, 60.0, "root-token")
            branch = GuardianScope("branch", "root", 1, ("workspace/branch/",), "denied",
                                   "readonly", ("read",), 512, 30.0, "branch-token")
            leaf = GuardianScope("leaf", "branch", 2, ("workspace/branch/leaf/",), "denied",
                                 "readonly", ("read",), 256, 15.0, "leaf-token")
            sibling = GuardianScope("sibling", "root", 1, ("workspace/sibling/",), "denied",
                                    "readonly", ("read",), 512, 30.0, "sibling-token")
            store_a.create_guardian(None, root, "guardian-cross-store-root")
            store_a.delegate_child("root", branch, "guardian-cross-store-branch")
            retained_leaf = store_a.delegate_child("branch", leaf, "guardian-cross-store-leaf")
            retained_sibling = store_a.delegate_child("root", sibling, "guardian-cross-store-sibling")
            self.assertTrue(retained_leaf.authorize_tool("read"))
            store_b = EventStore(database)

            store_b.cascade_revocation("branch", "revoked by peer store", "guardian-cross-store-revoke")

            self.assertFalse(retained_leaf.authorize_tool("read"))
            self.assertTrue(retained_sibling.authorize_tool("read"))

    def test_legacy_guardian_commands_replay_without_reactivation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            database = Path(tmp) / "legacy-guardians.sqlite3"
            store = EventStore(database)
            root = GuardianScope("legacy-root", None, 0, ("workspace/",), "loopback", "readonly",
                                 ("read",), 1024, 60.0, "legacy-root-token")
            child = GuardianScope("legacy-child", "legacy-root", 1, ("workspace/child/",), "denied",
                                  "readonly", ("read",), 512, 30.0, "legacy-child-token")
            root_data = store._scope_data(root)
            child_data = store._scope_data(child)
            timestamp = utc_now()
            with store._connection(write=True) as connection:
                store._ensure_table(connection)
                for scope, parent_id, command, operation, request in (
                    (root, None, "e" * 32, "create_guardian", {"operation": "create_guardian", "scope": root_data}),
                    (child, "legacy-root", "f" * 32, "delegate_child",
                     {"operation": "delegate_child", "parent": "legacy-root", "scope": child_data}),
                ):
                    connection.execute(
                        "INSERT INTO fractal_guardians VALUES (?,?,?,?,?,?,?,?,?)",
                        (scope.guardian_id, parent_id, canonical_json(store._scope_data(scope)), "REVOKED",
                         timestamp, timestamp, "legacy revocation", command, canonical_json(request)),
                    )

            reopened = EventStore(database)
            self.assertFalse(reopened.create_guardian(None, root, "e" * 32).authorize_tool("read"))
            self.assertFalse(reopened.delegate_child("legacy-root", child, "f" * 32).authorize_tool("read"))
            self.assertFalse(reopened.create_guardian(None, root, "e" * 32).authorize_tool("read"))
            with self.assertRaises(CommandConflictError):
                reopened.delegate_child("different-parent",
                    GuardianScope("legacy-child", "different-parent", 1, ("workspace/child/",), "denied",
                                  "readonly", ("read",), 512, 30.0, "legacy-child-token"), "f" * 32)
            with reopened._connection(write=False) as connection:
                rows = connection.execute("SELECT guardian_id,status FROM fractal_guardians ORDER BY guardian_id").fetchall()
                self.assertEqual([(row["guardian_id"], row["status"]) for row in rows],
                                 [("legacy-child", "REVOKED"), ("legacy-root", "REVOKED")])
                command_count = connection.execute(
                    "SELECT COUNT(*) FROM agent_runtime_commands WHERE command_id IN (?,?)",
                    ("e" * 32, "f" * 32),
                ).fetchone()[0]
                self.assertEqual(command_count, 2)
            changed = GuardianScope("legacy-root", None, 0, ("workspace/changed/",), "loopback", "readonly",
                                    ("read",), 1024, 60.0, "legacy-root-token")
            with self.assertRaises(CommandConflictError):
                reopened.create_guardian(None, changed, "e" * 32)

    def test_delegate_and_recursive_revoke_are_serialized_by_store(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            database = Path(tmp) / "guardians-race.sqlite3"
            store = EventStore(database)
            root = GuardianScope("race-root", None, 0, ("workspace/",), "loopback", "readonly",
                                 ("read",), 1024, 60.0, "race-root-token")
            store.create_guardian(None, root, "guardian-race-root")
            child = GuardianScope("race-child", "race-root", 1, ("workspace/child/",), "denied",
                                  "readonly", ("read",), 512, 30.0, "race-child-token")
            store.delegate_child("race-root", child, "guardian-race-child")
            store.cascade_revocation("race-root", "first commit wins", "guardian-race-revoke")
            later = GuardianScope("race-later", "race-root", 1, ("workspace/later/",), "denied",
                                  "readonly", ("read",), 512, 30.0, "race-later-token")
            with self.assertRaises(ExecutionGuardError):
                store.delegate_child("race-root", later, "guardian-race-later")
            reopened = EventStore(database)
            self.assertFalse(reopened.get_guardian("race-child").authorize_tool("read"))
            with reopened._connection(write=False) as connection:
                self.assertIsNone(connection.execute(
                    "SELECT 1 FROM fractal_guardians WHERE guardian_id='race-later'").fetchone())

    def test_guardian_extension_survives_explicit_migration_and_unknown_layout_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            database = Path(tmp) / "migration.sqlite3"
            store = EventStore(database)
            scope = GuardianScope("migration-root", None, 0, ("workspace/",), "denied", "readonly",
                                  ("read",), 1024, 60.0, "migration-token")
            store.create_guardian(None, scope, "guardian-migration-root")
            store.cascade_revocation("migration-root", "retain revocation", "guardian-migration-revoke")
            self.assertEqual(store.migrate(), SCHEMA_VERSION)
            reopened = EventStore(database)
            self.assertFalse(reopened.get_guardian("migration-root").authorize_tool("read"))

            malformed_database = Path(tmp) / "unknown-extension.sqlite3"
            malformed = EventStore(malformed_database)
            with malformed._connection(write=True) as connection:
                connection.execute("CREATE TABLE fractal_guardians (guardian_id TEXT PRIMARY KEY)")
            with self.assertRaisesRegex(StorageError, "unrecognized table layout"):
                malformed.migrate()

    def test_tampered_scalar_scope_fails_as_storage_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            database = Path(tmp) / "tampered-guardian.sqlite3"
            store = EventStore(database)
            scope = GuardianScope("tampered-root", None, 0, ("workspace/",), "denied", "readonly",
                                  ("read",), 1024, 60.0, "tampered-token")
            store.create_guardian(None, scope, "guardian-tampered-root")
            data = store._scope_data(scope)
            data["depth"] = "zero"
            with store._connection(write=True) as connection:
                connection.execute("UPDATE fractal_guardians SET scope_json=? WHERE guardian_id=?",
                                   (canonical_json(data), "tampered-root"))
            with self.assertRaisesRegex(StorageError, "persisted guardian scope"):
                EventStore(database).get_guardian("tampered-root")

    def test_guardian_tree_rehydrates_and_recursive_revocation_survives_reopen(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            database = Path(tmp) / "guardians.sqlite3"
            store = EventStore(database)
            parent_scope = GuardianScope("parent", None, 0, ("workspace/project/",), "loopback",
                "readonly", ("read",), 1024, 60.0, "parent-token")
            parent = store.create_guardian(None, parent_scope, "guardian-root-create")
            self.assertEqual(parent.scope, store.create_guardian(None, parent_scope, "guardian-root-create").scope)
            child_scope = GuardianScope("child", "parent", 1, ("workspace/project/src/",), "denied",
                "readonly", ("read",), 512, 30.0, "child-token")
            store.delegate_child("parent", child_scope, "guardian-child-create")
            grandchild_scope = GuardianScope("grandchild", "child", 2, ("workspace/project/src/lib/",), "denied",
                "readonly", ("read",), 256, 15.0, "grandchild-token")
            store.delegate_child("child", grandchild_scope, "guardian-grandchild-create")

            reopened = EventStore(database)
            parent_after_restart = reopened.get_guardian("parent")
            child_after_restart = reopened.get_guardian("child")
            grandchild_after_restart = reopened.get_guardian("grandchild")
            self.assertTrue(parent_after_restart.authorize_tool("read"))
            self.assertTrue(child_after_restart.authorize_tool("read"))
            self.assertTrue(grandchild_after_restart.authorize_tool("read"))

            report = reopened.cascade_revocation("parent", "persisted security violation", "guardian-revoke-root")
            self.assertEqual(report.revoked_count, 3)
            final_store = EventStore(database)
            for guardian_id in ("parent", "child", "grandchild"):
                self.assertFalse(final_store.get_guardian(guardian_id).authorize_tool("read"))
            with final_store._connection(write=False) as connection:
                statuses = {row["guardian_id"]: row["status"]
                            for row in connection.execute("SELECT guardian_id,status FROM fractal_guardians")}
            self.assertEqual(statuses, {"parent": "REVOKED", "child": "REVOKED", "grandchild": "REVOKED"})

    def test_path_component_substring_does_not_escape_parent_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = EventStore(Path(tmp) / "test.sqlite3")
            parent = GuardianScope(
                guardian_id="parent", parent_guardian_id=None, depth=0,
                owned_paths=("workspace/project/",), network_access="denied",
                execution_policy="readonly", allowed_tools=("read",),
                max_memory_bytes=1024, timeout_seconds=10.0, token_hmac="parent-token",
            )
            store.create_guardian(None, parent, command_id="a" * 32)
            child = GuardianScope(
                guardian_id="child", parent_guardian_id="parent", depth=1,
                owned_paths=("tmp/workspace/project/escape/",), network_access="denied",
                execution_policy="readonly", allowed_tools=("read",),
                max_memory_bytes=512, timeout_seconds=5.0, token_hmac="child-token",
            )

            with self.assertRaisesRegex(ValueError, "path outside parent bounds"):
                store.delegate_child("parent", child, command_id="b" * 32)

    def test_path_traversal_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = EventStore(Path(tmp) / "test.sqlite3")
            parent = GuardianScope(
                guardian_id="parent", parent_guardian_id=None, depth=0,
                owned_paths=("workspace/project/",), network_access="denied",
                execution_policy="readonly", allowed_tools=("read",),
                max_memory_bytes=1024, timeout_seconds=10.0, token_hmac="parent-token",
            )
            store.create_guardian(None, parent, command_id="a" * 32)
            child = GuardianScope(
                guardian_id="child", parent_guardian_id="parent", depth=1,
                owned_paths=("workspace/project/../../outside",), network_access="denied",
                execution_policy="readonly", allowed_tools=("read",),
                max_memory_bytes=512, timeout_seconds=5.0, token_hmac="child-token",
            )

            with self.assertRaisesRegex(ValueError, "path outside parent bounds"):
                store.delegate_child("parent", child, command_id="b" * 32)

    def test_malformed_child_paths_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = EventStore(Path(tmp) / "test.sqlite3")
            parent = GuardianScope(
                guardian_id="parent", parent_guardian_id=None, depth=0,
                owned_paths=("workspace/project/",), network_access="denied",
                execution_policy="readonly", allowed_tools=("read",),
                max_memory_bytes=1024, timeout_seconds=10.0, token_hmac="parent-token",
            )
            store.create_guardian(None, parent, command_id="a" * 32)
            for index, path in enumerate(("", "workspace/project\\escape", "workspace/project/\x00escape")):
                with self.subTest(path=path):
                    child = GuardianScope(
                        guardian_id=f"child-{index}", parent_guardian_id="parent", depth=1,
                        owned_paths=(path,), network_access="denied",
                        execution_policy="readonly", allowed_tools=("read",),
                        max_memory_bytes=512, timeout_seconds=5.0, token_hmac=f"child-{index}-token",
                    )
                    with self.assertRaisesRegex(ValueError, "path outside parent bounds"):
                        store.delegate_child("parent", child, command_id=("b" if index == 0 else "c" if index == 1 else "d") * 32)

    def test_relative_parent_does_not_authorize_absolute_child(self) -> None:
        parent = GuardianScope(
            guardian_id="parent", parent_guardian_id=None, depth=0,
            owned_paths=("workspace/project/",), network_access="denied",
            execution_policy="readonly", allowed_tools=("read",),
            max_memory_bytes=1024, timeout_seconds=10.0, token_hmac="parent-token",
        )
        child = GuardianScope(
            guardian_id="child", parent_guardian_id="parent", depth=1,
            owned_paths=("/workspace/project/subdir/",), network_access="denied",
            execution_policy="readonly", allowed_tools=("read",),
            max_memory_bytes=512, timeout_seconds=5.0, token_hmac="child-token",
        )

        with self.assertRaisesRegex(ValueError, "path outside parent bounds"):
            InMemoryFractalGuardian(parent).delegate_child(child)

    def test_invalid_parent_path_scope_fails_closed(self) -> None:
        parent = GuardianScope(
            guardian_id="parent", parent_guardian_id=None, depth=0,
            owned_paths=("workspace\\project",), network_access="denied",
            execution_policy="readonly", allowed_tools=("read",),
            max_memory_bytes=1024, timeout_seconds=10.0, token_hmac="parent-token",
        )
        child = GuardianScope(
            guardian_id="child", parent_guardian_id="parent", depth=1,
            owned_paths=("workspace/project/subdir/",), network_access="denied",
            execution_policy="readonly", allowed_tools=("read",),
            max_memory_bytes=512, timeout_seconds=5.0, token_hmac="child-token",
        )

        with self.assertRaisesRegex(ValueError, "invalid parent path scope"):
            InMemoryFractalGuardian(parent).delegate_child(child)

    def test_sibling_prefix_is_not_a_child_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = EventStore(Path(tmp) / "test.sqlite3")
            parent = GuardianScope(
                guardian_id="parent", parent_guardian_id=None, depth=0,
                owned_paths=("workspace/project/",), network_access="denied",
                execution_policy="readonly", allowed_tools=("read",),
                max_memory_bytes=1024, timeout_seconds=10.0, token_hmac="parent-token",
            )
            store.create_guardian(None, parent, command_id="a" * 32)
            child = GuardianScope(
                guardian_id="child", parent_guardian_id="parent", depth=1,
                owned_paths=("workspace/project2/",), network_access="denied",
                execution_policy="readonly", allowed_tools=("read",),
                max_memory_bytes=512, timeout_seconds=5.0, token_hmac="child-token",
            )

            with self.assertRaisesRegex(ValueError, "path outside parent bounds"):
                store.delegate_child("parent", child, command_id="b" * 32)

    def test_normalized_relative_child_path_is_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = EventStore(Path(tmp) / "test.sqlite3")
            parent = GuardianScope(
                guardian_id="parent", parent_guardian_id=None, depth=0,
                owned_paths=("workspace/project/",), network_access="full",
                execution_policy="writable", allowed_tools=("read", "write"),
                max_memory_bytes=1024, timeout_seconds=10.0, token_hmac="parent-token",
            )
            store.create_guardian(None, parent, command_id="a" * 32)
            child = GuardianScope(
                guardian_id="child", parent_guardian_id="parent", depth=1,
                owned_paths=("workspace/./project/subdir/",), network_access="denied",
                execution_policy="readonly", allowed_tools=("read",),
                max_memory_bytes=512, timeout_seconds=5.0, token_hmac="child-token",
            )

            delegated = store.delegate_child("parent", child, command_id="b" * 32)

            self.assertEqual(child, delegated.scope)

    def test_unknown_network_or_execution_scope_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = EventStore(Path(tmp) / "test.sqlite3")
            parent = GuardianScope(
                guardian_id="parent", parent_guardian_id=None, depth=0,
                owned_paths=("workspace/",), network_access="full",
                execution_policy="writable", allowed_tools=("read",),
                max_memory_bytes=1024, timeout_seconds=10.0, token_hmac="parent-token",
            )
            store.create_guardian(None, parent, command_id="a" * 32)
            for field, value, message in (
                ("network_access", "unknown", "unknown network access scope"),
                ("execution_policy", "unknown", "unknown execution policy scope"),
            ):
                with self.subTest(field=field):
                    scope = {
                        "guardian_id": f"child-{field}",
                        "parent_guardian_id": "parent",
                        "depth": 1,
                        "owned_paths": ("workspace/project/",),
                        "network_access": "denied",
                        "execution_policy": "readonly",
                        "allowed_tools": ("read",),
                        "max_memory_bytes": 512,
                        "timeout_seconds": 5.0,
                        "token_hmac": f"child-{field}-token",
                    }
                    scope[field] = value
                    child = GuardianScope(**scope)
                    with self.assertRaisesRegex(ValueError, message):
                        store.delegate_child("parent", child, command_id=("b" if field == "network_access" else "c") * 32)

    def test_unknown_parent_scope_fails_closed(self) -> None:
        parent = GuardianScope(
            guardian_id="parent", parent_guardian_id=None, depth=0,
            owned_paths=("workspace/",), network_access="unknown",
            execution_policy="readonly", allowed_tools=("read",),
            max_memory_bytes=1024, timeout_seconds=10.0, token_hmac="parent-token",
        )
        child = GuardianScope(
            guardian_id="child", parent_guardian_id="parent", depth=1,
            owned_paths=("workspace/project/",), network_access="denied",
            execution_policy="readonly", allowed_tools=("read",),
            max_memory_bytes=512, timeout_seconds=5.0, token_hmac="child-token",
        )

        with self.assertRaisesRegex(ValueError, "unknown network access scope"):
            InMemoryFractalGuardian(parent).delegate_child(child)

    def test_monotonic_narrowing_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "test.sqlite3"
            store = EventStore(db)

            parent_scope = GuardianScope(
                guardian_id="parent-1",
                parent_guardian_id=None,
                depth=0,
                owned_paths=("workspace/",),
                network_access="full",
                execution_policy="writable",
                allowed_tools=("read", "write", "bash"),
                max_memory_bytes=1024 * 1024 * 512,
                timeout_seconds=600.0,
                token_hmac="token-parent",
            )

            parent = store.create_guardian(None, parent_scope, command_id="a" * 32)
            self.assertTrue(parent.authorize_tool("read"))
            self.assertTrue(parent.authorize_tool("bash"))

            child_scope = GuardianScope(
                guardian_id="child-1",
                parent_guardian_id="parent-1",
                depth=1,
                owned_paths=("workspace/project/",),
                network_access="loopback",
                execution_policy="readonly",
                allowed_tools=("read",),
                max_memory_bytes=1024 * 1024 * 256,
                timeout_seconds=300.0,
                token_hmac="token-child",
            )

            child = store.delegate_child("parent-1", child_scope, command_id="b" * 32)
            self.assertTrue(child.authorize_tool("read"))
            self.assertFalse(child.authorize_tool("bash"))
            self.assertFalse(child.authorize_tool("write"))

    def test_privilege_expansion_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "test.sqlite3"
            store = EventStore(db)

            parent_scope = GuardianScope(
                guardian_id="parent-1",
                parent_guardian_id=None,
                depth=0,
                owned_paths=("workspace/",),
                network_access="loopback",
                execution_policy="readonly",
                allowed_tools=("read",),
                max_memory_bytes=256 * 1024 * 1024,
                timeout_seconds=300.0,
                token_hmac="token-parent",
            )

            store.create_guardian(None, parent_scope, command_id="a" * 32)

            bad_scope = GuardianScope(
                guardian_id="bad-child",
                parent_guardian_id="parent-1",
                depth=1,
                owned_paths=("other/path/",),
                network_access="full",
                execution_policy="writable",
                allowed_tools=("read", "bash", "dangerous"),
                max_memory_bytes=1024 * 1024 * 512,
                timeout_seconds=600.0,
                token_hmac="token-bad",
            )

            with self.assertRaises(ValueError):
                store.delegate_child("parent-1", bad_scope, command_id="b" * 32)

    def test_local_quarantine_preserves_sibling_trees(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "test.sqlite3"
            store = EventStore(db)

            parent_scope = GuardianScope(
                guardian_id="parent-1",
                parent_guardian_id=None,
                depth=0,
                owned_paths=("workspace/",),
                network_access="full",
                execution_policy="writable",
                allowed_tools=("read", "write"),
                max_memory_bytes=512 * 1024 * 1024,
                timeout_seconds=600.0,
                token_hmac="token-parent",
            )

            store.create_guardian(None, parent_scope, command_id="a" * 32)

            sibling_a = GuardianScope(
                guardian_id="sibling-a",
                parent_guardian_id="parent-1",
                depth=1,
                owned_paths=("workspace/a/",),
                network_access="loopback",
                execution_policy="readonly",
                allowed_tools=("read",),
                max_memory_bytes=256 * 1024 * 1024,
                timeout_seconds=300.0,
                token_hmac="token-a",
            )

            sibling_b = GuardianScope(
                guardian_id="sibling-b",
                parent_guardian_id="parent-1",
                depth=1,
                owned_paths=("workspace/b/",),
                network_access="loopback",
                execution_policy="readonly",
                allowed_tools=("read",),
                max_memory_bytes=256 * 1024 * 1024,
                timeout_seconds=300.0,
                token_hmac="token-b",
            )

            sa = store.delegate_child("parent-1", sibling_a, command_id="b" * 32)
            sb = store.delegate_child("parent-1", sibling_b, command_id="c" * 32)

            report = store.cascade_revocation("sibling-a", "violation", command_id="d" * 32)

            self.assertFalse(sa.authorize_tool("read"))
            self.assertTrue(sb.authorize_tool("read"))
            self.assertEqual(report.revoked_count, 1)
            self.assertEqual(len(report.failed_cleanups), 0)


if __name__ == "__main__":
    unittest.main()
