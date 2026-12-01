"""Fractal Guardians acceptance tests — monotonic privilege narrowing."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from diamond.guardians import GuardianScope
from diamond.guardians_store import GuardiansStoreMixin
from diamond.store import EventStore


class TestFractalGuardiansPrivilegeNarrowing(unittest.TestCase):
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
