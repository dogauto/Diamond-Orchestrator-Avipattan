"""Observable Claude CLI permission arguments for the direct provider path."""

import unittest

from diamond.adapters import PermissionMode, build_invocation
from diamond.domain import Provider


class DirectWorkflowPermissionTests(unittest.TestCase):
    def test_freellmapi_builder_mode_is_noninteractive_dont_ask(self):
        invocation = build_invocation(
            Provider.FREELLMAPI, "claude", "return JSON",
            permission_mode=PermissionMode.DEFAULT,
        )
        self.assertEqual(invocation.permission_mode, PermissionMode.DEFAULT)
        self.assertIn(("--permission-mode", "dontAsk"),
                      tuple(zip(invocation.argv, invocation.argv[1:])))
        self.assertNotIn("--dangerously-skip-permissions", invocation.argv)

    def test_freellmapi_planner_mode_is_plan(self):
        invocation = build_invocation(
            Provider.FREELLMAPI, "claude", "return JSON",
            permission_mode=PermissionMode.PLAN,
        )
        self.assertEqual(invocation.permission_mode, PermissionMode.PLAN)
        self.assertIn(("--permission-mode", "plan"),
                      tuple(zip(invocation.argv, invocation.argv[1:])))
        self.assertNotIn("--dangerously-skip-permissions", invocation.argv)

    def test_freellmapi_automatic_routing_is_not_replaced_with_a_pinned_model(self):
        invocation = build_invocation(
            Provider.FREELLMAPI, "claude", "return JSON",
            permission_mode=PermissionMode.DEFAULT,
        )
        self.assertIsNone(invocation.requested_model)
        self.assertNotIn("--model", invocation.argv)
        explicit_auto = build_invocation(
            Provider.FREELLMAPI, "claude", "return JSON",
            requested_model="auto", permission_mode=PermissionMode.DEFAULT,
        )
        self.assertIn(("--model", "auto"),
                      tuple(zip(explicit_auto.argv, explicit_auto.argv[1:])))


if __name__ == "__main__":
    unittest.main()
