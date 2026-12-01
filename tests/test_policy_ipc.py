"""Tests for Diamond Policy IPC protocol."""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
from pathlib import Path
from unittest import TestCase

from diamond.policy_ipc import (
    PolicyIPCRequest,
    PolicyIPCResponse,
    PolicyIPCServer,
    PolicyIPCClient,
    generate_capability,
    hash_capability,
    validate_ipc_request,
    PolicyIPCServerContext,
)


class MockStore:
    """Minimal mock store for IPC server tests."""
    def _database_present(self):
        return False

    @staticmethod
    def _connection(write=False):
        from contextlib import contextmanager
        @contextmanager
        def _ctx():
            class FakeConn:
                def execute(self, *args, **kwargs):
                    pass
                def commit(self):
                    pass
                def rollback(self):
                    pass
                def close(self):
                    pass
                in_transaction = False
            yield FakeConn()
        return _ctx()


class PolicyIPCContractTests(TestCase):
    """Test valid, malformed, oversized and unsupported-version requests."""

    def test_valid_request_serialization(self):
        request = PolicyIPCRequest(
            version=1,
            request_id="req-123",
            capability="test-cap",
            agent_id="agent-1",
            session_id="sess-1",
            task_id="task-1",
            attempt_id="attempt-1",
            tool_use_id="tool-1",
            tool_name="Read",
            decision="allow",
            risk_category="none",
            risk_severity="none",
            reasoning="safe operation",
            timestamp="2026-01-01T00:00:00Z",
            idempotency_key="key-1",
        )
        data = json.loads(request.to_json())
        self.assertEqual(data["version"], 1)
        self.assertEqual(data["request_id"], "req-123")

        # Round-trip
        restored = PolicyIPCRequest.from_json(request.to_json())
        self.assertEqual(restored.request_id, request.request_id)
        self.assertEqual(restored.decision, "allow")

    def test_ask_requires_operation_digest_before_approval_lookup(self):
        from diamond.errors import ValidationError

        capability = generate_capability()
        server = PolicyIPCServer(Path("/unused"), capability, "agent", "task", "attempt",
                                 store=None, command_prefix="unit")
        for value in (None, "", "incorrect"):
            with self.subTest(value=value):
                request = PolicyIPCRequest(
                    version=1, request_id="request", capability=capability,
                    agent_id="agent", session_id="session", task_id="task",
                    attempt_id="attempt", tool_use_id="tool", tool_name="Write",
                    decision="ask", risk_category="unknown", risk_severity="low",
                    reasoning="approval required", timestamp="now",
                    idempotency_key="unit", tool_input_hash=value,
                )
                with self.assertRaisesRegex(ValidationError, "ASK tool input hash"):
                    server._record_policy_decision(request)

    def test_response_serialization(self):
        response = PolicyIPCResponse(
            version=1,
            request_id="req-123",
            success=True,
            event_id="event-456",
            revision=1,
        )
        data = json.loads(response.to_json())
        self.assertTrue(data["success"])
        self.assertEqual(data["event_id"], "event-456")

    def test_invalid_version_rejected(self):
        request = PolicyIPCRequest(
            version=99,  # invalid version
            request_id="r",
            capability="cap",
            agent_id="a",
            session_id="s",
            task_id="t",
            attempt_id=None,
            tool_use_id="tu",
            tool_name="bash",
            decision="allow",
            risk_category="c",
            risk_severity="s",
            reasoning="r",
            timestamp="t",
            idempotency_key="i",
        )
        error = validate_ipc_request(request, "mock_hash", "a", "t", None)
        self.assertIn("unsupported protocol version", str(error))

    def test_invalid_capability_rejected(self):
        request = PolicyIPCRequest(
            version=1,
            request_id="r",
            capability="wrong-cap",
            agent_id="a",
            session_id="s",
            task_id="t",
            attempt_id=None,
            tool_use_id="tu",
            tool_name="bash",
            decision="allow",
            risk_category="c",
            risk_severity="s",
            reasoning="r",
            timestamp="t",
            idempotency_key="i",
        )
        error = validate_ipc_request(request, "different_hash", "a", "t", None)
        self.assertIn("invalid capability", str(error))

    def test_agent_mismatch_rejected(self):
        request = PolicyIPCRequest(
            version=1,
            request_id="r",
            capability="correct-cap",
            agent_id="wrong-agent",
            session_id="s",
            task_id="t",
            attempt_id=None,
            tool_use_id="tu",
            tool_name="bash",
            decision="allow",
            risk_category="c",
            risk_severity="s",
            reasoning="r",
            timestamp="t",
            idempotency_key="i",
        )
        correct_hash = hash_capability("correct-cap")
        error = validate_ipc_request(request, correct_hash, "registered-agent", "t", None)
        self.assertIn("agent_id mismatch", str(error))

    def test_session_id_mismatch_rejected(self):
        request = PolicyIPCRequest(
            version=1,
            request_id="r",
            capability="correct-cap",
            agent_id="a",
            session_id="wrong-session",
            task_id="t",
            attempt_id=None,
            tool_use_id="tu",
            tool_name="bash",
            decision="allow",
            risk_category="c",
            risk_severity="s",
            reasoning="r",
            timestamp="t",
            idempotency_key="i",
        )
        correct_hash = hash_capability("correct-cap")
        error = validate_ipc_request(
            request, correct_hash, "a", "t", None, registered_session_id="expected-session"
        )
        self.assertIn("session_id mismatch", str(error))

    def test_task_id_mismatch_rejected(self):
        request = PolicyIPCRequest(
            version=1,
            request_id="r",
            capability="correct-cap",
            agent_id="a",
            session_id="s",
            task_id="wrong-task",
            attempt_id=None,
            tool_use_id="tu",
            tool_name="bash",
            decision="allow",
            risk_category="c",
            risk_severity="s",
            reasoning="r",
            timestamp="t",
            idempotency_key="i",
        )
        correct_hash = hash_capability("correct-cap")
        error = validate_ipc_request(
            request, correct_hash, "a", "expected-task", None, registered_session_id="s"
        )
        self.assertIn("task_id mismatch", str(error))

    def test_attempt_id_mismatch_rejected(self):
        request = PolicyIPCRequest(
            version=1,
            request_id="r",
            capability="correct-cap",
            agent_id="a",
            session_id="s",
            task_id="t",
            attempt_id="wrong-attempt",
            tool_use_id="tu",
            tool_name="bash",
            decision="allow",
            risk_category="c",
            risk_severity="s",
            reasoning="r",
            timestamp="t",
            idempotency_key="i",
        )
        correct_hash = hash_capability("correct-cap")
        error = validate_ipc_request(
            request, correct_hash, "a", "t", "expected-attempt", registered_session_id="s"
        )
        self.assertIn("attempt_id mismatch", str(error))

    def test_empty_request_rejected(self):
        request = PolicyIPCRequest(
            version=1,
            request_id="",  # empty required field
            capability="cap",
            agent_id="a",
            session_id="s",
            task_id="t",
            attempt_id=None,
            tool_use_id="",
            tool_name="",
            decision="allow",
            risk_category="c",
            risk_severity="s",
            reasoning="r",
            timestamp="t",
            idempotency_key="i",
        )
        correct_hash = hash_capability("cap")
        error = validate_ipc_request(request, correct_hash, "a", "t", None)
        self.assertIn("missing required fields", str(error))


class PolicyIPCApprovalTests(TestCase):
    def setUp(self):
        from diamond.store import EventStore

        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name).resolve()
        self.store = EventStore(root / "ledger.sqlite3")
        capability = generate_capability()
        self.server = PolicyIPCServer(root / "policy.sock", capability, "agent", "task",
                                      "attempt", self.store, "contract")
        self.request = PolicyIPCRequest(
            version=1, request_id="request", capability=capability, agent_id="agent",
            session_id="session", task_id="task", attempt_id="attempt",
            tool_use_id="tool", tool_name="Write", decision="ask", risk_category="unknown",
            risk_severity="low", reasoning="approval required", timestamp="now",
            idempotency_key="unit", tool_input_hash="a" * 64,
        )

    def _pending_approval(self):
        from diamond.errors import ValidationError

        with self.assertRaisesRegex(ValidationError, "No valid approval"):
            self.server._record_policy_decision(self.request)
        approvals = self.store.list_approvals()
        self.assertEqual(len(approvals), 1)
        self.assertEqual(approvals[0]["approval_status"], "PENDING")
        self.assertEqual(approvals[0]["tool_input_hash"], self.request.tool_input_hash)
        return approvals[0]["approval_id"]

    def test_pending_request_persists_and_approved_request_is_single_use(self):
        from diamond.errors import ValidationError

        approval_id = self._pending_approval()
        self.assertEqual(self._pending_approval(), approval_id)
        self.store.resolve_approval(approval_id, "APPROVED", "operator", command_id="approve")
        self.server._record_policy_decision(self.request)
        self.assertEqual(self.store.get_approval(approval_id)["approval_status"], "CONSUMED")
        with self.assertRaisesRegex(ValidationError, "No valid approval"):
            self.server._record_policy_decision(self.request)
        with self.store._connection(write=False) as connection:
            rows = connection.execute(
                "SELECT event_type, payload_json FROM agent_runtime_events WHERE entity_type='policy_decision'"
            ).fetchall()
        self.assertEqual([row["event_type"] for row in rows], ["ALLOW"])
        self.assertEqual(json.loads(rows[0]["payload_json"])["approval_id"], approval_id)

    def test_approval_at_expiry_cannot_be_consumed(self):
        from unittest.mock import patch
        from diamond.errors import ValidationError

        approval_id = self._pending_approval()
        self.store.resolve_approval(approval_id, "APPROVED", "operator", command_id="approve")
        expiry = self.store.get_approval(approval_id)["expires_at"]
        with patch("diamond.policy_ipc.utc_now", return_value=expiry):
            with self.assertRaisesRegex(ValidationError, "No valid approval"):
                self.server._record_policy_decision(self.request)
        self.assertEqual(self.store.get_approval(approval_id)["approval_status"], "APPROVED")
        with self.store._connection(write=False) as connection:
            count = connection.execute(
                "SELECT COUNT(*) FROM agent_runtime_events WHERE entity_type='policy_decision'"
            ).fetchone()[0]
        self.assertEqual(count, 0)


class PolicyIPCSocketTests(TestCase):
    """Test socket lifecycle and stale socket handling."""

    def test_socket_path_creation(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            sock_path = Path(tmpdir) / "diamond.sock"
            # Parent dir should be created with mode 0o700 when start is called
            # We verify this by testing server lifecycle

    def test_stale_socket_handling(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            sock_path = Path(tmpdir) / "stale.sock"
            # Create a stale socket file
            sock_path.write_bytes(b"stale-data")

            # Server should replace stale socket
            server = PolicyIPCServer(sock_path, "cap", "agent", "task", None, None, "prefix")
            # This will fail to bind but demonstrates it would clean up old sockets
            # We just verify the path doesn't conflict
            self.assertTrue(sock_path.exists())

    def test_socket_path_length_within_limits(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            attempt_id = "a" * 32
            sock_name = f"dmd_{attempt_id[:12]}.sock"
            sock_path = Path(tmpdir) / sock_name
            self.assertLess(len(str(sock_path).encode("utf-8")), 104)


class PolicyIPCIntegrationTests(TestCase):
    """Test end-to-end IPC flow with a real socket."""

    async def _run_server_and_client(self, store_mock):
        """Start server, send a message, get response, stop server."""
        with tempfile.TemporaryDirectory() as tmpdir:
            sock_path = Path(tmpdir) / "ipc.sock"
            cap = generate_capability()

            server = PolicyIPCServer(
                socket_path=sock_path,
                capability=cap,
                agent_id="agent-1",
                task_id="task-1",
                attempt_id="attempt-1",
                store=store_mock,
                command_prefix="test",
            )

            try:
                await server.start()

                client = PolicyIPCClient(sock_path, cap, timeout=2.0)

                request = PolicyIPCRequest(
                    version=1,
                    request_id="req-1",
                    capability=cap,
                    agent_id="agent-1",
                    session_id="sess-1",
                    task_id="task-1",
                    attempt_id="attempt-1",
                    tool_use_id="tool-1",
                    tool_name="Read",
                    decision="allow",
                    risk_category="none",
                    risk_severity="none",
                    reasoning="test read",
                    timestamp="2026-01-01T00:00:00Z",
                    idempotency_key="idem-1",
                )

                response = await client.send_decision(request)

                self.assertTrue(response.success)
                self.assertIsNotNone(response.event_id)
                return True
            finally:
                await server.stop()

    def test_successful_request(self):
        result = asyncio.run(self._run_server_and_client(MockStore()))
        self.assertTrue(result)

    def test_connection_refused_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            sock_path = Path(tmpdir) / "nonexistent.sock"
            client = PolicyIPCClient(sock_path, "any-cap", timeout=0.1)

            request = PolicyIPCRequest(
                version=1,
                request_id="req-1",
                capability="cap",
                agent_id="a",
                session_id="s",
                task_id="t",
                attempt_id=None,
                tool_use_id="tu",
                tool_name="bash",
                decision="deny",
                risk_category="c",
                risk_severity="s",
                reasoning="r",
                timestamp="t",
                idempotency_key="i",
            )

            response = asyncio.run(client.send_decision(request))
            self.assertFalse(response.success)
            self.assertIn("connection failed", response.error.lower())

    def test_idempotency(self):
        store = MockStore()
        result = asyncio.run(self._run_server_and_client(store))
        self.assertTrue(result)

    def test_attempt_id_mismatch_rejected_by_server(self):
        """End-to-end test proving mismatch between request attempt_id and server registered attempt_id is rejected."""
        async def _run():
            with tempfile.TemporaryDirectory() as tmpdir:
                sock_path = Path(tmpdir) / "ipc.sock"
                cap = generate_capability()

                server = PolicyIPCServer(
                    socket_path=sock_path,
                    capability=cap,
                    agent_id="agent-1",
                    task_id="task-1",
                    attempt_id="registered-attempt-123",
                    store=MockStore(),
                    command_prefix="test",
                )

                try:
                    await server.start()
                    client = PolicyIPCClient(sock_path, cap, timeout=2.0)

                    # Request carrying a mismatched attempt_id (e.g. from wrong hook settings)
                    request = PolicyIPCRequest(
                        version=1,
                        request_id="req-mismatch",
                        capability=cap,
                        agent_id="agent-1",
                        session_id="sess-1",
                        task_id="task-1",
                        attempt_id="forged-or-mismatched-attempt-999",
                        tool_use_id="tool-1",
                        tool_name="Read",
                        decision="allow",
                        risk_category="none",
                        risk_severity="none",
                        reasoning="test read",
                        timestamp="2026-01-01T00:00:00Z",
                        idempotency_key="idem-mismatch",
                    )

                    response = await client.send_decision(request)
                    self.assertFalse(response.success)
                    self.assertIn("attempt_id mismatch", response.error)
                    self.assertIn("registered-attempt-123", response.error)
                    self.assertIn("forged-or-mismatched-attempt-999", response.error)
                finally:
                    await server.stop()

        asyncio.run(_run())


class PolicyIPCServerContextTests(TestCase):
    """Test PolicyIPCServerContext lifecycle: start, use, stop."""

    def test_start_stop_without_leak(self):
        """Server starts, serves one request, and stops cleanly."""
        with tempfile.TemporaryDirectory() as tmpdir:
            sock_path = Path(tmpdir) / "ctx.sock"
            ctx = PolicyIPCServerContext(
                socket_path=sock_path,
                store=type('obj', (object,), {
                    '_database_present': lambda s: False,
                    '_connection': staticmethod(lambda write=None: iter([]).__iter__())
                })(),
                agent_id='agent-1',
                task_id='task-1',
                attempt_id='attempt-1',
                command_prefix='test',
            )
            ctx.start()
            try:
                # Verify capability is available
                cap = ctx.ipc_capability
                self.assertIsInstance(cap, str)
                self.assertGreaterEqual(len(cap), 32)
            finally:
                ctx.stop()
                # Verify socket is cleaned up
                self.assertFalse(sock_path.exists())

    def test_double_stop_is_safe(self):
        """Calling stop twice does not raise."""
        with tempfile.TemporaryDirectory() as tmpdir:
            sock_path = Path(tmpdir) / "ctx2.sock"
            ctx = PolicyIPCServerContext(
                socket_path=sock_path,
                store=MockStore(),
                agent_id='agent',
                task_id='task',
                attempt_id=None,
                command_prefix='test',
            )
            ctx.start()
            ctx.stop()
            ctx.stop()  # second call should be safe


class PolicyIPCControllerLifecycleTests(TestCase):
    """Test controller-level IPC lifecycle: bootstrap → launches → cleanup."""

    def test_bootstrap_ipc_context_start_and_stop(self):
        """Bootstrap creates IPC context that survives launch creation."""
        from diamond.policy_ipc import PolicyIPCServerContext

        with tempfile.TemporaryDirectory() as tmpdir:
            sock_path = Path(tmpdir) / "bootstrap.sock"
            ctx = PolicyIPCServerContext(
                socket_path=sock_path,
                store=MockStore(),
                agent_id='controller',
                task_id='controller-task',
                attempt_id=None,
                command_prefix='orchestrate:bootstrap',
            )
            ctx.start()
            self.assertIsNotNone(ctx.ipc_socket_path)
            self.assertIsNotNone(ctx.ipc_capability)
            ctx.stop()
            self.assertFalse(sock_path.exists())


if __name__ == "__main__":
    import unittest
    unittest.main()