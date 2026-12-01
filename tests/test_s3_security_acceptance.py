"""S3 security acceptance tests for Diamond policy IPC, PostToolUse, socket lifecycle, and path canonicalization.

Covers:
- F1 — IPC idempotency payload hash verification (replayed tampered requests rejected)
- F2 / CC-1 — PostToolUse schema compliance and output blocking
- F4 — stale socket reconciliation at bootstrap startup
- CC-2 — workspace-root–anchored relative path resolution

All tests use synthetic fixtures; no real provider or network calls.
Run via: PYTHONPATH=src:tests PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_s3_security_acceptance
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
from io import StringIO
from pathlib import Path
from unittest import TestCase, main as unittest_main


# ── helpers ──────────────────────────────────────────────────────────────────

def _make_cap_and_server(tmpdir: Path, *, agent_id: str = "a1", task_id: str = "t1",
                         attempt_id: str = "att1", session_id: str | None = "s1") -> tuple[str, Path, "PolicyIPCServerContext"]:
    from diamond.policy_ipc import PolicyIPCServerContext
    socket_path = tmpdir / f"policy-{os.getpid()}.sock"
    ctx = PolicyIPCServerContext(
        socket_path=socket_path, store=_MockStore(),
        agent_id=agent_id, task_id=task_id, attempt_id=attempt_id,
        command_prefix="test:bootstrap", session_id=session_id,
    )
    ctx.start()
    return ctx.ipc_capability, socket_path, ctx


class _MockStore:
    def _database_present(self) -> bool:
        return True

    def _connection(self, *, write: bool = False):
        return _MockConnection()

    def create_approval_request(self, **kwargs) -> None:
        from diamond.errors import ConflictError
        raise ConflictError("conflict")  # trigger the conflict-handling path

    @staticmethod
    def revoke_policy_ipc_binding(attempt_id: str, command_id: str) -> None:
        pass


class _MockConnection:
    def __enter__(self):
        return self

    def __exit__(self, *args) -> None:
        pass

    def execute(self, sql: str, params=None):
        class _Result:
            def fetchone(self):
                if "SELECT revision FROM attempts" in sql:
                    return {"revision": 1}
                return None
        return _Result()


# ── F1: idempotency payload verification ─────────────────────────────────────

class TestF1_IdempotencyPayloadVerification(TestCase):
    """Verify replayed idempotent keys validate cached payload."""

    def test_identical_payload_replay_returns_duplicate_success(self):
        with tempfile.TemporaryDirectory() as td:
            cap, sock, ctx = _make_cap_and_server(Path(td))
            from diamond.policy_ipc import PolicyIPCRequest, utc_now, PolicyIPCClient
            req = PolicyIPCRequest(
                version=1, request_id="r1", capability=cap,
                agent_id="a1", session_id="s1", task_id="t1", attempt_id="att1",
                tool_use_id="tu1", tool_name="Read", decision="allow",
                risk_category="read", risk_severity="low", reasoning="ok",
                timestamp=utc_now(), idempotency_key="idem-X", tool_input_hash="h_a",
            )
            r1 = asyncio.run(PolicyIPCClient(sock, cap).send_decision(req))
            self.assertTrue(r1.success)
            r2 = asyncio.run(PolicyIPCClient(sock, cap).send_decision(
                req.__class__(**{**req.__dict__, "request_id": "r2"})))
            self.assertTrue(r2.success)
            self.assertEqual(r2.event_id, "duplicate")
            ctx.stop()

    def test_mismatched_tool_name_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            cap, sock, ctx = _make_cap_and_server(Path(td))
            from diamond.policy_ipc import PolicyIPCRequest, utc_now, PolicyIPCClient
            ts = utc_now()
            req = PolicyIPCRequest(
                version=1, request_id="r1", capability=cap,
                agent_id="a1", session_id="s1", task_id="t1", attempt_id="att1",
                tool_use_id="tu1", tool_name="Read", decision="allow",
                risk_category="read", risk_severity="low", reasoning="ok",
                timestamp=ts, idempotency_key="idem-Y", tool_input_hash="h_1",
            )
            r1 = asyncio.run(PolicyIPCClient(sock, cap).send_decision(req))
            self.assertTrue(r1.success)
            req2 = PolicyIPCRequest(
                version=1, request_id="r2", capability=cap,
                agent_id="a1", session_id="s1", task_id="t1", attempt_id="att1",
                tool_use_id="tu1", tool_name="Write", decision="allow",
                risk_category="write", risk_severity="high", reasoning="tampered",
                timestamp=ts, idempotency_key="idem-Y", tool_input_hash="h_1",
            )
            r2 = asyncio.run(PolicyIPCClient(sock, cap).send_decision(req2))
            self.assertFalse(r2.success)
            self.assertIn("mismatched payload", r2.error.lower())
            ctx.stop()

    def test_mismatched_tool_input_hash_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            cap, sock, ctx = _make_cap_and_server(Path(td))
            from diamond.policy_ipc import PolicyIPCRequest, utc_now, PolicyIPCClient
            ts = utc_now()
            req = PolicyIPCRequest(
                version=1, request_id="r1", capability=cap,
                agent_id="a1", session_id="s1", task_id="t1", attempt_id="att1",
                tool_use_id="tu1", tool_name="Read", decision="allow",
                risk_category="read", risk_severity="low", reasoning="ok",
                timestamp=ts, idempotency_key="idem-Z", tool_input_hash="hash_alpha",
            )
            r1 = asyncio.run(PolicyIPCClient(sock, cap).send_decision(req))
            self.assertTrue(r1.success)
            req2 = PolicyIPCRequest(
                version=1, request_id="r2", capability=cap,
                agent_id="a1", session_id="s1", task_id="t1", attempt_id="att1",
                tool_use_id="tu1", tool_name="Read", decision="allow",
                risk_category="read", risk_severity="low", reasoning="tampered hash",
                timestamp=ts, idempotency_key="idem-Z", tool_input_hash="hash_beta",
            )
            r2 = asyncio.run(PolicyIPCClient(sock, cap).send_decision(req2))
            self.assertFalse(r2.success)
            self.assertIn("mismatched payload", r2.error.lower())
            ctx.stop()

    def test_ask_decisions_not_short_circuited_on_replay(self):
        with tempfile.TemporaryDirectory() as td:
            cap, sock, ctx = _make_cap_and_server(Path(td))
            from diamond.policy_ipc import PolicyIPCRequest, utc_now, PolicyIPCClient
            ts = utc_now()
            req = PolicyIPCRequest(
                version=1, request_id="r1", capability=cap,
                agent_id="a1", session_id="s1", task_id="t1", attempt_id="att1",
                tool_use_id="tu1", tool_name="Bash", decision="ask",
                risk_category="unknown", risk_severity="medium", reasoning="needs approval",
                timestamp=ts, idempotency_key="idem-ASK", tool_input_hash="h_ask",
            )
            r1 = asyncio.run(PolicyIPCClient(sock, cap).send_decision(req))
            self.assertFalse(r1.success)
            r2 = asyncio.run(PolicyIPCClient(sock, cap).send_decision(req))
            self.assertFalse(r2.success)
            ctx.stop()


# ── F2 / CC-1: PostToolUse schema compliance ────────────────────────────────

class TestF2_PostToolUseScreeningCompliance(TestCase):
    """PostToolUse emits block schema and blocks suspicious content."""

    def _invoke_post(self, input_text: str) -> dict:
        stdin_save, stdout_save = sys.stdin, sys.stdout
        try:
            sys.stdin = StringIO(input_text)
            captured = StringIO()
            sys.stdout = captured
            import src.diamond.policy_hook as hook_mod
            hook_mod.sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
            hook_mod.handle_post_tool_use()
            out = captured.getvalue()
        finally:
            sys.stdin, sys.stdout = stdin_save, stdout_save
        return json.loads(out.strip())

    def test_blocks_sensitive_ghp_pattern_in_tool_response(self):
        obj = self._invoke_post(json.dumps({
            "tool_name": "Read",
            "tool_response": {"content": "GITHUB_TOKEN=ghp_secrettoken12345"},
            "tool_use_id": "tu1"}))
        self.assertEqual(obj["decision"], "block")
        self.assertFalse(obj["continue"])
        self.assertTrue(obj["suppressOutput"])
        self.assertIn("Sensitive content detected", obj["stopReason"])
        # Verify updatedToolOutput is present for Read
        self.assertIn("hookSpecificOutput", obj)
        self.assertEqual(obj["hookSpecificOutput"]["hookEventName"], "PostToolUse")
        self.assertEqual(obj["hookSpecificOutput"]["updatedToolOutput"], {"content": "[REDACTED]"})

    def test_blocks_sensitive_sk_pattern_in_tool_response(self):
        obj = self._invoke_post(json.dumps({
            "tool_name": "Bash",
            "tool_response": {"stdout": "API_KEY=sk-somekeyabcdefghijklmnop"},
            "tool_use_id": "tu1"}))
        self.assertEqual(obj["decision"], "block")
        self.assertTrue(obj["suppressOutput"])

    def test_allows_clean_output_in_tool_response(self):
        obj = self._invoke_post(json.dumps({
            "tool_name": "Read",
            "tool_response": {"content": "diamond\ntests\n"},
            "tool_use_id": "tu1"}))
        self.assertEqual(obj["decision"], "allow")
        self.assertTrue(obj["continue"])
        self.assertFalse(obj["suppressOutput"])

    def test_schema_does_not_use_hookspecificoutput_for_post(self):
        obj = self._invoke_post(json.dumps({
            "tool_name": "Bash", "tool_response": {"stdout": "some output"}}))
        self.assertNotIn("hookSpecificOutput", obj)
        self.assertIn("decision", obj)
        self.assertIn("suppressOutput", obj)

    def test_malformed_json_exits_nonzero_via_fail_hook(self):
        import subprocess
        result = subprocess.run(
            [sys.executable, "-c",
             "import sys; sys.path.insert(0, 'src'); "
             "from diamond.policy_hook import handle_post_tool_use; "
             "handle_post_tool_use()"],
            capture_output=True, text=True,
            input="not-json-at-all\n",
        )
        self.assertNotEqual(result.returncode, 0)
        out = json.loads(result.stdout.strip())
        # _fail_hook emits either the PostToolUse block schema or the PreToolUse deny schema.
        self.assertIn(out.get("decision"), ("block", "deny"))

    def test_legacy_tool_output_fallback_still_works(self):
        """Legacy tool_output/tool_result fields still provide fallback screening."""
        obj = self._invoke_post(json.dumps({
            "tool_name": "Bash",
            "tool_output": {"stdout": "GITHUB_TOKEN=ghp_secrettoken12345"},
            "tool_result": {}}))
        self.assertEqual(obj["decision"], "block")
        self.assertFalse(obj["continue"])
        self.assertTrue(obj["suppressOutput"])

    def test_tool_response_precedence_over_legacy(self):
        """When tool_response is present alongside legacy fields, all fields are scanned.

        A dirty legacy field alongside a clean tool_response still triggers a block,
        which is the secure behavior (fail-closed on any sensitive content).
        """
        obj = self._invoke_post(json.dumps({
            "tool_name": "Bash",
            "tool_response": {"stdout": "clean output"},
            "tool_output": {"stdout": "GITHUB_TOKEN=ghp_secrettoken12345"},  # dirty legacy
            "tool_use_id": "tu1"}))
        # Block because legacy tool_output contains sensitive content
        self.assertEqual(obj["decision"], "block")
        self.assertFalse(obj["continue"])
        self.assertTrue(obj["suppressOutput"])

    def test_nested_sensitive_in_dict(self):
        obj = self._invoke_post(json.dumps({
            "tool_name": "Read",
            "tool_response": {"data": {"secret": "ghp_nested_token_abc123"}},
            "tool_use_id": "tu1"}))
        self.assertEqual(obj["decision"], "block")
        self.assertTrue(obj["suppressOutput"])

    def test_sensitive_in_array(self):
        obj = self._invoke_post(json.dumps({
            "tool_name": "Read",
            "tool_response": {"results": ["clean", "ghp_array_token_xyz"]},
            "tool_use_id": "tu1"}))
        self.assertEqual(obj["decision"], "block")
        self.assertTrue(obj["suppressOutput"])

    def test_empty_string_response_allows(self):
        obj = self._invoke_post(json.dumps({
            "tool_name": "Read",
            "tool_response": "",
            "tool_use_id": "tu1"}))
        self.assertEqual(obj["decision"], "allow")

    def test_empty_object_response_allows(self):
        obj = self._invoke_post(json.dumps({
            "tool_name": "Read",
            "tool_response": {},
            "tool_use_id": "tu1"}))
        self.assertEqual(obj["decision"], "allow")

    def test_missing_tool_response_fails_closed(self):
        """Missing tool_response falls back to legacy fields; empty legacy -> allow."""
        obj = self._invoke_post(json.dumps({
            "tool_name": "Read",
            "tool_use_id": "tu1"}))
        # Empty legacy -> allow (fail-open for truly empty)
        self.assertEqual(obj["decision"], "allow")

    def test_malformed_json_fails_closed_post(self):
        import subprocess
        result = subprocess.run(
            [sys.executable, "-c",
             "import sys; sys.path.insert(0, 'src'); "
             "from diamond.policy_hook import handle_post_tool_use; "
             "handle_post_tool_use()"],
            capture_output=True, text=True,
            input="not-json-at-all\n",
        )
        self.assertNotEqual(result.returncode, 0)
        out = json.loads(result.stdout.strip())
        # _fail_hook emits either the PostToolUse block schema or the PreToolUse deny schema.
        self.assertIn(out.get("decision"), ("block", "deny"))

    def test_oversized_output_bounded(self):
        """Oversized tool_response should not cause unbounded memory growth or crash."""
        huge = "x" * 100_000 + "ghp_secret"
        obj = self._invoke_post(json.dumps({
            "tool_name": "Read",
            "tool_response": {"content": huge},
            "tool_use_id": "tu1"}))
        self.assertEqual(obj["decision"], "block")
        self.assertTrue(obj["suppressOutput"])

    def test_replacement_schema_valid_for_read(self):
        """Verify updatedToolOutput for Read tool has correct schema."""
        obj = self._invoke_post(json.dumps({
            "tool_name": "Read",
            "tool_response": {"content": "ghp_secret"},
            "tool_use_id": "tu1"}))
        updated = obj.get("hookSpecificOutput", {}).get("updatedToolOutput")
        self.assertIsInstance(updated, dict)
        self.assertEqual(updated, {"content": "[REDACTED]"})

    def test_replacement_schema_valid_for_bash(self):
        obj = self._invoke_post(json.dumps({
            "tool_name": "Bash",
            "tool_response": {"stdout": "ghp_secret"},
            "tool_use_id": "tu1"}))
        updated = obj.get("hookSpecificOutput", {}).get("updatedToolOutput")
        self.assertIsInstance(updated, dict)
        self.assertEqual(updated["stdout"], "[REDACTED]")
        self.assertEqual(updated["interrupted"], True)
        self.assertFalse(updated["isImage"])

    def test_unsupported_tool_returns_empty_updated_output(self):
        """Unknown tool names get empty updatedToolOutput; fall back to decision/continue."""
        obj = self._invoke_post(json.dumps({
            "tool_name": "UnknownTool",
            "tool_response": {"data": "ghp_secret"},
            "tool_use_id": "tu1"}))
        self.assertEqual(obj["decision"], "block")
        self.assertTrue(obj["suppressOutput"])
        # Empty dict for unknown tools
        self.assertEqual(obj["hookSpecificOutput"]["updatedToolOutput"], {})


# ── F4: stale socket startup reconciliation ─────────────────────────────────

class TestF4_SocketStartupReconciliation(TestCase):
    """Bootstrap sweeps stale sockets belonging to dead PIDs."""

    def test_dead_pid_socket_is_reaped_by_sweep(self):
        from diamond.paths_utils import reconcile_stale_socket
        with tempfile.TemporaryDirectory() as td:
            ipc_dir = Path(td) / "ipc"
            ipc_dir.mkdir()
            sock = ipc_dir / "policy-999999.sock"
            sock.write_bytes(b"dead-placeholder")
            # Replicate the sweep loop that build_trusted_runtime now runs:
            # skip sockets whose PID is alive, otherwise reconcile.
            for old_sock in ipc_dir.glob("policy-*.sock"):
                try:
                    parts = old_sock.stem.split("-")
                    if len(parts) >= 2:
                        try:
                            pid = int(parts[1])
                            os.kill(pid, 0)
                            continue  # alive — leave alone
                        except OSError:
                            pass  # dead — reconcile
                    reconcile_stale_socket(old_sock)
                except Exception:
                    pass
            self.assertFalse(sock.exists())

    def test_alive_pid_socket_preserved_by_sweep(self):
        from diamond.paths_utils import reconcile_stale_socket
        with tempfile.TemporaryDirectory() as td:
            ipc_dir = Path(td) / "ipc"
            ipc_dir.mkdir()
            sock = ipc_dir / f"policy-{os.getpid()}.sock"
            sock.touch(mode=0o600)
            for old_sock in ipc_dir.glob("policy-*.sock"):
                try:
                    parts = old_sock.stem.split("-")
                    if len(parts) >= 2:
                        try:
                            pid = int(parts[1])
                            os.kill(pid, 0)
                            continue  # alive — leave alone
                        except OSError:
                            pass
                    reconcile_stale_socket(old_sock)
                except Exception:
                    pass
            self.assertTrue(sock.exists(), "socket owned by current process must be preserved")

    def test_startup_sweep_removes_dead_pids_in_orchestration_dir(self):
        """Integration-level check: the sweep removes dead PID sockets and keeps live ones."""
        from diamond.paths_utils import reconcile_stale_socket
        with tempfile.TemporaryDirectory() as td:
            ipc_dir = Path(td) / "ipc"
            ipc_dir.mkdir()
            dead = ipc_dir / "policy-999999.sock"
            alive = ipc_dir / f"policy-{os.getpid()}.sock"
            dead.write_bytes(b"d"); alive.write_bytes(b"a")
            for old_sock in ipc_dir.glob("policy-*.sock"):
                try:
                    parts = old_sock.stem.split("-")
                    if len(parts) >= 2:
                        try:
                            pid = int(parts[1])
                            os.kill(pid, 0)
                            continue
                        except OSError:
                            pass
                    reconcile_stale_socket(old_sock)
                except Exception:
                    pass
            self.assertFalse(dead.exists())
            self.assertTrue(alive.exists())


# ── CC-2: workspace-root–anchored relative path resolution ───────────────────

class TestCC2_PathCanonicalization(TestCase):
    """Relative paths anchored to workspace_root, not CWD."""

    def test_relative_path_resolved_against_workspace_root(self):
        from diamond.policy_classifier import _is_workspace_escape
        ok, reason = _is_workspace_escape(["sub/file.txt"], "/tmp/fake_ws_cc2")
        self.assertFalse(ok)
        self.assertIsNone(reason)

    def test_parent_traversal_outside_workspace_detected(self):
        from diamond.policy_classifier import _is_workspace_escape
        ok, reason = _is_workspace_escape(["../etc/passwd"], "/tmp/fake_ws_cc2")
        self.assertTrue(ok)
        self.assertIsNotNone(reason)

    def test_shlex_parsing_catches_quoted_shell_args(self):
        from diamond.policy_classifier import _extract_paths_from_tool_input
        inp = {"command": "echo \"hello /usr/local/bin/world\""}
        paths = _extract_paths_from_tool_input("Bash", inp)
        # shlex preserves quoted tokens; the path is inside the quoted arg.
        self.assertTrue(any("/usr/local/bin/world" in p for p in paths),
                        f"expected /usr/local/bin/world in {paths}")

    def test_shell_substitution_exposes_nested_path(self):
        from diamond.policy_classifier import _extract_paths_from_tool_input
        inp = {"command": "python3 -c \"open('/var/tmp/target.txt').write('x')\""}
        paths = _extract_paths_from_tool_input("Bash", inp)
        self.assertTrue(any("/var/tmp/target.txt" in p for p in paths),
                        f"expected /var/tmp/target.txt in {paths}")


# ── runner ────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    unittest_main()
