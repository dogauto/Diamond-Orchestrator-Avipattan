"""Concurrent execution tests for ClaudeCodeAdapter."""

from __future__ import annotations

import subprocess
import threading
import unittest
from unittest.mock import MagicMock, patch

from diamond.claude_code_adapter import ClaudeCodeAdapter, ClaudeCodeRuntimeConfig
from diamond.claude_session import agent_config_dir
from diamond.errors import ValidationError
from diamond.provider_contracts import ExecutionMode, TaskRequirements
from diamond.provider_execution import (CancellationRequest, ExecutionOutcome,
                                         ExecutionPolicy, ExecutionPolicyMode,
                                         ProviderRawExecution, TaskExecutionRequest)
from pathlib import Path
from diamond.validation import utc_now


class TestClaudeCodeAdapterConcurrency(unittest.TestCase):
    """Concurrent execution safety tests for ClaudeCodeAdapter."""

    def setUp(self) -> None:
        self.adapter = ClaudeCodeAdapter()
        self.adapter._executable = "/fake/claude"
        self.task_requirements = TaskRequirements(
            required_capabilities=frozenset(),
            required_execution_modes=frozenset(),
            task_type=None,
        )
        self.execution_mode = ExecutionMode.ONE_SHOT

    def _make_request(self, task_id: str, correlation_id: str) -> TaskExecutionRequest:
        return TaskExecutionRequest(
            task_id=task_id,
            correlation_id=correlation_id,
            input_text="test prompt",
            requirements=self.task_requirements,
            execution_mode=self.execution_mode,
            timeout_seconds=30,
            execution_policy=ExecutionPolicy(ExecutionPolicyMode.READ_ONLY, str(Path.cwd())),
        )

    def test_two_simultaneous_executions_independent_handles(self) -> None:
        """Two simultaneous executions get independent process handles."""
        with patch("subprocess.Popen") as mock_popen:
            process_a = MagicMock()
            process_a.poll.return_value = None
            process_a.communicate.return_value = ("stdout A", "stderr A")
            process_a.returncode = 0

            process_b = MagicMock()
            process_b.poll.return_value = None
            process_b.communicate.return_value = ("stdout B", "stderr B")
            process_b.returncode = 0

            mock_popen.side_effect = [process_a, process_b]

            request_a = self._make_request("task-a", "corr-a")
            request_b = self._make_request("task-b", "corr-b")

            result_a = self.adapter.execute(request_a)
            result_b = self.adapter.execute(request_b)

            self.assertEqual(result_a.outcome.value, "succeeded")
            self.assertEqual(result_b.outcome.value, "succeeded")
            self.assertEqual(mock_popen.call_count, 2)

    def test_cancel_a_does_not_affect_b(self) -> None:
        """Cancelling execution A does not terminate execution B."""
        with patch("subprocess.Popen") as mock_popen:
            event_a_done = threading.Event()
            event_b_done = threading.Event()

            process_a = MagicMock()
            process_a.poll.return_value = None
            # Block until cancelled so process stays in registry
            def block_until_cancel(*args, **kwargs):
                event_a_done.wait(timeout=30)
                return ("stdout A", "stderr A")
            process_a.communicate.side_effect = block_until_cancel
            process_a.returncode = 0

            process_b = MagicMock()
            process_b.poll.return_value = None
            process_b.communicate.return_value = ("stdout B", "stderr B")
            process_b.returncode = 0

            mock_popen.side_effect = [process_a, process_b]

            request_a = self._make_request("task-a", "corr-a")
            request_b = self._make_request("task-b", "corr-b")

            results = {}
            errors = {}

            def run_a():
                try:
                    results["a"] = self.adapter.execute(request_a)
                except Exception as e:
                    errors["a"] = e

            def run_b():
                try:
                    results["b"] = self.adapter.execute(request_b)
                except Exception as e:
                    errors["b"] = e

            t_a = threading.Thread(target=run_a)
            t_b = threading.Thread(target=run_b)
            t_a.start()
            t_b.start()

            # Wait for both to register their processes, then cancel A
            t_a.join(timeout=5)
            t_b.join(timeout=5)

            # A should be blocked on communicate; cancel it
            cancel_request = CancellationRequest(
                provider_id="freellmapi",
                task_id="task-a",
                correlation_id="corr-a",
            )
            cancel_result = self.adapter.cancel(cancel_request)
            event_a_done.set()

            # B should complete normally
            t_a.join(timeout=5)
            t_b.join(timeout=5)

            self.assertEqual(cancel_result.status, "cancelled")
            process_a.terminate.assert_called_once()
            process_b.terminate.assert_not_called()
            self.assertIn("b", results)
            self.assertEqual(results["b"].outcome.value, "succeeded")

    def test_duplicate_correlation_id_rejected(self) -> None:
        """Duplicate correlation_id raises ValidationError."""
        with patch("subprocess.Popen") as mock_popen:
            event_done = threading.Event()

            process = MagicMock()
            process.poll.return_value = None
            # Block so the process stays registered
            def block_until_signal(*args, **kwargs):
                event_done.wait(timeout=10)
                return ("stdout", "stderr")
            process.communicate.side_effect = block_until_signal
            process.returncode = 0
            mock_popen.return_value = process

            request = self._make_request("task", "corr")

            errors = []

            def run_first():
                try:
                    self.adapter.execute(request)
                except Exception as e:
                    errors.append(e)
                finally:
                    event_done.set()

            t = threading.Thread(target=run_first)
            t.start()
            t.join(timeout=5)

            # Now try a second execution with the same correlation_id
            # The first process should still be in the registry
            with self.assertRaises(ValidationError):
                self.adapter.execute(request)

            process.kill.assert_called_once()

    def test_timeout_isolation(self) -> None:
        """Timeout of one execution doesn't affect others."""
        with patch("subprocess.Popen") as mock_popen:
            process_a = MagicMock()
            process_a.poll.return_value = None
            # First call raises TimeoutExpired, second call (after kill) returns normally
            process_a.communicate.side_effect = [
                subprocess.TimeoutExpired(
                    cmd=["/fake/claude", "-p", "test prompt"], timeout=1
                ),
                ("", ""),
            ]
            process_a.returncode = -1

            process_b = MagicMock()
            process_b.poll.return_value = None
            process_b.communicate.return_value = ("stdout B", "stderr B")
            process_b.returncode = 0

            mock_popen.side_effect = [process_a, process_b]

            request_a = self._make_request("task-a", "corr-a")
            request_b = self._make_request("task-b", "corr-b")

            result_a = self.adapter.execute(request_a)
            result_b = self.adapter.execute(request_b)

            self.assertEqual(result_a.outcome.value, "timeout")
            self.assertEqual(result_b.outcome.value, "succeeded")
            process_a.kill.assert_called_once()

    def test_cleanup_verification(self) -> None:
        """Process registry cleans up on success, failure, timeout, and cancel."""
        with patch("subprocess.Popen") as mock_popen:
            process = MagicMock()
            process.poll.return_value = None
            process.communicate.return_value = ("stdout", "stderr")
            process.returncode = 0
            mock_popen.return_value = process

            request = self._make_request("task", "corr")

            # Success case
            self.adapter.execute(request)
            with self.adapter._processes_lock:
                self.assertNotIn("corr", self.adapter._processes)

            # Timeout case
            process.communicate.side_effect = subprocess.TimeoutExpired(
                cmd=["/fake/claude", "-p", "test prompt"], timeout=1
            )
            request = self._make_request("task", "corr")
            self.adapter.execute(request)
            with self.adapter._processes_lock:
                self.assertNotIn("corr", self.adapter._processes)

            # Cancel case
            process.poll.return_value = None
            event = threading.Event()
            def block(*args, **kwargs):
                event.wait(timeout=10)
                return ("", "")
            process.communicate.side_effect = block
            request = self._make_request("task", "corr")
            self.adapter.execute(request)
            cancel_request = CancellationRequest(
                provider_id="freellmapi",
                task_id="task",
                correlation_id="corr",
            )
            self.adapter.cancel(cancel_request)
            event.set()
            with self.adapter._processes_lock:
                self.assertNotIn("corr", self.adapter._processes)

    def test_child_environment_isolated_and_preserves_auto(self) -> None:
        parent = {
            "ANTHROPIC_API_KEY": "wrong-provider-key",
            "ANTHROPIC_MODEL": "auto",
            "PATH": "/usr/bin",
        }
        runtime = ClaudeCodeRuntimeConfig("http://127.0.0.1:31415", "fixture-runtime-secret")
        adapter = ClaudeCodeAdapter("/fake/claude", runtime)
        child = adapter.build_child_environment(parent)

        self.assertEqual(child["ANTHROPIC_BASE_URL"], "http://127.0.0.1:31415")
        self.assertEqual(child["ANTHROPIC_AUTH_TOKEN"], "fixture-runtime-secret")
        self.assertNotIn("ANTHROPIC_API_KEY", child)
        self.assertEqual(child["ANTHROPIC_MODEL"], "auto")
        self.assertEqual(parent["ANTHROPIC_API_KEY"], "wrong-provider-key")

    def test_provider_and_adapter_identities_are_distinct_and_normalized(self) -> None:
        adapter = ClaudeCodeAdapter("/fake/claude")
        self.assertEqual(adapter.adapter_id, "claude-code")
        self.assertEqual(adapter.get_capabilities().provider_id, "freellmapi")
        self.assertTrue(adapter.validate(adapter.get_capabilities()).valid)
        raw = ProviderRawExecution(
            "freellmapi", "task", "corr", ExecutionOutcome.SUCCEEDED,
            utc_now(), utc_now(), stdout='{"result":"ok","session_id":"session"}', process_id=123,
        )
        request = self._make_request("task", "corr")
        normalized = adapter.normalize_result(request, raw)
        self.assertEqual(normalized.provider_id, "freellmapi")
        self.assertEqual(normalized.provenance.provider_id, "freellmapi")
        self.assertEqual(normalized.provenance.adapter_id, "claude-code")
        self.assertEqual(normalized.session_id, "session")
        self.assertEqual(normalized.process_id, 123)

    def test_runtime_configuration_rejects_invalid_gateway_url(self) -> None:
        with self.assertRaises(ValidationError):
            ClaudeCodeRuntimeConfig("https://api.anthropic.com/v1/messages", "fixture-runtime-secret")

    def test_per_request_context_does_not_mutate_runtime_config(self) -> None:
        """Adapter runtime config is not mutated when request carries its own context."""
        runtime = ClaudeCodeRuntimeConfig("http://127.0.0.1:31415", "fixture-token")
        adapter = ClaudeCodeAdapter("/fake/claude", runtime)
        with patch("subprocess.Popen") as mock_popen:
            process = MagicMock()
            process.poll.return_value = None
            process.communicate.return_value = ('{"result":"ok","session_id":"550e8400-e29b-41d4-a716-446655440000"}', "")
            process.returncode = 0
            mock_popen.return_value = process

            agent_id = "a" * 32
            session_id = "b" * 32
            request = TaskExecutionRequest(
                task_id="task-1",
                correlation_id="corr-1",
                input_text="prompt",
                requirements=self.task_requirements,
                execution_mode=self.execution_mode,
                timeout_seconds=30,
                execution_policy=ExecutionPolicy(ExecutionPolicyMode.READ_ONLY, str(Path.cwd())),
                agent_id=agent_id,
                session_id=session_id,
                agent_config_dir=Path("/tmp/agents/a/claude-config"),
                ipc_socket_path=Path("/tmp/ipc/test.sock"),
                ipc_capability="cap-1234",
            )
            adapter.execute(request)

            self.assertIsNone(adapter._runtime_config.agent_id)
            self.assertIsNone(adapter._runtime_config.internal_session_id)
            self.assertIsNone(adapter._runtime_config.agent_config_dir)
            self.assertIsNone(adapter._runtime_config.ipc_socket_path)
            self.assertIsNone(adapter._runtime_config.ipc_capability)

    def test_concurrency_two_simultaneous_requests_no_cross_contamination(self) -> None:
        """Two concurrent executions with distinct contexts do not cross-contaminate."""
        runtime = ClaudeCodeRuntimeConfig("http://127.0.0.1:31415", "fixture-token")
        adapter = ClaudeCodeAdapter("/fake/claude", runtime)

        captured_envs = []
        with patch("subprocess.Popen") as mock_popen:
            def fake_popen(*args, **kwargs):
                captured_envs.append(dict(kwargs.get("env", {})))
                proc = MagicMock()
                proc.poll.return_value = None
                proc.communicate.return_value = ('{"result":"ok","session_id":"550e8400-e29b-41d4-a716-446655440000"}', "")
                proc.returncode = 0
                return proc

            mock_popen.side_effect = fake_popen

            agent_a = "1" * 32
            session_a = "2" * 32
            config_dir_a = agent_config_dir(Path("/tmp"), agent_a, "corr-a")
            sock_a = Path("/tmp/ipc/a.sock")

            agent_b = "3" * 32
            session_b = "4" * 32
            config_dir_b = agent_config_dir(Path("/tmp"), agent_b, "corr-b")
            sock_b = Path("/tmp/ipc/b.sock")

            req_a = TaskExecutionRequest(
                task_id="task-a",
                correlation_id="corr-a",
                input_text="prompt a",
                requirements=self.task_requirements,
                execution_mode=self.execution_mode,
                timeout_seconds=30,
                execution_policy=ExecutionPolicy(ExecutionPolicyMode.READ_ONLY, str(Path.cwd())),
                agent_id=agent_a,
                session_id=session_a,
                agent_config_dir=config_dir_a,
                ipc_socket_path=sock_a,
                ipc_capability="cap-a",
            )
            req_b = TaskExecutionRequest(
                task_id="task-b",
                correlation_id="corr-b",
                input_text="prompt b",
                requirements=self.task_requirements,
                execution_mode=self.execution_mode,
                timeout_seconds=30,
                execution_policy=ExecutionPolicy(ExecutionPolicyMode.READ_ONLY, str(Path.cwd())),
                agent_id=agent_b,
                session_id=session_b,
                agent_config_dir=config_dir_b,
                ipc_socket_path=sock_b,
                ipc_capability="cap-b",
            )

            results = {}
            t_a = threading.Thread(target=lambda: results.update(a=adapter.execute(req_a)))
            t_b = threading.Thread(target=lambda: results.update(b=adapter.execute(req_b)))
            t_a.start()
            t_b.start()
            t_a.join(timeout=5)
            t_b.join(timeout=5)

            self.assertEqual(len(captured_envs), 2)
            env_a = next(e for e in captured_envs if str(config_dir_a) in e.get("CLAUDE_CONFIG_DIR", ""))
            env_b = next(e for e in captured_envs if str(config_dir_b) in e.get("CLAUDE_CONFIG_DIR", ""))

            self.assertEqual(env_a["CLAUDE_CONFIG_DIR"], str(config_dir_a))
            self.assertEqual(env_b["CLAUDE_CONFIG_DIR"], str(config_dir_b))
            self.assertNotEqual(env_a["CLAUDE_CONFIG_DIR"], env_b["CLAUDE_CONFIG_DIR"])

    def test_concurrency_same_agent_separate_attempts_isolated_config(self) -> None:
        """Two concurrent attempts of the same agent retain persistent config dir and isolate settings."""
        import json
        import tempfile
        runtime = ClaudeCodeRuntimeConfig("http://127.0.0.1:31415", "fixture-token")
        adapter = ClaudeCodeAdapter("/fake/claude", runtime)

        captured_commands = []
        captured_envs = []
        with patch("subprocess.Popen") as mock_popen:
            def fake_popen(*args, **kwargs):
                cmd = args[0] if args else kwargs.get("args", [])
                captured_commands.append(list(cmd))
                captured_envs.append(dict(kwargs.get("env", {})))
                proc = MagicMock()
                proc.poll.return_value = None
                proc.communicate.return_value = ('{"result":"ok","session_id":"550e8400-e29b-41d4-a716-446655440000"}', "")
                proc.returncode = 0
                return proc

            mock_popen.side_effect = fake_popen

            same_agent_id = "a" * 32
            same_session_id = "b" * 32
            tmp_root = Path(tempfile.mkdtemp())
            base_config_dir = tmp_root / "agents" / same_agent_id / "claude-config"
            sock_1 = Path("/tmp/ipc/1.sock")
            sock_2 = Path("/tmp/ipc/2.sock")

            req_1 = TaskExecutionRequest(
                task_id="task-1",
                correlation_id="att-1",
                input_text="prompt 1",
                requirements=self.task_requirements,
                execution_mode=self.execution_mode,
                timeout_seconds=30,
                execution_policy=ExecutionPolicy(ExecutionPolicyMode.READ_ONLY, str(Path.cwd())),
                agent_id=same_agent_id,
                session_id=same_session_id,
                agent_config_dir=base_config_dir,
                ipc_socket_path=sock_1,
                ipc_capability="cap-1",
            )
            req_2 = TaskExecutionRequest(
                task_id="task-1",
                correlation_id="att-2",
                input_text="prompt 2",
                requirements=self.task_requirements,
                execution_mode=self.execution_mode,
                timeout_seconds=30,
                execution_policy=ExecutionPolicy(ExecutionPolicyMode.READ_ONLY, str(Path.cwd())),
                agent_id=same_agent_id,
                session_id=same_session_id,
                agent_config_dir=base_config_dir,
                ipc_socket_path=sock_2,
                ipc_capability="cap-2",
            )

            results = {}
            t_1 = threading.Thread(target=lambda: results.update(r1=adapter.execute(req_1)))
            t_2 = threading.Thread(target=lambda: results.update(r2=adapter.execute(req_2)))
            t_1.start()
            t_2.start()
            t_1.join(timeout=5)
            t_2.join(timeout=5)

            # 1. Both retain the identical persistent session-storage directory (CLAUDE_CONFIG_DIR)
            self.assertEqual(len(captured_envs), 2)
            self.assertEqual(captured_envs[0]["CLAUDE_CONFIG_DIR"], str(base_config_dir))
            self.assertEqual(captured_envs[1]["CLAUDE_CONFIG_DIR"], str(base_config_dir))

            # 2. Two concurrent attempts use separate settings files passed via --settings
            self.assertEqual(len(captured_commands), 2)
            settings_file_1 = base_config_dir / "attempts" / "att-1" / "settings.json"
            settings_file_2 = base_config_dir / "attempts" / "att-2" / "settings.json"

            cmd_1 = next(c for c in captured_commands if str(settings_file_1) in c)
            cmd_2 = next(c for c in captured_commands if str(settings_file_2) in c)
            self.assertIn("--settings", cmd_1)
            self.assertIn("--settings", cmd_2)
            self.assertNotEqual(cmd_1, cmd_2)

            # 3. Attempt-specific IPC settings and credentials cannot overwrite each other
            self.assertTrue(settings_file_1.is_file())
            self.assertTrue(settings_file_2.is_file())
            s1 = json.loads(settings_file_1.read_text(encoding="utf-8"))
            s2 = json.loads(settings_file_2.read_text(encoding="utf-8"))

            self.assertEqual(s1["env"]["DIAMOND_AGENT_ID"], same_agent_id)
            self.assertEqual(s1["env"]["DIAMOND_SESSION_ID"], same_session_id)
            self.assertEqual(s1["env"]["DIAMOND_ATTEMPT_ID"], "att-1")
            self.assertEqual(s1["env"]["DIAMOND_IPC_SOCKET_PATH"], str(sock_1))
            self.assertEqual(s1["env"]["DIAMOND_POLICY_CAPABILITY"], "cap-1")

            self.assertEqual(s2["env"]["DIAMOND_AGENT_ID"], same_agent_id)
            self.assertEqual(s2["env"]["DIAMOND_SESSION_ID"], same_session_id)
            self.assertEqual(s2["env"]["DIAMOND_ATTEMPT_ID"], "att-2")
            self.assertEqual(s2["env"]["DIAMOND_IPC_SOCKET_PATH"], str(sock_2))
            self.assertEqual(s2["env"]["DIAMOND_POLICY_CAPABILITY"], "cap-2")

    def test_session_created_by_attempt_1_resumed_by_attempt_2(self) -> None:
        """A session created by attempt 1 can be resumed by attempt 2 using the same CLAUDE_CONFIG_DIR."""
        import tempfile
        from dataclasses import replace
        runtime = ClaudeCodeRuntimeConfig("http://127.0.0.1:31415", "fixture-token")
        adapter = ClaudeCodeAdapter("/fake/claude", runtime)

        captured_commands = []
        captured_envs = []
        with patch("subprocess.Popen") as mock_popen:
            def fake_popen(*args, **kwargs):
                cmd = args[0] if args else kwargs.get("args", [])
                captured_commands.append(list(cmd))
                captured_envs.append(dict(kwargs.get("env", {})))
                proc = MagicMock()
                proc.poll.return_value = None
                proc.communicate.return_value = ('{"result":"ok","session_id":"550e8400-e29b-41d4-a716-446655440000"}', "")
                proc.returncode = 0
                return proc

            mock_popen.side_effect = fake_popen

            tmp_root = Path(tempfile.mkdtemp())
            agent_id = "a" * 32
            session_id = "b" * 32
            base_config_dir = tmp_root / "agents" / agent_id / "claude-config"
            created_provider_uuid = "550e8400-e29b-41d4-a716-446655440000"

            # Attempt 1 creates the session (--session-id)
            req_1 = TaskExecutionRequest(
                task_id="task-1",
                correlation_id="att-1",
                input_text="prompt 1",
                requirements=self.task_requirements,
                execution_mode=self.execution_mode,
                timeout_seconds=30,
                execution_policy=ExecutionPolicy(ExecutionPolicyMode.READ_ONLY, str(Path.cwd())),
                agent_id=agent_id,
                session_id=session_id,
                agent_config_dir=base_config_dir,
                continuation_session_id=None,
            )
            req_1_rc = ClaudeCodeRuntimeConfig("http://127.0.0.1:31415", "fixture-token", session_id=created_provider_uuid)
            req_1 = replace(req_1, runtime_config=req_1_rc)

            res_1 = adapter.execute(req_1)
            self.assertEqual(res_1.outcome.value, "succeeded")
            norm_1 = adapter.normalize_result(req_1, res_1)
            self.assertEqual(norm_1.session_id, created_provider_uuid)

            # Attempt 2 resumes the session (--resume)
            req_2 = TaskExecutionRequest(
                task_id="task-1",
                correlation_id="att-2",
                input_text="prompt 2",
                requirements=self.task_requirements,
                execution_mode=self.execution_mode,
                timeout_seconds=30,
                execution_policy=ExecutionPolicy(ExecutionPolicyMode.READ_ONLY, str(Path.cwd())),
                agent_id=agent_id,
                session_id=session_id,
                agent_config_dir=base_config_dir,
                continuation_session_id=norm_1.session_id,
            )
            res_2 = adapter.execute(req_2)
            self.assertEqual(res_2.outcome.value, "succeeded")

            self.assertEqual(len(captured_commands), 2)
            # Both attempts retain the identical CLAUDE_CONFIG_DIR
            self.assertEqual(captured_envs[0]["CLAUDE_CONFIG_DIR"], str(base_config_dir))
            self.assertEqual(captured_envs[1]["CLAUDE_CONFIG_DIR"], str(base_config_dir))

            cmd_1 = captured_commands[0]
            cmd_2 = captured_commands[1]

            # Attempt 1 used --session-id with the initial UUID
            self.assertIn("--session-id", cmd_1)
            idx_1 = cmd_1.index("--session-id")
            self.assertEqual(cmd_1[idx_1 + 1], created_provider_uuid)

            # Attempt 2 resumed the same session with --resume
            self.assertIn("--resume", cmd_2)
            idx_2 = cmd_2.index("--resume")
            self.assertEqual(cmd_2[idx_2 + 1], created_provider_uuid)

            # Both attempts used separate settings files
            self.assertIn(str(base_config_dir / "attempts" / "att-1" / "settings.json"), cmd_1)
            self.assertIn(str(base_config_dir / "attempts" / "att-2" / "settings.json"), cmd_2)

    def test_fails_closed_invalid_agent_or_session_id(self) -> None:
        with self.assertRaises(ValidationError):
            TaskExecutionRequest(
                task_id="task",
                correlation_id="corr",
                input_text="prompt",
                requirements=self.task_requirements,
                execution_mode=self.execution_mode,
                timeout_seconds=30,
                execution_policy=ExecutionPolicy(ExecutionPolicyMode.READ_ONLY, str(Path.cwd())),
                agent_id="bad-agent-id",
            )
        with self.assertRaises(ValidationError):
            TaskExecutionRequest(
                task_id="task",
                correlation_id="corr",
                input_text="prompt",
                requirements=self.task_requirements,
                execution_mode=self.execution_mode,
                timeout_seconds=30,
                execution_policy=ExecutionPolicy(ExecutionPolicyMode.READ_ONLY, str(Path.cwd())),
                session_id="bad-session-id",
            )


if __name__ == "__main__":
    unittest.main()
