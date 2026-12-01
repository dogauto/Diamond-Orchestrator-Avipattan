"""Synthetic, non-inference coverage for the one-shot direct provider diagnostic."""

import asyncio
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from diamond.config import load_config
from diamond.provider_diagnostic import MARKER, PROMPT, run_response_diagnostic
from diamond.sandbox import read_only_profile
from diamond.store import EventStore
from diamond.supervisor import CancelledExecution, ExecutionResult, ExecutionStatus, StreamTiming
from diamond.workflow_store import WorkflowStore
from support import ProjectCase


class ProviderDiagnosticTests(ProjectCase):
    def setUp(self):
        super().setUp()
        self.workspace = self.base / "empty-diagnostic-workspace"
        self.workspace.mkdir()
        self.config_path = self.project / "config" / "diamond.toml"
        self.config = load_config(self.config_path)
        self.store = EventStore(self.project / ".diamond" / "diamond.sqlite3")
        self.gateway_env = patch.dict(os.environ, {
            "ANTHROPIC_BASE_URL": "http://127.0.0.1:31415",
            "ANTHROPIC_AUTH_TOKEN": "fixture-token-only",
            "ANTHROPIC_MODEL": "auto",
            "ANTHROPIC_API_KEY": "",
            "FREELLMAPI_URL": "",
        })
        self.gateway_env.start()
        self.addCleanup(self.gateway_env.stop)

    def _execution(self, status=ExecutionStatus.SUCCEEDED, stdout=None, stderr="", code=0,
                   timing=None):
        if stdout is None:
            stdout = json.dumps({"result": MARKER})
        return ExecutionResult(status, code, stdout, stderr,
            "deadline exceeded" if status is ExecutionStatus.TIMEOUT else "",
            len(stdout.encode()), len(stderr.encode()), stream_timing=timing or StreamTiming(9, 2, 3, 3))

    def _run(self, execution=None, *, deadline=60, authorized=True):
        if execution is None:
            execution = self._execution()
        version = SimpleNamespace(status="available", executable=sys.executable, version="fixture")
        with patch("diamond.provider_diagnostic.sandbox_executable", return_value="/usr/bin/sandbox-exec"), \
             patch("diamond.provider_diagnostic.probe_version", return_value=version), \
             patch("diamond.controller.run", new_callable=AsyncMock, return_value=execution) as runner:
            outcome = asyncio.run(run_response_diagnostic(self.store, self.config, self.config_path,
                self.workspace, deadline=deadline, authorized=authorized))
            return outcome, runner

    def test_valid_response_is_one_supervised_attempt_without_publication(self):
        result, runner = self._run()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["response"], MARKER)
        self.assertEqual(result["parse_status"], "valid")
        self.assertEqual(result["attempt_status"], "SUCCEEDED")
        self.assertIsNone(result["workflow_status"])
        self.assertIsNone(result["gateway_request_id"])
        self.assertEqual(result["first_stdout_ms"], 2)
        self.assertEqual(result["first_stderr_ms"], 3)
        self.assertEqual(runner.await_count, 1)
        self.assertEqual(tuple(self.workspace.iterdir()), ())
        self.assertEqual(WorkflowStore(self.store).list(), ())
        invocation = runner.await_args.args[0]
        self.assertNotIn("--model", invocation.argv)
        self.assertIn(("--tools", ""), tuple(zip(invocation.argv, invocation.argv[1:])))
        self.assertIn(("--permission-mode", "plan"), tuple(zip(invocation.argv, invocation.argv[1:])))
        self.assertNotIn("--safe-mode", invocation.argv)
        self.assertNotIn("bypassPermissions", invocation.argv)
        self.assertEqual(runner.await_args.kwargs["network_access"], "loopback")
        self.assertTrue(runner.await_args.kwargs["restrict_workspace_reads"])
        self.assertFalse(runner.await_args.kwargs["allow_provider_state_writes"])
        self.assertEqual(runner.await_args.kwargs["owned_paths"], ())
        records = {r.kind: r.to_dict()["payload"] for r in self.store.evidence(result["task_id"])}
        self.assertEqual(records["provider_diagnostic"]["diamond_retries"], 0)
        self.assertNotIn(PROMPT, json.dumps(records["launch_intent"]))
        self.assertNotIn(PROMPT, json.dumps(records["provider_result"]))
        self.assertNotIn("fixture-token-only", json.dumps(records))

    def test_malformed_json_is_failure_without_retry(self):
        result, runner = self._run(self._execution(stdout="{bad"))
        self.assertEqual((result["status"], result["parse_status"]), ("FAIL", "malformed"))
        self.assertEqual(result["attempt_status"], "FAILED")
        self.assertEqual(runner.await_count, 1)

    def test_nonzero_provider_exit_is_failure_without_retry(self):
        result, runner = self._run(self._execution(ExecutionStatus.NONZERO, "", "provider error", 7))
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["exit_code"], 7)
        self.assertEqual(result["attempt_status"], "FAILED")
        self.assertEqual(runner.await_count, 1)

    def test_no_output_timeout_is_recorded(self):
        execution = self._execution(ExecutionStatus.TIMEOUT, "", "", -9,
                                    StreamTiming(20, None, None, None))
        result, runner = self._run(execution)
        self.assertEqual(result["status"], "TIMEOUT")
        self.assertIsNone(result["first_stdout_ms"])
        self.assertTrue(result["cleanup_complete"])
        self.assertEqual(runner.await_count, 1)

    def test_stderr_warning_can_precede_valid_response(self):
        result, _ = self._run(self._execution(stderr="unrecognized_model warning"))
        self.assertEqual(result["status"], "PASS")
        self.assertGreater(result["stderr_bytes"], 0)

    def test_deadline_above_cap_and_missing_confirmation_block_before_launch(self):
        for deadline, authorized in ((61, True), (60, False)):
            with self.subTest(deadline=deadline, authorized=authorized):
                result, runner = self._run(deadline=deadline, authorized=authorized)
                self.assertEqual(result["status"], "BLOCKED")
                self.assertEqual(runner.await_count, 0)

    def test_missing_gateway_configuration_blocks_before_launch(self):
        with patch.dict(os.environ, {"ANTHROPIC_BASE_URL": "", "ANTHROPIC_AUTH_TOKEN": ""}):
            result, runner = self._run()
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(runner.await_count, 0)

    def test_workspace_modification_is_not_accepted(self):
        async def altered(*args, **kwargs):
            (self.workspace / "unauthorized.txt").write_text("bad")
            return self._execution()
        version = SimpleNamespace(status="available", executable=sys.executable, version="fixture")
        with patch("diamond.provider_diagnostic.sandbox_executable", return_value="/usr/bin/sandbox-exec"), \
             patch("diamond.provider_diagnostic.probe_version", return_value=version), \
             patch("diamond.controller.run", new=altered):
            result = asyncio.run(run_response_diagnostic(self.store, self.config, self.config_path,
                self.workspace, authorized=True))
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["detail"], "workspace changed")

    def test_cancellation_records_attempt_and_does_not_retry(self):
        execution = self._execution(ExecutionStatus.CANCELLED, "", "", -15)
        version = SimpleNamespace(status="available", executable=sys.executable, version="fixture")
        with patch("diamond.provider_diagnostic.sandbox_executable", return_value="/usr/bin/sandbox-exec"), \
             patch("diamond.provider_diagnostic.probe_version", return_value=version), \
             patch("diamond.controller.run", new_callable=AsyncMock, side_effect=CancelledExecution(execution)) as runner:
            result = asyncio.run(run_response_diagnostic(self.store, self.config, self.config_path,
                self.workspace, authorized=True))
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(runner.await_count, 1)
        self.assertEqual(self.store.get_attempt(result["attempt_id"]).status.value, "CANCELLED")
        kinds = {record.kind for record in self.store.evidence(result["task_id"])}
        self.assertIn("provider_diagnostic", kinds)

    def test_diagnostic_sandbox_has_no_workspace_or_provider_state_write_grants(self):
        runtime = self.base / "sandbox-runtime"
        runtime.mkdir()
        profile = read_only_profile(self.workspace, runtime, "freellmapi", (),
            network_access="loopback", restrict_workspace_reads=True,
            allow_provider_state_writes=False)
        self.assertIn('remote ip "localhost:31415"', profile)
        self.assertNotIn('allow network-outbound)', profile)
        self.assertNotIn(str(self.workspace / ".claude-flow"), profile)
        self.assertNotIn(str(Path.home() / ".claude"), profile)

    def test_other_gateway_port_blocks_before_launch(self):
        with patch.dict(os.environ, {"ANTHROPIC_BASE_URL": "http://127.0.0.1:31416"}):
            result, runner = self._run()
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(runner.await_count, 0)

    def test_cli_requires_explicit_confirmation_without_creating_an_attempt(self):
        result = self.cli_process("provider", "response-diagnostic", "freellmapi", "--json")
        self.assertEqual(result.returncode, 1)
        self.assertIn("BLOCKED", result.stdout)
        self.assertEqual(self.store.attempts("a" * 32), ())
