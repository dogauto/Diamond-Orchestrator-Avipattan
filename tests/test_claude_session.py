"""Tests for persistent Claude Code session foundation — Phase 4A.

Verifies:
- Session id validation (UUID format, controller-owned identity)
- Per-agent ``CLAUDE_CONFIG_DIR`` isolation
- New-conversation invocation uses ``--session-id`` and validates echo
- Continued conversation uses ``--resume`` with persisted provider_session_id
- Controller never trusts provider output as session identity without validation
- Fallback behavior when no controller-owned session is in play
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
import subprocess
import threading
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch
from uuid import uuid4

from support import ProjectCase, TASK_ID
from diamond.agent_runtime import AgentIdentity, AgentSession, AgentSessionStatus
from diamond.claude_code_adapter import (
    ClaudeCodeAdapter,
    ClaudeCodeRuntimeConfig,
    SESSION_ID_HEADER,
)
from diamond.claude_session import (
    agent_config_dir,
    assert_session_id_matches,
    optional_provider_session_id,
    validate_agent_id,
    validate_provider_session_id,
)
from diamond.controller import run_persisted
from diamond.domain import TaskSpec, Role, Provider
from diamond.errors import ConflictError, ExecutionGuardError, StorageError, ValidationError
from diamond.evidence import ExecutionAttempt, AttemptStatus, EvidenceRecord
from diamond.provider_metadata import ProviderMetadataRecord
from diamond.orchestration import (
    DeclarativeLaunch,
    OrchestrationLifecycle,
    OrchestrationRuntime,
    _resolve_or_create_session,
    _resolve_or_register_agent,
    _trusted_launches,
)
from diamond.packets import PacketContext, TaskPacket, OutputContract, SkillRegistry
from diamond.provider_contracts import Capability, ExecutionMode, NormalizedExecutionResult, TaskRequirements
from diamond.results import NormalizedResult
from diamond.supervisor import ExecutionResult
from diamond.provider_execution import (
    ExecutionOutcome,
    ExecutionPolicy,
    ExecutionPolicyMode,
    ProviderProvenance,
    ProviderRawExecution,
    TaskExecutionRequest,
)
from diamond.provider_gateway import ProviderExecutionGateway
from diamond.provider_registry import (
    AuthorizationState,
    ProviderDescriptor,
    ProviderRegistry,
    ProviderState,
)
from diamond.store import EventStore
from diamond.validation import utc_now


def _make_request(
    task_id: str,
    correlation_id: str,
    *,
    continuation_session_id: str | None = None,
) -> TaskExecutionRequest:
    return TaskExecutionRequest(
        task_id=task_id,
        correlation_id=correlation_id,
        input_text="test prompt",
        requirements=TaskRequirements(),
        execution_mode=ExecutionMode.ONE_SHOT,
        timeout_seconds=30,
        continuation_session_id=continuation_session_id,
        execution_policy=ExecutionPolicy(
            ExecutionPolicyMode.READ_ONLY, str(Path.cwd())
        ),
    )


class TestSessionIdValidation(unittest.TestCase):
    """Validation of provider session ids before persistence."""

    def test_valid_uuid_is_accepted(self) -> None:
        uid = "550e8400-e29b-41d4-a716-446655440000"
        self.assertEqual(validate_provider_session_id(uid), uid)

    def test_uppercase_hex_is_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_provider_session_id("550E8400-E29B-41D4-A716-446655440000")

    def test_non_uuid_string_is_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_provider_session_id("not-a-uuid")

    def test_none_is_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_provider_session_id(None)

    def test_optional_returns_none_for_none(self) -> None:
        self.assertIsNone(optional_provider_session_id(None))

    def test_optional_delegates_to_validator(self) -> None:
        uid = "550e8400-e29b-41d4-a716-446655440000"
        self.assertEqual(optional_provider_session_id(uid), uid)


class TestAgentIdValidation(unittest.TestCase):
    """Validation of agent identifiers."""

    def test_32_hex_chars_is_accepted(self) -> None:
        aid = "a" * 32
        self.assertEqual(validate_agent_id(aid), aid)

    def test_short_id_is_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_agent_id("not-enough-chars")

    def test_non_hex_chars_are_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_agent_id("gg" * 16)


class TestAgentConfigDir(unittest.TestCase):
    """Per-agent CLAUDE_CONFIG_DIR resolution."""

    def test_resolves_correct_path(self) -> None:
        aid = "a" * 32
        expected = Path("/tmp/state/agents/" + aid + "/claude-config")
        self.assertEqual(agent_config_dir(Path("/tmp/state"), aid), expected)

    def test_rejects_traversal_in_agent_id(self) -> None:
        with self.assertRaises(ValidationError):
            agent_config_dir(Path("/tmp/state"), "../../../etc/passwd")

    def test_rejects_non_hex_agent_id(self) -> None:
        with self.assertRaises(ValidationError):
            agent_config_dir(Path("/tmp/state"), "not32hexchars!!!")

    def test_distinct_agents_produce_distinct_config_dirs(self) -> None:
        aid1 = "a" * 32
        aid2 = "b" * 32
        state = Path("/tmp/state")
        dir1 = agent_config_dir(state, aid1)
        dir2 = agent_config_dir(state, aid2)
        self.assertNotEqual(dir1, dir2)
        self.assertNotIn(str(Path.home() / ".claude"), str(dir1))
        self.assertNotIn(str(Path.home() / ".claude"), str(dir2))


class TestSessionIdentityValidation(unittest.TestCase):
    """Controller-owned session identity validation."""

    def test_returns_value_when_no_controller_session(self) -> None:
        uid = "550e8400-e29b-41d4-a716-446655440000"
        self.assertEqual(assert_session_id_matches(None, uid), uid)

    def test_matches_controller_expected_id(self) -> None:
        uid = "550e8400-e29b-41d4-a716-446655440000"
        self.assertEqual(assert_session_id_matches(uid, uid), uid)

    def test_rejects_mismatched_id(self) -> None:
        with self.assertRaises(ValidationError):
            assert_session_id_matches(
                "550e8400-e29b-41d4-a716-446655440000",
                "660e8400-e29b-41d4-a716-446655440001",
            )

    def test_rejects_none_returned_when_controller_expected(self) -> None:
        with self.assertRaises(ValidationError):
            assert_session_id_matches("550e8400-e29b-41d4-a716-446655440000", None)

    def test_rejects_invalid_format(self) -> None:
        with self.assertRaises(ValidationError):
            assert_session_id_matches(None, "not-a-uuid")


class TestClaudeCodeAdapterSessionCommands(unittest.TestCase):
    """Adapter invocation uses --session-id and --resume correctly."""

    def _make_adapter(
        self, runtime_config: ClaudeCodeRuntimeConfig | None = None
    ) -> ClaudeCodeAdapter:
        return ClaudeCodeAdapter("/fake/claude", runtime_config)

    def test_new_conversation_includes_session_id_flag(self) -> None:
        uid = "550e8400-e29b-41d4-a716-446655440000"
        config = ClaudeCodeRuntimeConfig(
            "http://127.0.0.1:31415", "fixture-token", session_id=uid
        )
        adapter = self._make_adapter(config)

        with patch("subprocess.Popen") as mock_popen:
            process = MagicMock()
            process.poll.return_value = 0
            process.communicate.return_value = (
                '{"result":"ok","session_id":"'
                + uid
                + '"}',
                "",
            )
            process.returncode = 0
            mock_popen.return_value = process

            request = _make_request("task-1", "corr-1")
            result = adapter.execute(request)

            self.assertEqual(result.outcome, ExecutionOutcome.SUCCEEDED)
            called_args = mock_popen.call_args[0][0]
            self.assertIn("--session-id", called_args)
            self.assertIn(uid, called_args)

    def test_continued_conversation_uses_resume_flag(self) -> None:
        uid = "550e8400-e29b-41d4-a716-446655440000"
        config = ClaudeCodeRuntimeConfig(
            "http://127.0.0.1:31415", "fixture-token"
        )
        adapter = self._make_adapter(config)

        with patch("subprocess.Popen") as mock_popen:
            process = MagicMock()
            process.poll.return_value = 0
            process.communicate.return_value = (
                '{"result":"ok","session_id":"'
                + uid
                + '"}',
                "",
            )
            process.returncode = 0
            mock_popen.return_value = process

            request = _make_request("task-2", "corr-2", continuation_session_id=uid)
            result = adapter.execute(request)

            self.assertEqual(result.outcome, ExecutionOutcome.SUCCEEDED)
            called_args = mock_popen.call_args[0][0]
            self.assertIn("--resume", called_args)
            self.assertIn(uid, called_args)
            self.assertNotIn("--session-id", called_args)

    def test_claude_config_dir_set_when_configured(self) -> None:
        aid = "a" * 32
        config_dir = Path("/tmp/agents/" + aid + "/claude-config")
        config = ClaudeCodeRuntimeConfig(
            "http://127.0.0.1:31415", "fixture-token", agent_config_dir=config_dir
        )
        adapter = self._make_adapter(config)

        with patch("subprocess.Popen") as mock_popen:
            process = MagicMock()
            process.poll.return_value = 0
            process.communicate.return_value = ('{"result":"ok"}', "")
            process.returncode = 0
            mock_popen.return_value = process

            request = _make_request("task-3", "corr-3")
            adapter.execute(request)

            _, kwargs = mock_popen.call_args
            env = kwargs["env"]
            self.assertEqual(env["CLAUDE_CONFIG_DIR"], str(config_dir))

    def test_claude_config_dir_not_set_when_not_configured(self) -> None:
        config = ClaudeCodeRuntimeConfig(
            "http://127.0.0.1:31415", "fixture-token"
        )
        adapter = self._make_adapter(config)

        with patch("subprocess.Popen") as mock_popen:
            process = MagicMock()
            process.poll.return_value = 0
            process.communicate.return_value = ('{"result":"ok"}', "")
            process.returncode = 0
            mock_popen.return_value = process

            request = _make_request("task-4", "corr-4")
            adapter.execute(request)

            _, kwargs = mock_popen.call_args
            env = kwargs["env"]
            self.assertNotIn("CLAUDE_CONFIG_DIR", env)

    def test_normalize_result_validates_session_id_on_success(self) -> None:
        uid = "550e8400-e29b-41d4-a716-446655440000"
        adapter = self._make_adapter(
            ClaudeCodeRuntimeConfig(
                "http://127.0.0.1:31415", "fixture-token", session_id=uid
            )
        )

        raw = ProviderRawExecution(
            provider_id="freellmapi",
            task_id="task-5",
            correlation_id="corr-5",
            outcome=ExecutionOutcome.SUCCEEDED,
            started_at=utc_now(),
            completed_at=utc_now(),
            exit_code=0,
            stdout='{"result":"ok","session_id":"' + uid + '"}',
            process_id=123,
        )
        request = _make_request("task-5", "corr-5")
        normalized = adapter.normalize_result(request, raw)

        self.assertEqual(normalized.session_id, uid)

    def test_normalize_result_rejects_session_id_mismatch(self) -> None:
        config = ClaudeCodeRuntimeConfig(
            "http://127.0.0.1:31415", "fixture-token",
            session_id="550e8400-e29b-41d4-a716-446655440000",
        )
        adapter = self._make_adapter(config)

        raw = ProviderRawExecution(
            provider_id="freellmapi",
            task_id="task-6",
            correlation_id="corr-6",
            outcome=ExecutionOutcome.SUCCEEDED,
            started_at=utc_now(),
            completed_at=utc_now(),
            exit_code=0,
            stdout='{"result":"ok","session_id":"660e8400-e29b-41d4-a716-446655440001"}',
            process_id=123,
        )
        request = _make_request(
            "task-6", "corr-6",
            continuation_session_id="550e8400-e29b-41d4-a716-446655440000",
        )
        with self.assertRaises(ValidationError):
            adapter.normalize_result(request, raw)

    def test_normalize_result_allows_non_success_without_validation(self) -> None:
        adapter = self._make_adapter(
            ClaudeCodeRuntimeConfig(
                "http://127.0.0.1:31415", "fixture-token",
                session_id="550e8400-e29b-41d4-a716-446655440000",
            )
        )

        raw = ProviderRawExecution(
            provider_id="freellmapi",
            task_id="task-7",
            correlation_id="corr-7",
            outcome=ExecutionOutcome.TIMEOUT,
            started_at=utc_now(),
            completed_at=utc_now(),
            exit_code=-1,
            stdout="",
        )
        request = _make_request(
            "task-7", "corr-7",
            continuation_session_id="550e8400-e29b-41d4-a716-446655440000",
        )
        normalized = adapter.normalize_result(request, raw)

        # No validation on non-success outcomes; the controller's known id
        # stands so the persistent session identity survives the attempt.
        self.assertEqual(
            normalized.session_id, "550e8400-e29b-41d4-a716-446655440000"
        )

    def test_runtime_config_rejects_traversal_in_agent_config_dir(self) -> None:
        with self.assertRaises(ValidationError):
            ClaudeCodeRuntimeConfig(
                "http://127.0.0.1:31415",
                "fixture-token",
                agent_config_dir=Path("../../etc"),
            )

    def test_runtime_config_accepts_valid_agent_config_dir(self) -> None:
        config = ClaudeCodeRuntimeConfig(
            "http://127.0.0.1:31415",
            "fixture-token",
            agent_config_dir=Path("/tmp/state/agents/aaaa/claude-config"),
        )
        self.assertEqual(
            config.agent_config_dir,
            Path("/tmp/state/agents/aaaa/claude-config"),
        )


class TestSessionIdHeader(unittest.TestCase):
    """Verify the documented session id header constant."""

    def test_header_constant(self) -> None:
        self.assertEqual(SESSION_ID_HEADER, "session_id")


class TestFreeLLMAPISessionAndIdentityHardening(ProjectCase):
    """Integration hardening tests for FreeLLMAPI provider sessions and durable identities."""

    def setUp(self) -> None:
        super().setUp()
        self.database = self.project / ".diamond" / "diamond.sqlite3"
        self.store = EventStore(self.database)
        self.spec = TaskSpec(TASK_ID, "Build foundation", Role.BUILDER, Provider.FREELLMAPI)
        self.store.create(self.spec, "create:1")
        self.packet = TaskPacket.from_task_spec(
            self.spec,
            "1" * 32,
            self.project,
            1,
            "1" * 64,
            "2" * 64,
            "3" * 64,
            SkillRegistry(()),
            (),
            OutputContract("text", (), 4096),
        )
        self.packet = replace(
            self.packet,
            provider_id="freellmapi",
            adapter_id="claude-code",
            execution_policy="read_only",
        )

    def _run_attempt(
        self,
        attempt: ExecutionAttempt,
        agent: AgentIdentity,
        session: AgentSession,
        mock_gateway: ProviderExecutionGateway,
        continuation_session_id: str | None = None,
        command_prefix: str = "run-test",
    ) -> tuple[ExecutionAttempt, NormalizedResult, ExecutionResult, EvidenceRecord]:
        if not self.store.provider_metadata_list():
            adapter = ClaudeCodeAdapter("/fake/claude")
            desc = ProviderDescriptor(
                "freellmapi",
                adapter.get_capabilities(),
                "/fake/claude",
                "claude-code",
                state=ProviderState.EXECUTION_AUTHORIZED,
                authorization=AuthorizationState.AUTHORIZED,
                verified_capabilities=adapter.get_capabilities().capabilities,
            )
            metadata = ProviderMetadataRecord.from_descriptor(desc, utc_now())
            self.store.register_provider_metadata(metadata, "cmd:freellmapi-meta")

        packet = replace(self.packet, task_id=attempt.task_id, attempt_id=attempt.attempt_id, task_revision=attempt.task_revision)
        context = PacketContext(
            packet.plan_revision,
            packet.plan_digest,
            packet.base_digest,
            packet.config_digest,
        )
        return asyncio.run(
            run_persisted(
                store=self.store,
                packet=packet,
                attempt=attempt,
                invocation=None,
                cwd=self.project.resolve(),
                owner="test-owner",
                command_prefix=command_prefix,
                registry=SkillRegistry(()),
                context=context,
                provider_gateway=mock_gateway,
                agent_id=agent.agent_id,
                session_id=session.session_id,
                agent_config_dir=agent_config_dir(self.store.database.parent, agent.agent_id, attempt.attempt_id),
                continuation_session_id=continuation_session_id,
            )
        )

    def _make_normalized_result(
        self,
        attempt_id: str,
        outcome: ExecutionOutcome,
        content: str,
        session_id: str | None = None,
        model: str = "claude-3-5-sonnet",
        diagnostics: tuple[str, ...] = (),
    ) -> NormalizedExecutionResult:
        provenance = ProviderProvenance(
            provider_id="freellmapi",
            provider_version="1.0.0",
            adapter_id="claude-code",
            adapter_contract_version="1.0",
            manifest_digest="a" * 64,
            source="test",
        )
        return NormalizedExecutionResult(
            provider_id="freellmapi",
            task_id=self.spec.task_id,
            correlation_id=attempt_id,
            outcome=outcome,
            content=content,
            reported_model=model,
            session_id=session_id,
            structured_output_json=None,
            events=(),
            artifacts=(),
            diagnostics=diagnostics,
            provenance=provenance,
            process_id=1234,
        )

    def test_first_execution_creates_new_session_without_resume(self) -> None:
        """First execution creates a new provider session without attempting to resume."""
        agent = _resolve_or_register_agent(self.store, self.packet, "cmd:first")
        session = _resolve_or_create_session(self.store, agent, self.packet, "cmd:first")
        self.assertIsNone(session.provider_session_id)

        adapter = ClaudeCodeAdapter("/fake/claude")
        runtime_cfg = ClaudeCodeRuntimeConfig("http://127.0.0.1:31415", "test-token")
        adapter._runtime_config = runtime_cfg

        req = TaskExecutionRequest(
            task_id=self.spec.task_id,
            correlation_id="corr-1",
            input_text="build something",
            requirements=TaskRequirements(),
            execution_mode=ExecutionMode.ONE_SHOT,
            timeout_seconds=30,
            continuation_session_id=session.provider_session_id,
            execution_policy=ExecutionPolicy(ExecutionPolicyMode.READ_ONLY, str(self.project)),
            agent_id=agent.agent_id,
            session_id=session.session_id,
        )

        provider_uuid = "550e8400-e29b-41d4-a716-446655440000"
        with patch("subprocess.Popen") as mock_popen:
            proc = MagicMock()
            proc.poll.return_value = 0
            proc.communicate.return_value = (
                json.dumps({"result": "done", "session_id": provider_uuid}),
                "",
            )
            proc.returncode = 0
            mock_popen.return_value = proc

            raw = adapter.execute(req)
            called_args = mock_popen.call_args[0][0]
            self.assertNotIn("--resume", called_args)

            normalized = adapter.normalize_result(req, raw)
            self.assertEqual(normalized.session_id, provider_uuid)

            # Persist confirmed session ID
            updated_session = self.store.update_session_provider_session_id(
                session.session_id, normalized.session_id, "cmd:update"
            )
            self.assertEqual(updated_session.provider_session_id, provider_uuid)

            persisted_sessions = self.store.agent_sessions(task_id=self.spec.task_id)
            self.assertEqual(len(persisted_sessions), 1)
            self.assertEqual(persisted_sessions[0].provider_session_id, provider_uuid)

    def test_successful_first_execution_persists_validated_provider_session_id(self) -> None:
        """Successful first execution through run_persisted persists the validated provider session ID."""
        agent = _resolve_or_register_agent(self.store, self.packet, "cmd:real-first")
        session = _resolve_or_create_session(self.store, agent, self.packet, "cmd:real-first")
        self.assertIsNone(session.provider_session_id)

        confirmed_uuid = "550e8400-e29b-41d4-a716-446655440000"
        attempt = ExecutionAttempt(
            "1" * 32, self.spec.task_id, 1, Role.BUILDER, Provider.FREELLMAPI,
            "/fake/claude", self.packet.workspace_root, AttemptStatus.INTENDED, utc_now()
        )

        mock_gateway = MagicMock(spec=ProviderExecutionGateway)
        mock_gateway.execute.return_value = self._make_normalized_result(
            attempt.attempt_id,
            ExecutionOutcome.SUCCEEDED,
            json.dumps({"result": "success", "session_id": confirmed_uuid}),
            session_id=confirmed_uuid,
        )

        completed, result, execution, evidence = self._run_attempt(
            attempt, agent, session, mock_gateway, continuation_session_id=session.provider_session_id, command_prefix="cmd:run-first"
        )
        self.assertEqual(completed.status, AttemptStatus.SUCCEEDED)
        self.assertEqual(completed.provider_session_id, confirmed_uuid)

        # Store confirms persisted provider session ID
        persisted_session = self.store.agent_session(session.session_id)
        self.assertEqual(persisted_session.provider_session_id, confirmed_uuid)

    def test_failed_execution_never_persists_unconfirmed_provider_session_id(self) -> None:
        """Failed execution through run_persisted never persists an unconfirmed provider session ID."""
        agent = _resolve_or_register_agent(self.store, self.packet, "cmd:real-fail")
        session = _resolve_or_create_session(self.store, agent, self.packet, "cmd:real-fail")
        self.assertIsNone(session.provider_session_id)

        unconfirmed_uuid = "660e8400-e29b-41d4-a716-446655440001"
        attempt = ExecutionAttempt(
            "2" * 32, self.spec.task_id, 1, Role.BUILDER, Provider.FREELLMAPI,
            "/fake/claude", self.packet.workspace_root, AttemptStatus.INTENDED, utc_now()
        )

        mock_gateway = MagicMock(spec=ProviderExecutionGateway)
        mock_gateway.execute.return_value = self._make_normalized_result(
            attempt.attempt_id,
            ExecutionOutcome.FAILED,
            "failure details",
            session_id=unconfirmed_uuid,
        )

        completed, result, execution, evidence = self._run_attempt(
            attempt, agent, session, mock_gateway, continuation_session_id=session.provider_session_id, command_prefix="cmd:run-fail"
        )
        self.assertEqual(completed.status, AttemptStatus.FAILED)

        # Provider session ID must remain None in store
        persisted_session = self.store.agent_session(session.session_id)
        self.assertIsNone(persisted_session.provider_session_id)

    def test_session_persistence_failure_is_visible_and_cannot_lead_to_silent_reuse(self) -> None:
        """Session persistence failure raises ExecutionGuardError and prevents silent reuse of unreconciled session."""
        agent = _resolve_or_register_agent(self.store, self.packet, "cmd:store-fail")
        session = _resolve_or_create_session(self.store, agent, self.packet, "cmd:store-fail")
        self.assertIsNone(session.provider_session_id)

        confirmed_uuid = "550e8400-e29b-41d4-a716-446655440000"
        attempt = ExecutionAttempt(
            "3" * 32, self.spec.task_id, 1, Role.BUILDER, Provider.FREELLMAPI,
            "/fake/claude", self.packet.workspace_root, AttemptStatus.INTENDED, utc_now()
        )

        mock_gateway = MagicMock(spec=ProviderExecutionGateway)
        mock_gateway.execute.return_value = self._make_normalized_result(
            attempt.attempt_id,
            ExecutionOutcome.SUCCEEDED,
            "done",
            session_id=confirmed_uuid,
        )

        with patch.object(self.store, "update_session_provider_session_id", side_effect=StorageError("simulated disk error")):
            with self.assertRaises(ExecutionGuardError) as ctx:
                self._run_attempt(
                    attempt, agent, session, mock_gateway, continuation_session_id=session.provider_session_id, command_prefix="cmd:run-err"
                )
            self.assertIn("failed to persist confirmed provider session id", str(ctx.exception))

        # The unreconciled session cannot be reused: its status is marked FAILED
        persisted_session = self.store.agent_session(session.session_id)
        self.assertEqual(persisted_session.status, AgentSessionStatus.FAILED)

        # Resolving session now will NOT silently reuse the unreconciled failed session
        next_session = _resolve_or_create_session(self.store, agent, self.packet, "cmd:next-session")
        self.assertNotEqual(next_session.session_id, session.session_id)

    def test_subsequent_execution_resumes_only_confirmed_provider_session(self) -> None:
        """Subsequent execution passes continuation_session_id with the confirmed provider session ID."""
        agent = _resolve_or_register_agent(self.store, self.packet, "cmd:sub")
        session = _resolve_or_create_session(self.store, agent, self.packet, "cmd:sub")
        confirmed_uuid = "550e8400-e29b-41d4-a716-446655440000"

        # First run confirms session
        att1 = ExecutionAttempt(
            "4" * 32, self.spec.task_id, 1, Role.BUILDER, Provider.FREELLMAPI,
            "/fake/claude", self.packet.workspace_root, AttemptStatus.INTENDED, utc_now()
        )
        gw1 = MagicMock(spec=ProviderExecutionGateway)
        gw1.execute.return_value = self._make_normalized_result(
            att1.attempt_id,
            ExecutionOutcome.SUCCEEDED,
            "ok",
            session_id=confirmed_uuid,
        )
        self._run_attempt(att1, agent, session, gw1, continuation_session_id=None, command_prefix="cmd:sub1")

        # Second run resumes confirmed session
        t = self.store.get(self.spec.task_id)
        packet2 = replace(self.packet, task_revision=t.revision, attempt_id="5" * 32)
        resumed_session = _resolve_or_create_session(self.store, agent, packet2, "cmd:sub2")
        self.assertEqual(resumed_session.session_id, session.session_id)
        self.assertEqual(resumed_session.provider_session_id, confirmed_uuid)

        att2 = ExecutionAttempt(
            "5" * 32, self.spec.task_id, t.revision, Role.BUILDER, Provider.FREELLMAPI,
            "/fake/claude", self.packet.workspace_root, AttemptStatus.INTENDED, utc_now()
        )
        gw2 = MagicMock(spec=ProviderExecutionGateway)
        gw2.execute.return_value = self._make_normalized_result(
            att2.attempt_id,
            ExecutionOutcome.SUCCEEDED,
            "continued",
            session_id=confirmed_uuid,
        )
        self._run_attempt(att2, agent, resumed_session, gw2, continuation_session_id=resumed_session.provider_session_id, command_prefix="cmd:sub2-run")

        # Verify gw2 was called with continuation_session_id == confirmed_uuid
        self.assertEqual(gw2.execute.call_count, 1)
        req_passed = gw2.execute.call_args[0][1]
        self.assertEqual(req_passed.continuation_session_id, confirmed_uuid)

    def test_storage_failure_prevents_provider_execution(self) -> None:
        """Storage failure in identity resolution raises ExecutionGuardError and prevents provider execution."""
        mock_store = MagicMock(spec=EventStore)
        mock_store._database_present.return_value = False

        with patch("subprocess.Popen") as mock_popen:
            with self.assertRaises(ExecutionGuardError):
                _resolve_or_register_agent(mock_store, self.packet, "cmd:storage_fail")
            with self.assertRaises(ExecutionGuardError):
                _resolve_or_create_session(mock_store, MagicMock(), self.packet, "cmd:storage_fail")
            mock_popen.assert_not_called()

    def test_concurrent_attempts_isolation(self) -> None:
        """Concurrent attempts do not mix agent ID, internal session ID, config dir, or IPC details."""
        runtime = ClaudeCodeRuntimeConfig("http://127.0.0.1:31415", "fixture-token")
        adapter = ClaudeCodeAdapter("/fake/claude", runtime)

        dir_a = self.project / ".diamond" / "agents" / ("1" * 32) / "claude-config"
        dir_b = self.project / ".diamond" / "agents" / ("2" * 32) / "claude-config"
        sock_a = Path("/tmp/ipc-a.sock")
        sock_b = Path("/tmp/ipc-b.sock")

        req_a = TaskExecutionRequest(
            task_id="task-a",
            correlation_id="corr-a",
            input_text="prompt a",
            requirements=TaskRequirements(),
            execution_mode=ExecutionMode.ONE_SHOT,
            timeout_seconds=30,
            execution_policy=ExecutionPolicy(ExecutionPolicyMode.READ_ONLY, str(self.project)),
            agent_id="1" * 32,
            session_id="a" * 32,
            agent_config_dir=dir_a,
            ipc_socket_path=sock_a,
            ipc_capability="cap-a",
        )
        req_b = TaskExecutionRequest(
            task_id="task-b",
            correlation_id="corr-b",
            input_text="prompt b",
            requirements=TaskRequirements(),
            execution_mode=ExecutionMode.ONE_SHOT,
            timeout_seconds=30,
            execution_policy=ExecutionPolicy(ExecutionPolicyMode.READ_ONLY, str(self.project)),
            agent_id="2" * 32,
            session_id="b" * 32,
            agent_config_dir=dir_b,
            ipc_socket_path=sock_b,
            ipc_capability="cap-b",
        )

        with patch("subprocess.Popen") as mock_popen:
            def fake_popen(*args, **kwargs):
                proc = MagicMock()
                proc.poll.return_value = 0
                proc.communicate.return_value = ('{"result":"ok","session_id":"550e8400-e29b-41d4-a716-446655440000"}', "")
                proc.returncode = 0
                return proc
            mock_popen.side_effect = fake_popen

            results: dict[str, Any] = {}
            t_a = threading.Thread(target=lambda: results.update(a=adapter.execute(req_a)))
            t_b = threading.Thread(target=lambda: results.update(b=adapter.execute(req_b)))
            t_a.start()
            t_b.start()
            t_a.join(timeout=5)
            t_b.join(timeout=5)

            self.assertIn("a", results)
            self.assertIn("b", results)

            settings_file_a = (dir_a / "attempts" / "corr-a" / "settings.json") if (dir_a / "attempts" / "corr-a" / "settings.json").exists() else (dir_a / "settings.json")
            settings_file_b = (dir_b / "attempts" / "corr-b" / "settings.json") if (dir_b / "attempts" / "corr-b" / "settings.json").exists() else (dir_b / "settings.json")
            settings_a = json.loads(settings_file_a.read_text(encoding="utf-8"))
            settings_b = json.loads(settings_file_b.read_text(encoding="utf-8"))

            self.assertEqual(settings_a["env"]["DIAMOND_AGENT_ID"], "1" * 32)
            self.assertEqual(settings_a["env"]["DIAMOND_SESSION_ID"], "a" * 32)
            self.assertEqual(settings_a["env"]["DIAMOND_TASK_ID"], "task-a")
            self.assertEqual(settings_a["env"]["DIAMOND_ATTEMPT_ID"], "corr-a")
            self.assertEqual(settings_a["env"]["DIAMOND_IPC_SOCKET_PATH"], str(sock_a))
            self.assertEqual(settings_a["env"]["DIAMOND_POLICY_CAPABILITY"], "cap-a")

            self.assertEqual(settings_b["env"]["DIAMOND_AGENT_ID"], "2" * 32)
            self.assertEqual(settings_b["env"]["DIAMOND_SESSION_ID"], "b" * 32)
            self.assertEqual(settings_b["env"]["DIAMOND_TASK_ID"], "task-b")
            self.assertEqual(settings_b["env"]["DIAMOND_ATTEMPT_ID"], "corr-b")
            self.assertEqual(settings_b["env"]["DIAMOND_IPC_SOCKET_PATH"], str(sock_b))
            self.assertEqual(settings_b["env"]["DIAMOND_POLICY_CAPABILITY"], "cap-b")

    def test_concurrent_attempts_same_agent_isolation(self) -> None:
        """Two concurrent attempts of the SAME agent do not overwrite each other's settings or IPC details."""
        runtime = ClaudeCodeRuntimeConfig("http://127.0.0.1:31415", "fixture-token")
        adapter = ClaudeCodeAdapter("/fake/claude", runtime)

        same_agent_id = "1" * 32
        same_session_id = "a" * 32
        base_dir = self.project / ".diamond" / "agents" / same_agent_id / "claude-config"
        sock_a = Path("/tmp/ipc-same-a.sock")
        sock_b = Path("/tmp/ipc-same-b.sock")

        req_a = TaskExecutionRequest(
            task_id="task-1",
            correlation_id="corr-a",
            input_text="prompt a",
            requirements=TaskRequirements(),
            execution_mode=ExecutionMode.ONE_SHOT,
            timeout_seconds=30,
            execution_policy=ExecutionPolicy(ExecutionPolicyMode.READ_ONLY, str(self.project)),
            agent_id=same_agent_id,
            session_id=same_session_id,
            agent_config_dir=base_dir,
            ipc_socket_path=sock_a,
            ipc_capability="cap-a",
        )
        req_b = TaskExecutionRequest(
            task_id="task-1",
            correlation_id="corr-b",
            input_text="prompt b",
            requirements=TaskRequirements(),
            execution_mode=ExecutionMode.ONE_SHOT,
            timeout_seconds=30,
            execution_policy=ExecutionPolicy(ExecutionPolicyMode.READ_ONLY, str(self.project)),
            agent_id=same_agent_id,
            session_id=same_session_id,
            agent_config_dir=base_dir,
            ipc_socket_path=sock_b,
            ipc_capability="cap-b",
        )

        with patch("subprocess.Popen") as mock_popen:
            def fake_popen(*args, **kwargs):
                proc = MagicMock()
                proc.poll.return_value = 0
                proc.communicate.return_value = ('{"result":"ok","session_id":"550e8400-e29b-41d4-a716-446655440000"}', "")
                proc.returncode = 0
                return proc
            mock_popen.side_effect = fake_popen

            results: dict[str, Any] = {}
            t_a = threading.Thread(target=lambda: results.update(a=adapter.execute(req_a)))
            t_b = threading.Thread(target=lambda: results.update(b=adapter.execute(req_b)))
            t_a.start()
            t_b.start()
            t_a.join(timeout=5)
            t_b.join(timeout=5)

            self.assertIn("a", results)
            self.assertIn("b", results)

            # Both attempts wrote isolated settings without collision
            settings_file_a = base_dir / "attempts" / "corr-a" / "settings.json"
            settings_file_b = base_dir / "attempts" / "corr-b" / "settings.json"
            self.assertTrue(settings_file_a.exists())
            self.assertTrue(settings_file_b.exists())

            settings_a = json.loads(settings_file_a.read_text(encoding="utf-8"))
            settings_b = json.loads(settings_file_b.read_text(encoding="utf-8"))

            self.assertEqual(settings_a["env"]["DIAMOND_AGENT_ID"], same_agent_id)
            self.assertEqual(settings_a["env"]["DIAMOND_SESSION_ID"], same_session_id)
            self.assertEqual(settings_a["env"]["DIAMOND_TASK_ID"], "task-1")
            self.assertEqual(settings_a["env"]["DIAMOND_ATTEMPT_ID"], "corr-a")
            self.assertEqual(settings_a["env"]["DIAMOND_IPC_SOCKET_PATH"], str(sock_a))
            self.assertEqual(settings_a["env"]["DIAMOND_POLICY_CAPABILITY"], "cap-a")

            self.assertEqual(settings_b["env"]["DIAMOND_AGENT_ID"], same_agent_id)
            self.assertEqual(settings_b["env"]["DIAMOND_SESSION_ID"], same_session_id)
            self.assertEqual(settings_b["env"]["DIAMOND_TASK_ID"], "task-1")
            self.assertEqual(settings_b["env"]["DIAMOND_ATTEMPT_ID"], "corr-b")
            self.assertEqual(settings_b["env"]["DIAMOND_IPC_SOCKET_PATH"], str(sock_b))
            self.assertEqual(settings_b["env"]["DIAMOND_POLICY_CAPABILITY"], "cap-b")

    def test_idempotent_identity_recovery_cannot_select_unrelated_agent_or_session(self) -> None:
        """Idempotent recovery does not select an unrelated agent or session with mismatched fields."""
        other_agent = self.store.register_agent(
            agent_id="9" * 32,
            agent_name="reviewer-agent",
            role=Role.REVIEWER,
            provider=Provider.FREELLMAPI,
            adapter_id="claude-code",
            task_id=self.spec.task_id,
            command_id="cmd:setup-other",
        )
        self.store.create_agent_session(
            session_id="8" * 32,
            agent_id=other_agent.agent_id,
            provider=Provider.FREELLMAPI,
            adapter_id="claude-code",
            command_id="cmd:setup-session-other",
        )

        with patch.object(self.store, "register_agent", side_effect=ConflictError("simulated conflict")):
            with self.assertRaises(ExecutionGuardError):
                _resolve_or_register_agent(self.store, self.packet, "cmd:conflict")

        matching_agent = self.store.register_agent(
            agent_id="7" * 32,
            agent_name="builder-agent",
            role=Role.BUILDER,
            provider=Provider.FREELLMAPI,
            adapter_id="claude-code",
            task_id=self.spec.task_id,
            command_id="cmd:setup-matching",
        )

        with patch.object(self.store, "create_agent_session", side_effect=ConflictError("simulated session conflict")):
            with self.assertRaises(ExecutionGuardError):
                _resolve_or_create_session(self.store, matching_agent, self.packet, "cmd:session-conflict")

    def test_exclusive_provider_and_adapter_execution_boundary(self) -> None:
        """Accepted launches with providers or adapters other than FreeLLMAPI/claude-code are rejected."""
        adapter = ClaudeCodeAdapter("/fake/claude")
        registry = ProviderRegistry()
        registry.register(adapter.get_capabilities(), "/fake/claude", "claude-code", adapter)

        runtime = OrchestrationRuntime(
            registry=registry,
            provider_gateway=ProviderExecutionGateway(registry),
            lifecycle=OrchestrationLifecycle(),
        )
        runtime.lifecycle.ipc_context = MagicMock(ipc_socket_path=Path("/tmp/bootstrap.sock"))

        # 1. Unapproved provider: "codex"
        bad_task = TaskSpec("c" * 32, "bad provider", Role.BUILDER, Provider.CODEX)
        self.store.create(bad_task, "create:bad1")
        bad_packet = TaskPacket.from_task_spec(
            bad_task, "d" * 32, self.project, 1,
            "1" * 64, "2" * 64, "3" * 64,
            SkillRegistry(()), (), OutputContract("text", (), 4096),
        )
        bad_packet = replace(bad_packet, provider_id="codex", adapter_id="claude-code", execution_policy="read_only")
        codex_manifest = replace(adapter.get_capabilities(), provider_id="codex")
        codex_desc = ProviderDescriptor(
            "codex",
            codex_manifest,
            "/fake/claude",
            "claude-code",
            state=ProviderState.EXECUTION_AUTHORIZED,
            authorization=AuthorizationState.AUTHORIZED,
        )
        codex_metadata = ProviderMetadataRecord.from_descriptor(codex_desc, utc_now())
        self.store.register_provider_metadata(codex_metadata, "cmd:codex-meta")
        accepted_bad = self.store.accept_packet(bad_packet, codex_metadata, "accept:bad1")
        descriptor_bad = DeclarativeLaunch("c" * 32, "codex", "claude-code", accepted_bad.accepted_packet_id)

        with self.assertRaises(ExecutionGuardError) as ctx:
            _trusted_launches({"c" * 32: bad_task}, {"c" * 32: descriptor_bad}, self.store, runtime, "owner", 1)
        self.assertIn("exclusive provider violation", str(ctx.exception))

        # 2. Unapproved adapter: "generic-cli"
        bad_task2 = TaskSpec("e" * 32, "bad adapter", Role.BUILDER, Provider.FREELLMAPI)
        self.store.create(bad_task2, "create:bad2")
        bad_packet2 = TaskPacket.from_task_spec(
            bad_task2, "f" * 32, self.project, 1,
            "1" * 64, "2" * 64, "3" * 64,
            SkillRegistry(()), (), OutputContract("text", (), 4096),
        )
        bad_packet2 = replace(bad_packet2, provider_id="freellmapi", adapter_id="generic-cli", execution_policy="read_only")
        generic_desc = ProviderDescriptor(
            "freellmapi",
            adapter.get_capabilities(),
            "/fake/claude",
            "generic-cli",
            state=ProviderState.EXECUTION_AUTHORIZED,
            authorization=AuthorizationState.AUTHORIZED,
            verified_capabilities=adapter.get_capabilities().capabilities,
        )
        generic_metadata = ProviderMetadataRecord.from_descriptor(generic_desc, utc_now())
        self.store.register_provider_metadata(generic_metadata, "cmd:generic-meta")
        accepted_bad2 = self.store.accept_packet(bad_packet2, generic_metadata, "accept:bad2")
        descriptor_bad2 = DeclarativeLaunch("e" * 32, "freellmapi", "generic-cli", accepted_bad2.accepted_packet_id)

        with self.assertRaises(ExecutionGuardError) as ctx:
            _trusted_launches({"e" * 32: bad_task2}, {"e" * 32: descriptor_bad2}, self.store, runtime, "owner", 1)
        self.assertIn("exclusive adapter violation", str(ctx.exception))

        # 3. Production rejection of synthetic-cli (no synthetic exemption in production)
        bad_task3 = TaskSpec("1" * 32, "synthetic test in production", Role.BUILDER, Provider.FREELLMAPI)
        self.store.create(bad_task3, "create:bad3")
        bad_packet3 = TaskPacket.from_task_spec(
            bad_task3, "2" * 32, self.project, 1,
            "1" * 64, "2" * 64, "3" * 64,
            SkillRegistry(()), (), OutputContract("text", (), 4096),
        )
        bad_packet3 = replace(bad_packet3, provider_id="synthetic-cli", adapter_id="claude-code", execution_policy="read_only")
        synthetic_desc = ProviderDescriptor(
            "synthetic-cli",
            replace(adapter.get_capabilities(), provider_id="synthetic-cli"),
            "/fake/claude",
            "claude-code",
            state=ProviderState.EXECUTION_AUTHORIZED,
            authorization=AuthorizationState.AUTHORIZED,
        )
        synthetic_metadata = ProviderMetadataRecord.from_descriptor(synthetic_desc, utc_now())
        self.store.register_provider_metadata(synthetic_metadata, "cmd:synthetic-meta")
        accepted_bad3 = self.store.accept_packet(bad_packet3, synthetic_metadata, "accept:bad3")
        descriptor_bad3 = DeclarativeLaunch("1" * 32, "synthetic-cli", "claude-code", accepted_bad3.accepted_packet_id)

        with self.assertRaises(ExecutionGuardError) as ctx:
            _trusted_launches({"1" * 32: bad_task3}, {"1" * 32: descriptor_bad3}, self.store, runtime, "owner", 1)
        self.assertIn("exclusive provider violation", str(ctx.exception))

    def test_crash_recovery_window_unreconciled_session_never_reused(self) -> None:
        """When an attempt succeeds but the process crashes before provider_session_id is persisted,
        recovery handles this cleanly and never reuses the unreconciled session."""
        agent = _resolve_or_register_agent(self.store, self.packet, "cmd:agent-1")
        # Step 1: Session is created initially without provider_session_id (None)
        unreconciled_session = _resolve_or_create_session(self.store, agent, self.packet, "cmd:sess-1")
        self.assertIsNone(unreconciled_session.provider_session_id)

        # Step 2: Attempt succeeds in execution, but process crash occurs before provider_session_id is persisted
        attempt_id = "9" * 32
        attempt = ExecutionAttempt(
            attempt_id, self.spec.task_id, 1, Role.BUILDER, Provider.FREELLMAPI,
            "/fake/claude", self.packet.workspace_root, AttemptStatus.INTENDED, utc_now(),
        )
        mock_gateway = MagicMock(spec=ProviderExecutionGateway)
        mock_gateway.execute.return_value = self._make_normalized_result(
            attempt_id,
            ExecutionOutcome.SUCCEEDED,
            json.dumps({"result": "success", "session_id": "550e8400-e29b-41d4-a716-446655440000"}),
            session_id="550e8400-e29b-41d4-a716-446655440000",
        )
        with patch.object(self.store, "update_session_provider_session_id", side_effect=StorageError("simulated crash before session persistence")):
            with self.assertRaises(ExecutionGuardError):
                self._run_attempt(
                    attempt, agent, unreconciled_session, mock_gateway,
                    continuation_session_id=unreconciled_session.provider_session_id,
                    command_prefix="cmd:crash-run",
                )

        # Step 3: Verify the crash state in the store:
        # The attempt in store succeeded, but unreconciled_session has provider_session_id = None
        attempts = self.store.attempts(self.spec.task_id)
        self.assertTrue(any(att.status is AttemptStatus.SUCCEEDED for att in attempts))
        current_sessions = self.store.agent_sessions(task_id=self.spec.task_id)
        self.assertIsNone(current_sessions[0].provider_session_id)

        # Step 4: System recovery runs. _resolve_or_create_session detects that an attempt completed
        # SUCCEEDED on this task but this session has no confirmed provider_session_id, so it never
        # reuses it. It must create a fresh session.
        recovery_packet = replace(self.packet, attempt_id="8" * 32)
        recovered_session = _resolve_or_create_session(self.store, agent, recovery_packet, "cmd:recovery-sess")

        self.assertNotEqual(recovered_session.session_id, unreconciled_session.session_id)
        self.assertIsNone(recovered_session.provider_session_id)
        self.assertEqual(recovered_session.agent_id, agent.agent_id)

    def test_dual_persistence_failure_session_quarantine_enforced(self) -> None:
        """Dual persistence failure of provider session ID and session quarantine status
        preserves failure visibility, leaves session ineligible across tasks and restarts,
        and never leaks stale session IDs to subsequent executions."""
        # A. Existing session has provider_session_id P_old
        agent = _resolve_or_register_agent(self.store, self.packet, "cmd:agent-dual")
        session = _resolve_or_create_session(self.store, agent, self.packet, "cmd:sess-dual")
        p_old = "550e8400-e29b-41d4-a716-446655440000"

        att1 = ExecutionAttempt(
            "1" * 32, self.spec.task_id, 1, Role.BUILDER, Provider.FREELLMAPI,
            "/fake/claude", self.packet.workspace_root, AttemptStatus.INTENDED, utc_now(),
        )
        gw1 = MagicMock(spec=ProviderExecutionGateway)
        gw1.execute.return_value = self._make_normalized_result(
            att1.attempt_id, ExecutionOutcome.SUCCEEDED, "init ok", session_id=p_old,
        )
        self._run_attempt(att1, agent, session, gw1, continuation_session_id=None, command_prefix="cmd:att1")

        persisted_session = self.store.agent_session(session.session_id)
        self.assertEqual(persisted_session.provider_session_id, p_old)
        self.assertEqual(persisted_session.status, AgentSessionStatus.ACTIVE)

        # Verify durable attempt-session binding was registered
        bound_attempts = self.store.session_attempts(session.session_id)
        self.assertEqual(len(bound_attempts), 1)
        self.assertEqual(bound_attempts[0].attempt_id, att1.attempt_id)
        self.assertEqual(self.store.attempt_session_id(att1.attempt_id), session.session_id)

        # B. A continuation returns P_new
        p_new = "550e8400-e29b-41d4-a716-446655440001"
        t = self.store.get(self.spec.task_id)
        att2 = ExecutionAttempt(
            "2" * 32, self.spec.task_id, t.revision, Role.BUILDER, Provider.FREELLMAPI,
            "/fake/claude", self.packet.workspace_root, AttemptStatus.INTENDED, utc_now(),
        )
        gw2 = MagicMock(spec=ProviderExecutionGateway)
        gw2.execute.return_value = self._make_normalized_result(
            att2.attempt_id, ExecutionOutcome.SUCCEEDED, "continuation ok", session_id=p_new,
        )

        # C & D. Injected dual failure: update_session_provider_session_id AND update_session_status fail
        with patch.object(self.store, "update_session_provider_session_id",
                          side_effect=ConflictError(f"session already has provider_session_id {p_old!r}")), \
             patch.object(self.store, "update_session_status",
                          side_effect=StorageError("secondary quarantine write failed")):
            with self.assertRaises(ExecutionGuardError) as ctx:
                self._run_attempt(
                    att2, agent, session, gw2,
                    continuation_session_id=session.provider_session_id,
                    command_prefix="cmd:att2",
                )
            # Verify both exceptions are visible in the diagnostic
            err_msg = str(ctx.exception)
            self.assertIn(f"session already has provider_session_id '{p_old}'", err_msg)
            self.assertIn("secondary quarantine write failed", err_msg)

        # Verify actual persisted attempt and session state:
        # Attempt 2 is committed as SUCCEEDED with p_new
        attempts = self.store.attempts(self.spec.task_id)
        att2_persisted = [a for a in attempts if a.attempt_id == att2.attempt_id][0]
        self.assertEqual(att2_persisted.status, AttemptStatus.SUCCEEDED)
        self.assertEqual(att2_persisted.provider_session_id, p_new)

        # In store, session still has status ACTIVE and p_old (because both updates failed)
        stale_session = self.store.agent_session(session.session_id)
        self.assertEqual(stale_session.status, AgentSessionStatus.ACTIVE)
        self.assertEqual(stale_session.provider_session_id, p_old)

        # Durable binding links attempt 2 to the session
        session_atts = self.store.session_attempts(session.session_id)
        self.assertEqual(len(session_atts), 2)
        self.assertEqual(self.store.attempt_session_id(att2.attempt_id), session.session_id)

        # Verify the associated session becomes ineligible for reuse on the same task
        pkt_retry = replace(self.packet, task_revision=t.revision, attempt_id="3" * 32)
        sess_retry = _resolve_or_create_session(self.store, agent, pkt_retry, "cmd:retry")
        self.assertNotEqual(sess_retry.session_id, session.session_id)
        self.assertIsNone(sess_retry.provider_session_id)

        # Verify a different task (task-2) assigned to the same agent cannot reuse it
        task2_id = "2" * 32
        spec2 = replace(self.spec, task_id=task2_id)
        self.store.create(spec2, "cmd:create-task2")
        pkt_task2 = replace(self.packet, task_id=task2_id, attempt_id="4" * 32, task_revision=1)
        sess_task2 = _resolve_or_create_session(self.store, agent, pkt_task2, "cmd:task2")
        self.assertNotEqual(sess_task2.session_id, session.session_id)
        self.assertIsNone(sess_task2.provider_session_id)

        # Verify a third task (task-3) cannot reuse it either
        task3_id = "3" * 32
        spec3 = replace(self.spec, task_id=task3_id)
        self.store.create(spec3, "cmd:create-task3")
        pkt_task3 = replace(self.packet, task_id=task3_id, attempt_id="5" * 32, task_revision=1)
        sess_task3 = _resolve_or_create_session(self.store, agent, pkt_task3, "cmd:task3")
        self.assertNotEqual(sess_task3.session_id, session.session_id)
        self.assertIsNone(sess_task3.provider_session_id)

        # Verify recreating the runtime / store (restart) does not restore eligibility
        reopened_store = EventStore(self.store.database)
        reopened_agent = reopened_store.agent_identity(agent.agent_id)
        reopened_sess = _resolve_or_create_session(reopened_store, reopened_agent, pkt_task2, "cmd:restart")
        self.assertNotEqual(reopened_sess.session_id, session.session_id)
        self.assertIsNone(reopened_sess.provider_session_id)

        # Verify stale p_old value is never passed into a new ProviderExecutionRequest
        # and new session starts with continuation_session_id=None
        att_fresh = ExecutionAttempt(
            "4" * 32, task2_id, 1, Role.BUILDER, Provider.FREELLMAPI,
            "/fake/claude", self.packet.workspace_root, AttemptStatus.INTENDED, utc_now(),
        )
        gw_fresh = MagicMock(spec=ProviderExecutionGateway)
        gw_fresh.execute.return_value = self._make_normalized_result(
            att_fresh.attempt_id, ExecutionOutcome.SUCCEEDED, "fresh ok", session_id="550e8400-e29b-41d4-a716-446655440003",
        )
        self._run_attempt(
            att_fresh, agent, sess_task2, gw_fresh,
            continuation_session_id=sess_task2.provider_session_id,
            command_prefix="cmd:fresh",
        )
        req_passed = gw_fresh.execute.call_args[0][1]
        self.assertIsNone(req_passed.continuation_session_id)
        self.assertNotEqual(req_passed.continuation_session_id, p_old)
        self.assertNotEqual(req_passed.continuation_session_id, p_new)

    def test_reconciliation_query_failure_rejects_session_reuse(self) -> None:
        """When the authoritative reconciliation query fails or raises an error,
        _resolve_or_create_session fails closed and never reuses the unverified session."""
        agent = _resolve_or_register_agent(self.store, self.packet, "cmd:agent-query-fail")
        session = _resolve_or_create_session(self.store, agent, self.packet, "cmd:sess-query-fail")

        # Mock session_attempts to simulate database error / corruption during query
        with patch.object(self.store, "session_attempts", side_effect=StorageError("disk read error")):
            next_session = _resolve_or_create_session(self.store, agent, self.packet, "cmd:retry-query-fail")
            # Must NOT reuse the existing session when reconciliation data cannot be retrieved
            self.assertNotEqual(next_session.session_id, session.session_id)
            self.assertIsNone(next_session.provider_session_id)

        # Also verify when store lacks session_attempts entirely (unsupported / legacy store)
        mock_legacy_store = MagicMock(spec=EventStore)
        mock_legacy_store._database_present.return_value = True
        mock_legacy_store.agent_sessions.return_value = (session,)
        mock_legacy_store.create_agent_session.return_value = replace(session, session_id="f" * 32)
        del mock_legacy_store.session_attempts

        created = _resolve_or_create_session(mock_legacy_store, agent, self.packet, "cmd:legacy-query-fail")
        self.assertNotEqual(created.session_id, session.session_id)

    def test_schema_15_migrates_to_16_with_attempt_session_bindings(self) -> None:
        """A schema-15 database migrates cleanly to 16, creating attempt_session_bindings
        and preserving existing historical attempt records."""
        from diamond.schema import _HISTORICAL_V15, SCHEMA_VERSION
        db_path = self.project / ".diamond" / "v15_db.sqlite3"
        with closing(sqlite3.connect(db_path)) as conn, conn:
            conn.execute("PRAGMA foreign_keys=OFF")
            for statement in _HISTORICAL_V15:
                conn.execute(statement)
            conn.execute("PRAGMA user_version=15")

        # Verify unmigrated v15 database cannot be accessed without migration
        v15_store = EventStore(db_path)
        with self.assertRaises(StorageError):
            v15_store.agent_sessions()

        # Migrate explicitly to current schema
        migrated_version = v15_store.migrate()
        self.assertEqual(migrated_version, SCHEMA_VERSION)
        self.assertEqual(migrated_version, 16)

        # Verify attempt_session_bindings table exists and user_version is 16
        with closing(sqlite3.connect(db_path)) as conn:
            tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertIn("attempt_session_bindings", tables)
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 16)
            self.assertEqual(conn.execute("PRAGMA foreign_key_check").fetchall(), [])


if __name__ == "__main__":
    unittest.main()
