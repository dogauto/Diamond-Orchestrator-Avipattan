"""One-shot, response-only diagnostic through the persisted direct provider path."""

from __future__ import annotations

import asyncio
import hashlib
import os
from dataclasses import replace
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

from .adapters import PermissionMode, build_invocation
from .config import DiamondConfig
from .controller import run_persisted
from .diagnostics import probe_version
from .domain import Provider, Role, TaskSpec
from .errors import DiamondError, ValidationError
from .evidence import AttemptStatus, EvidenceRecord, ExecutionAttempt, digest_text
from .freellmapi import normalize_base_url
from .packets import OutputContract, PacketContext, TaskPacket
from .results import ParseStatus
from .sandbox import executable as sandbox_executable
from .skills import SkillRegistry
from .store import EventStore
from .supervisor import ExecutionStatus
from .validation import canonical_json, utc_now
from .workspace import workspace_manifest


PROMPT = "Return exactly DIAMOND_PROBE_OK. Do not use tools, modify files, execute commands, or perform additional tasks."
MARKER = "DIAMOND_PROBE_OK"


def _preflight(config: DiamondConfig, workspace: Path, deadline: int,
               authorized: bool) -> tuple[str, str] | str:
    if not authorized:
        return "one live diagnostic requires explicit operator confirmation"
    if type(deadline) is not int or not 1 <= deadline <= 60:
        return "diagnostic deadline must be an integer in 1..60 seconds"
    if config.resolve_provider(Role.RESEARCHER) is not Provider.FREELLMAPI:
        return "configured researcher route is not FreeLLMAPI"
    if sandbox_executable() is None:
        return "host sandbox is unavailable"
    if not workspace.is_dir() or any(workspace.iterdir()):
        return "diagnostic workspace must be an existing empty directory"
    if workspace != workspace.resolve():
        return "diagnostic workspace must be canonical"
    raw_url = os.environ.get("ANTHROPIC_BASE_URL")
    if not raw_url or not os.environ.get("ANTHROPIC_AUTH_TOKEN"):
        return "FreeLLMAPI gateway URL or authentication is missing"
    if os.environ.get("ANTHROPIC_API_KEY"):
        return "ambiguous Anthropic credential configuration"
    try:
        url = normalize_base_url(raw_url)
    except ValidationError:
        return "FreeLLMAPI gateway URL is invalid"
    parsed = urlsplit(url)
    if parsed.hostname not in {"localhost", "127.0.0.1"} or parsed.port != 31415 or parsed.path:
        return "gateway is outside the diagnostic loopback sandbox rule"
    other_url = os.environ.get("FREELLMAPI_URL")
    if other_url:
        try:
            if normalize_base_url(other_url) != url:
                return "conflicting FreeLLMAPI gateway URLs"
        except ValidationError:
            return "FreeLLMAPI gateway URL is invalid"
    model = os.environ.get("ANTHROPIC_MODEL")
    if model != "auto":
        return "diagnostic requires the configured automatic model route"
    return url, model


async def run_response_diagnostic(store: EventStore, config: DiamondConfig, config_path: Path,
                                  workspace: Path, *, deadline: int = 60,
                                  authorized: bool = False) -> dict[str, object]:
    """Persist exactly one task/attempt; never create or publish a workflow."""
    check = _preflight(config, workspace, deadline, authorized)
    if isinstance(check, str):
        return {"status": "BLOCKED", "reason": check, "task_id": None, "attempt_id": None}
    gateway, model = check
    if store.database.is_relative_to(workspace):
        return {"status": "BLOCKED", "reason": "ledger must be outside the diagnostic workspace",
                "task_id": None, "attempt_id": None}
    provider_config = config.providers[Provider.FREELLMAPI]
    version = probe_version(Provider.FREELLMAPI, provider_config.executable)
    if version.status != "available" or version.executable is None:
        return {"status": "BLOCKED", "reason": f"configured Claude CLI is {version.status}",
                "task_id": None, "attempt_id": None}
    before = workspace_manifest(workspace)
    run_id, task_id, attempt_id = uuid4().hex, uuid4().hex, uuid4().hex
    config_digest = hashlib.sha256(config_path.read_bytes()).hexdigest()
    context = PacketContext(1, digest_text(PROMPT), digest_text(before), config_digest)
    spec = TaskSpec(task_id, "response-only provider diagnostic", Role.RESEARCHER,
                    Provider.FREELLMAPI, owned_paths=(), allowed_tools=(version.executable,),
                    required_tests=(), timeout_seconds=deadline, correction_round_limit=0)
    store.create(spec, f"diagnostic:{run_id}:create")
    registry = SkillRegistry(())
    packet = TaskPacket.from_task_spec(spec, attempt_id, workspace, 1,
        context.plan_digest, context.base_digest, context.config_digest,
        registry, (), OutputContract("text", (), 256))
    packet = replace(packet, provider_tools=())
    invocation = build_invocation(Provider.FREELLMAPI, version.executable, PROMPT,
        permission_mode=PermissionMode.PLAN, provider_tools=())
    attempt = ExecutionAttempt(attempt_id, task_id, 1, Role.RESEARCHER, Provider.FREELLMAPI,
                               version.executable, packet.workspace_root, AttemptStatus.INTENDED,
                               utc_now(), cli_version=version.version)
    try:
        completed, parsed, execution, _ = await run_persisted(
            store, packet, attempt, invocation, workspace, f"diagnostic:{run_id}",
            f"diagnostic:{run_id}:attempt", registry, context,
            timeout_seconds=deadline, output_limit=8192, max_workers=1,
            network_access="loopback", restrict_workspace_reads=True,
            allow_provider_state_writes=False)
    except asyncio.CancelledError:
        payload = canonical_json({"run_id": run_id, "task_id": task_id, "attempt_id": attempt_id,
            "outcome": "BLOCKED", "cancelled": True, "gateway_request_id": None,
            "diamond_retries": 0})
        store.record_evidence(EvidenceRecord(uuid4().hex, attempt_id, "provider_diagnostic",
            utc_now(), payload, digest_text(payload)), f"diagnostic:{run_id}:outcome")
        return {"status": "BLOCKED", "reason": "diagnostic cancelled; inspect attempt evidence",
                "run_id": run_id, "task_id": task_id, "attempt_id": attempt_id}
    except DiamondError as exc:
        return {"status": "BLOCKED", "reason": f"diagnostic execution was rejected: {type(exc).__name__}",
                "run_id": run_id, "task_id": task_id, "attempt_id": attempt_id}
    try:
        after = workspace_manifest(workspace)
    except ValidationError:
        after = None
    outcome = ("TIMEOUT" if execution.status is ExecutionStatus.TIMEOUT else
               "PASS" if completed.status is AttemptStatus.SUCCEEDED
               and parsed.status is ParseStatus.VALID and parsed.content == MARKER and before == after else "FAIL")
    detail = "" if outcome == "PASS" else (
        "workspace changed" if before != after else
        "response marker mismatch" if parsed.status is ParseStatus.VALID else
        completed.detail)
    payload = canonical_json({"run_id": run_id, "task_id": task_id, "attempt_id": attempt_id,
        "outcome": outcome, "marker_matched": parsed.content == MARKER,
        "workspace_unchanged": before == after, "gateway_request_id": None,
        "diamond_retries": 0})
    store.record_evidence(EvidenceRecord(uuid4().hex, attempt_id, "provider_diagnostic",
        utc_now(), payload, digest_text(payload)), f"diagnostic:{run_id}:outcome")
    return {"status": outcome, "run_id": run_id, "task_id": task_id,
            "attempt_id": attempt_id, "provider": "freellmapi", "adapter": "claude-cli-direct",
            "executable": version.executable, "cli_version": version.version,
            "gateway": gateway, "model": model, "routing": "auto",
            "permission_mode": "plan", "requested_model": None,
            "response": parsed.content, "parse_status": parsed.status.value,
            "exit_code": execution.returncode, "execution_status": execution.status.value,
            "elapsed_ms": execution.stream_timing.elapsed_ms if execution.stream_timing else None,
            "first_stdout_ms": execution.stream_timing.first_stdout_ms if execution.stream_timing else None,
            "first_stderr_ms": execution.stream_timing.first_stderr_ms if execution.stream_timing else None,
            "stdout_bytes": execution.stdout_bytes, "stderr_bytes": execution.stderr_bytes,
            "cleanup_complete": execution.cleanup_complete,
            "attempt_status": completed.status.value, "workflow_status": None,
            "gateway_request_id": None, "diamond_retries": 0, "detail": detail}
