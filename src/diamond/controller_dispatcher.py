"""Scheduler bridge for the controller-owned persisted execution path."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from dataclasses import dataclass, replace
import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .adapters import Invocation
from .controller import run_persisted
from .domain import TaskSpec, TaskStatus
from .errors import NotFoundError, ValidationError
from .evidence import AttemptStatus, EvidenceRecord, ExecutionAttempt, digest_text
from .independent_verifier import IndependentVerifier
from .packets import ArtifactRef, PacketContext, TaskPacket
from .policy_ipc import AttemptRevocationResult
from .provider_gateway import ProviderExecutionGateway
from .results import NormalizedResult
from .scheduler import Dispatcher, SchedulerException, TaskResult
from .skills import SkillRegistry
from .store import EventStore
from .supervisor import ExecutionResult
from .validation import command_id, text, canonical_json, utc_now, parse_canonical_json
import uuid as _uuid_module

if TYPE_CHECKING:
    from .orchestration import OrchestrationLifecycle


def _merge_revocation_payload(evidence: EvidenceRecord, extra: dict[str, Any]) -> EvidenceRecord:
    """Merge revocation metadata into an evidence payload without raising.

    ``EvidenceRecord`` validates its payload on construction, so a redacted
    or empty payload must not abort revocation. Failures fall back to the
    original evidence unchanged.
    """
    try:
        payload = canonical_json({**parse_canonical_json(evidence.payload_json), **extra})
        return replace(evidence, payload_json=payload, digest_sha256=digest_text(payload))
    except Exception:
        return evidence


@dataclass(frozen=True)
class PersistedLaunch:
    """Immutable inputs prepared before a task enters the scheduler.

    ``lifecycle`` is the runtime-wide OrchestrationLifecycle that owns this
    attempt's IPC context. When set, the dispatcher revokes the attempt's
    capability immediately after the execution boundary (success or failure),
    ensuring no post-completion request can use the authority again.
    """

    store: EventStore
    packet: TaskPacket
    attempt: ExecutionAttempt
    invocation: Invocation | None
    cwd: Path
    owner: str
    registry: SkillRegistry
    context: PacketContext
    available_capabilities: tuple[str, ...] = ()
    timeout_seconds: float = 900
    output_limit: int = 1_048_576
    environment: dict[str, str] | None = None
    output_artifacts: tuple[ArtifactRef, ...] = ()
    max_workers: int = 2
    provider_gateway: ProviderExecutionGateway | None = None
    command_prefix: str | None = None
    lifecycle: "OrchestrationLifecycle" | None = None
    agent_id: str | None = None
    session_id: str | None = None
    agent_config_dir: Path | None = None
    ipc_socket_path: Path | None = None
    ipc_capability: str | None = None
    continuation_session_id: str | None = None
    guardian_approval_id: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.store, EventStore):
            raise ValidationError("persisted launch requires an EventStore")
        if not isinstance(self.packet, TaskPacket) or not isinstance(self.attempt, ExecutionAttempt):
            raise ValidationError("persisted launch requires a packet and execution attempt")
        if not isinstance(self.cwd, Path):
            raise ValidationError("persisted launch cwd must be a pathlib.Path")
        if not isinstance(self.registry, SkillRegistry):
            raise ValidationError("persisted launch requires a skill registry")
        if not isinstance(self.context, PacketContext):
            raise ValidationError("persisted launch requires packet context")
        if type(self.available_capabilities) is not tuple:
            raise ValidationError("persisted launch capabilities must be an immutable tuple")
        if type(self.output_artifacts) is not tuple or any(
            not isinstance(artifact, ArtifactRef) for artifact in self.output_artifacts
        ):
            raise ValidationError("persisted launch artifacts must be ArtifactRef values")
        text(self.owner, "persisted launch owner", 256)
        if self.command_prefix is not None:
            text(self.command_prefix, "persisted launch command prefix", 80)
            command_id(self.command_prefix)
        if self.lifecycle is not None:
            from .orchestration import OrchestrationLifecycle
            if not isinstance(self.lifecycle, OrchestrationLifecycle):
                raise ValidationError("lifecycle must be an OrchestrationLifecycle instance")
        if self.agent_id is not None:
            text(self.agent_id, "persisted launch agent id", 256)
        if self.session_id is not None:
            text(self.session_id, "persisted launch session id", 256)
        if self.guardian_approval_id is not None:
            text(self.guardian_approval_id, "persisted launch guardian approval reference", 64)
        if self.agent_config_dir is not None:
            if not isinstance(self.agent_config_dir, Path):
                raise ValidationError("agent config dir must be a pathlib.Path")
            if ".." in self.agent_config_dir.parts:
                raise ValidationError("agent config dir must not contain traversal components")
        if self.ipc_socket_path is not None:
            if not isinstance(self.ipc_socket_path, Path):
                raise ValidationError("ipc socket path must be a pathlib.Path")
            if ".." in self.ipc_socket_path.parts:
                raise ValidationError("ipc socket path must not contain traversal components")
        if self.ipc_capability is not None:
            text(self.ipc_capability, "ipc capability", 4096)
        if self.packet.task_id != self.attempt.task_id:
            raise ValidationError("persisted launch packet and attempt task IDs differ")
        if self.packet.attempt_id != self.attempt.attempt_id:
            raise ValidationError("persisted launch packet and attempt IDs differ")
        if self.packet.task_revision != self.attempt.task_revision:
            raise ValidationError("persisted launch packet and attempt revisions differ")
        # Use getattr with defaults for older TaskPacket versions that lack provider_id/adapter_id
        packet_provider_id = getattr(self.packet, 'provider_id', None)
        packet_adapter_id = getattr(self.packet, 'adapter_id', None)
        generic = packet_provider_id is not None or packet_adapter_id is not None
        if generic:
            if self.invocation is not None:
                raise ValidationError("generic persisted launches cannot carry a CLI invocation")
            if not isinstance(self.provider_gateway, ProviderExecutionGateway):
                raise ValidationError("generic persisted launches require ProviderExecutionGateway")
        elif not isinstance(self.invocation, Invocation):
            raise ValidationError("legacy persisted launches require an Invocation")

    @property
    def effective_command_prefix(self) -> str:
        """Return a stable prefix derived from the task and attempt identity."""
        return self.command_prefix or f"scheduler:{self.packet.task_id}:{self.packet.attempt_id}"


class PersistedControllerDispatcher(Dispatcher):
    """Dispatch scheduled tasks through ``controller.run_persisted``.

    Launch records are prepared by the caller, while the controller remains
    responsible for packet validation, provider authorization, reservation,
    execution, evidence, and completion.  Direct dispatch of a dependent task
    fails closed; only the scheduler's optional dependency-aware call supplies
    the dependency proof.
    """

    def __init__(self, launches: Mapping[str, PersistedLaunch], *, resume_completed: bool = False) -> None:
        if not isinstance(launches, Mapping):
            raise ValidationError("persisted controller launches must be a mapping")
        if type(resume_completed) is not bool:
            raise ValidationError("resume_completed must be boolean")
        self._resume_completed = resume_completed
        self._launches = dict(launches)
        self._cleanup_errors: dict[str, str] = {}
        self._cleanup_error_details: dict[str, list[str]] = {}
        self._evidence_write_errors: dict[str, str] = {}
        for task_id, launch in self._launches.items():
            if not isinstance(task_id, str) or not task_id:
                raise ValidationError("persisted controller launch keys must be nonblank strings")
            if not isinstance(launch, PersistedLaunch):
                raise ValidationError("persisted controller launches must contain PersistedLaunch values")
            if launch.packet.task_id != task_id:
                raise ValidationError("persisted controller launch key does not match its packet")

    def dispatch(self, task: TaskSpec) -> TaskResult:
        """Dispatch an independent task; dependent tasks require scheduler proof."""
        return self._dispatch(task, dependencies_satisfied=False)

    def dispatch_with_dependencies(
        self, task: TaskSpec, *, dependencies_satisfied: bool
    ) -> TaskResult:
        if type(dependencies_satisfied) is not bool:
            raise ValidationError("dependencies_satisfied must be boolean")
        return self._dispatch(task, dependencies_satisfied=dependencies_satisfied)

    def _dispatch(self, task: TaskSpec, *, dependencies_satisfied: bool) -> TaskResult:
        if not isinstance(task, TaskSpec):
            raise ValidationError("persisted controller dispatcher requires a TaskSpec")
        launch = self._launches.get(task.task_id)
        if launch is None:
            raise ValidationError(f"no persisted launch prepared for task {task.task_id}")
        self._validate_task_binding(task, launch)
        if self._resume_completed:
            resumed = self._resume_terminal(launch, task)
            if resumed is not None:
                return resumed
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            pass
        else:
            raise SchedulerException(
                "PersistedControllerDispatcher cannot run inside an active event loop"
            )

        try:
            completed, result, execution, evidence = asyncio.run(
                self._run_launch(launch, dependencies_satisfied)
            )
        except asyncio.CancelledError:
            return TaskResult(
                task.task_id,
                TaskStatus.CANCELLED,
                "execution cancelled",
                {"dispatch_path": "persisted_controller"},
            )

        if completed.task_id != task.task_id:
            raise ValidationError("persisted controller returned a mismatched task ID")
        status = self._task_status(completed.status)
        metadata: dict[str, object] = {
            "dispatch_path": "persisted_controller",
            "attempt_id": completed.attempt_id,
            "attempt_status": completed.status.value,
            "result_status": completed.result_status,
            "evidence_id": evidence.evidence_id,
        }
        if completed.provider_id is not None:
            metadata["provider_id"] = completed.provider_id
        if completed.adapter_id is not None:
            metadata["adapter_id"] = completed.adapter_id
        error = None
        if status is not TaskStatus.SUCCEEDED:
            error = completed.detail or result.detail or execution.detail or completed.status.value

        # Surface cleanup failure to caller or operator
        cleanup_failed = False
        revocation_error = None
        revocation_res = None
        try:
            ev_data = json.loads(evidence.payload_json) if hasattr(evidence, "payload_json") else {}
            if isinstance(ev_data, dict):
                if (
                    ev_data.get("revocation_result") in (
                        AttemptRevocationResult.CLEANUP_FAILED.value,
                        AttemptRevocationResult.AUTHORITY_REVOKED_RESOURCE_CLEANUP_INCOMPLETE.value,
                    )
                    or "revocation_error" in ev_data
                ):
                    cleanup_failed = True
                    revocation_error = ev_data.get("revocation_error")
                    revocation_res = ev_data.get("revocation_result", AttemptRevocationResult.CLEANUP_FAILED.value)
        except Exception:
            pass

        if launch.lifecycle is not None and hasattr(launch.lifecycle, "_cleanup_failed"):
            if completed.attempt_id in launch.lifecycle._cleanup_failed:
                cleanup_failed = True
                failed_res = launch.lifecycle._cleanup_failed[completed.attempt_id]
                revocation_res = failed_res.value if hasattr(failed_res, "value") else str(failed_res)
        if completed.attempt_id in self._cleanup_errors:
            cleanup_failed = True
            revocation_error = self._cleanup_errors[completed.attempt_id]

        if completed.attempt_id in self._evidence_write_errors:
            ev_err = self._evidence_write_errors[completed.attempt_id]
            metadata["evidence_write_error"] = ev_err
            error = f"{error}; evidence write failed: {ev_err}" if error else f"evidence write failed: {ev_err}"

        if cleanup_failed:
            metadata["cleanup_failed"] = True
            # Requirement 1: Preserve original execution outcome separately in metadata
            metadata["execution_status"] = completed.status.value
            # Requirement 1: Return TaskStatus.FAILED for overall task result; must not claim success
            status = TaskStatus.FAILED

            if isinstance(revocation_res, AttemptRevocationResult):
                rev_outcome = revocation_res.value
            elif isinstance(revocation_res, str):
                rev_outcome = revocation_res
            elif hasattr(revocation_res, "value") and isinstance(revocation_res.value, str):
                rev_outcome = revocation_res.value
            else:
                rev_outcome = AttemptRevocationResult.CLEANUP_FAILED.value
            metadata["revocation_result"] = rev_outcome
            if revocation_error:
                metadata["revocation_error"] = str(revocation_error)
            cleanup_msg = f"revocation/cleanup failed: {rev_outcome}"
            if revocation_error:
                cleanup_msg = f"{cleanup_msg}: {revocation_error}"
            error = f"{error}; {cleanup_msg}" if error else cleanup_msg

        return TaskResult(task.task_id, status, error, metadata)

    def _emergency_ipc_cleanup(
        self,
        launch: PersistedLaunch,
        attempt_id: str,
        cleanup_error: BaseException | None = None,
    ) -> list[str]:
        """Independently shut down IPC server and invalidate capability on revocation failure."""
        emergency_failures: list[str] = []

        ctx = None
        if launch.lifecycle is not None:
            if hasattr(launch.lifecycle, "attempt_ipc_contexts"):
                ctx = launch.lifecycle.attempt_ipc_contexts.get(attempt_id)
            if ctx is None and hasattr(launch.lifecycle, "_cleanup_pending"):
                pending = launch.lifecycle._cleanup_pending.get(attempt_id)
                if pending and isinstance(pending, tuple):
                    ctx = pending[0]

        # 1. Immediate in-memory authorization barrier (active as early as possible)
        if ctx is not None:
            server = getattr(ctx, "server", None)
            if server is not None:
                try:
                    lock = getattr(server, "_revocation_lock", None)
                    if lock is not None:
                        with lock:
                            server._revoked = True
                    else:
                        server._revoked = True
                except Exception as exc:
                    emergency_failures.append(f"in-memory authorization barrier error: {exc}")

        if launch.lifecycle is not None:
            try:
                reg_lock = getattr(launch.lifecycle, "_registry_lock", None)
                if reg_lock is not None:
                    with reg_lock:
                        if hasattr(launch.lifecycle, "_cleanup_failed"):
                            launch.lifecycle._cleanup_failed[attempt_id] = AttemptRevocationResult.CLEANUP_FAILED
                        if hasattr(launch.lifecycle, "_permanently_revoked"):
                            launch.lifecycle._permanently_revoked.add(attempt_id)
                        if hasattr(launch.lifecycle, "attempt_ipc_contexts"):
                            launch.lifecycle.attempt_ipc_contexts.pop(attempt_id, None)
                else:
                    if hasattr(launch.lifecycle, "_cleanup_failed"):
                        launch.lifecycle._cleanup_failed[attempt_id] = AttemptRevocationResult.CLEANUP_FAILED
                    if hasattr(launch.lifecycle, "_permanently_revoked"):
                        launch.lifecycle._permanently_revoked.add(attempt_id)
                    if hasattr(launch.lifecycle, "attempt_ipc_contexts"):
                        launch.lifecycle.attempt_ipc_contexts.pop(attempt_id, None)
            except Exception as exc:
                emergency_failures.append(f"lifecycle registration update error: {exc}")

        # 2. Transport shutdown (attempted independently)
        if ctx is not None:
            try:
                if hasattr(ctx, "_stop_transport"):
                    ctx._stop_transport()
                elif hasattr(ctx, "stop"):
                    ctx.stop()
            except Exception as exc:
                emergency_failures.append(f"transport shutdown failed: {exc}")

        # 3. Socket cleanup (attempted independently)
        sock = getattr(ctx, "socket_path", None)
        if sock is not None and isinstance(sock, Path):
            try:
                sock.unlink(missing_ok=True)
            except Exception as exc:
                emergency_failures.append(f"socket cleanup failed ({sock}): {exc}")

        if (
            launch.ipc_socket_path is not None
            and isinstance(launch.ipc_socket_path, Path)
            and launch.ipc_socket_path != sock
        ):
            try:
                launch.ipc_socket_path.unlink(missing_ok=True)
            except Exception as exc:
                emergency_failures.append(f"socket cleanup failed ({launch.ipc_socket_path}): {exc}")

        # 4. Persistent binding revocation (attempted independently)
        if hasattr(launch.store, "revoke_policy_ipc_binding"):
            try:
                launch.store.revoke_policy_ipc_binding(
                    attempt_id, f"{launch.effective_command_prefix}:emergency-revoke"
                )
            except Exception as exc:
                if "no active binding found" not in str(exc).lower():
                    emergency_failures.append(f"persistent binding revocation failed: {exc}")

        all_failures: list[str] = []
        if cleanup_error is not None:
            all_failures.append(f"revocation attempt failed: {cleanup_error}")
        all_failures.extend(emergency_failures)

        summary = "; ".join(all_failures) if all_failures else "emergency cleanup failure"
        self._cleanup_errors[attempt_id] = summary
        self._cleanup_error_details[attempt_id] = all_failures

        if launch.lifecycle is not None and hasattr(launch.lifecycle, "_cleanup_error_details"):
            launch.lifecycle._cleanup_error_details[attempt_id] = all_failures

        return all_failures

    def _record_revocation_evidence_if_needed(
        self,
        launch: PersistedLaunch,
        attempt_id: str,
        task_id: str,
        revocation_result: AttemptRevocationResult | None,
        cleanup_error: BaseException | None = None,
    ) -> None:
        """Record explicit revocation outcome or cleanup failure evidence without duplicating."""
        try:
            existing = launch.store.evidence(task_id)
            for ev in existing:
                if ev.attempt_id == attempt_id and ev.kind == "revocation_result":
                    return
        except Exception:
            pass

        outcome_val = (
            revocation_result.value
            if isinstance(revocation_result, AttemptRevocationResult)
            else (AttemptRevocationResult.CLEANUP_FAILED.value if cleanup_error else "unknown")
        )
        payload_dict: dict[str, Any] = {
            "attempt_id": attempt_id,
            "task_id": task_id,
            "outcome": outcome_val,
            "revocation_result": outcome_val,
            "agent_id": launch.agent_id or launch.packet.adapter_id or launch.packet.provider,
        }
        if cleanup_error is not None:
            payload_dict["reasoning"] = f"revocation exception: {cleanup_error}"
            payload_dict["revocation_error"] = str(cleanup_error)
        else:
            payload_dict["reasoning"] = f"attempt {attempt_id} revoked with outcome: {outcome_val}"
        payload = canonical_json(payload_dict)
        try:
            launch.store.record_evidence(
                EvidenceRecord(
                    evidence_id=_uuid_module.uuid4().hex,
                    attempt_id=attempt_id,
                    kind="revocation_result",
                    created_at=utc_now(),
                    payload_json=payload,
                    digest_sha256=digest_text(payload),
                ),
                f"{launch.effective_command_prefix}:revocation-evidence",
            )
        except Exception as exc:
            # Evidence persistence failure must not prevent shutdown, but must be visible
            self._evidence_write_errors[attempt_id] = str(exc)

    async def _run_launch(
        self, launch: PersistedLaunch, dependencies_satisfied: bool
    ) -> tuple[ExecutionAttempt, NormalizedResult, ExecutionResult, EvidenceRecord]:
        try:
            completed, result, execution, evidence = await run_persisted(
                store=launch.store,
                packet=launch.packet,
                attempt=launch.attempt,
                invocation=launch.invocation,
                cwd=launch.cwd,
                owner=launch.owner,
                command_prefix=launch.effective_command_prefix,
                registry=launch.registry,
                context=launch.context,
                available_capabilities=launch.available_capabilities,
                timeout_seconds=launch.timeout_seconds,
                output_limit=launch.output_limit,
                environment=launch.environment,
                output_artifacts=launch.output_artifacts,
                max_workers=launch.max_workers,
                provider_gateway=launch.provider_gateway,
                lifecycle=launch.lifecycle,
                dependencies_satisfied=dependencies_satisfied,
                agent_id=launch.agent_id,
                session_id=launch.session_id,
                agent_config_dir=launch.agent_config_dir,
                ipc_socket_path=launch.ipc_socket_path,
                ipc_capability=launch.ipc_capability,
                continuation_session_id=launch.continuation_session_id,
                guardian_approval_id=launch.guardian_approval_id,
            )
        except BaseException as exec_exc:
            # Revoke IPC authority before propagating so a raised
            # run_persisted (exception, timeout, cancellation) never leaves
            # the attempt's capability registered. Revocation failure must
            # not mask the original error; cleanup failures are recorded
            # in the lifecycle's cleanup-pending set for later retry.
            if launch.lifecycle is not None:
                cleanup_err: BaseException | None = None
                res: AttemptRevocationResult | None = None
                try:
                    res = launch.lifecycle.revoke_attempt(launch.attempt.attempt_id)
                except Exception as exc:
                    cleanup_err = exc
                    res = AttemptRevocationResult.CLEANUP_FAILED

                emergency_failures: list[str] = []
                if cleanup_err is not None or res is AttemptRevocationResult.CLEANUP_FAILED:
                    emergency_failures = self._emergency_ipc_cleanup(
                        launch, launch.attempt.attempt_id, cleanup_err
                    )

                self._record_revocation_evidence_if_needed(
                    launch=launch,
                    attempt_id=launch.attempt.attempt_id,
                    task_id=launch.attempt.task_id,
                    revocation_result=res,
                    cleanup_error=cleanup_err or (self._cleanup_errors.get(launch.attempt.attempt_id) if launch.attempt.attempt_id in self._cleanup_errors else None),
                )

                if cleanup_err is not None or emergency_failures or res is AttemptRevocationResult.CLEANUP_FAILED:
                    cleanup_summary = self._cleanup_errors.get(launch.attempt.attempt_id) or str(cleanup_err)
                    diag = (
                        f"IPC revocation/cleanup failed for attempt {launch.attempt.attempt_id}: "
                        f"{cleanup_summary}"
                    )
                    if hasattr(exec_exc, "add_note"):
                        try:
                            exec_exc.add_note(diag)
                        except Exception:
                            pass
                    try:
                        setattr(exec_exc, "cleanup_failure", cleanup_summary)
                        setattr(exec_exc, "cleanup_diagnostics", diag)
                        setattr(exec_exc, "cleanup_error_details", self._cleanup_error_details.get(launch.attempt.attempt_id, []))
                    except Exception:
                        pass
                    try:
                        import sys
                        sys.stderr.write(f"\n[SECURITY WARNING] {diag}\n")
                    except Exception:
                        pass
            raise exec_exc
        # After the attempt execution boundary, revoke the attempt's
        # IPC capability so no post-completion request can use the old
        # authority. This runs on every path: success, failure, timeout,
        # cancellation. If run_persisted already revoked and recorded evidence,
        # revoke_attempt returns ALREADY_REVOKED; we avoid duplicate evidence.
        revocation_result: AttemptRevocationResult | None = None
        cleanup_error: BaseException | None = None
        if launch.lifecycle is not None and completed.attempt_id is not None:
            try:
                revocation_result = launch.lifecycle.revoke_attempt(completed.attempt_id)
            except Exception as exc:
                # Capture cleanup failure without masking the original error.
                cleanup_error = exc
                revocation_result = AttemptRevocationResult.CLEANUP_FAILED

            emergency_failures: list[str] = []
            if (
                cleanup_error is not None
                or revocation_result not in (AttemptRevocationResult.REVOKED, AttemptRevocationResult.ALREADY_REVOKED)
            ):
                emergency_failures = self._emergency_ipc_cleanup(
                    launch, completed.attempt_id, cleanup_error
                )

            self._record_revocation_evidence_if_needed(
                launch=launch,
                attempt_id=completed.attempt_id,
                task_id=completed.task_id,
                revocation_result=revocation_result,
                cleanup_error=cleanup_error or (self._cleanup_errors.get(completed.attempt_id) if completed.attempt_id in self._cleanup_errors else None),
            )

            if completed.attempt_id in self._cleanup_errors:
                evidence = _merge_revocation_payload(
                    evidence,
                    {
                        "revocation_error": self._cleanup_errors[completed.attempt_id],
                        "revocation_result": AttemptRevocationResult.CLEANUP_FAILED.value,
                    },
                )
            elif cleanup_error is not None:
                evidence = _merge_revocation_payload(
                    evidence, {"revocation_error": str(cleanup_error), "revocation_result": revocation_result.value}
                )
            elif revocation_result not in (AttemptRevocationResult.REVOKED, AttemptRevocationResult.ALREADY_REVOKED):
                evidence = _merge_revocation_payload(
                    evidence,
                    {
                        "revocation_result": revocation_result.value,
                        "reason": f"attempt {completed.attempt_id} revoked with outcome: {revocation_result.value}",
                    },
                )
        return completed, result, execution, evidence

    @staticmethod
    def _task_status(status: AttemptStatus) -> TaskStatus:
        if status is AttemptStatus.SUCCEEDED:
            return TaskStatus.SUCCEEDED
        if status is AttemptStatus.CANCELLED:
            return TaskStatus.CANCELLED
        # AMBIGUOUS is deliberately a scheduler failure so it cannot unlock
        # descendants or make SchedulerOutcome.SUCCESS appear safe.
        return TaskStatus.FAILED

    def _resume_terminal(self, launch: PersistedLaunch, task: TaskSpec) -> TaskResult | None:
        try:
            completed = launch.store.get_attempt(launch.attempt.attempt_id)
        except NotFoundError:
            return None
        if completed.status not in {
            AttemptStatus.SUCCEEDED,
            AttemptStatus.FAILED,
            AttemptStatus.AMBIGUOUS,
            AttemptStatus.CANCELLED,
        }:
            return None
        evidence_id = None
        cleanup_failed = False
        revocation_error = None
        revocation_res = None
        for evidence in launch.store.evidence(task.task_id):
            if evidence.attempt_id == completed.attempt_id:
                if evidence.kind == "provider_result":
                    evidence_id = evidence.evidence_id
                elif evidence.kind == "revocation_result":
                    try:
                        ev_data = json.loads(evidence.payload_json)
                        if (
                            ev_data.get("revocation_result") in (
                                AttemptRevocationResult.CLEANUP_FAILED.value,
                                AttemptRevocationResult.AUTHORITY_REVOKED_RESOURCE_CLEANUP_INCOMPLETE.value,
                            )
                            or ev_data.get("outcome") in (
                                AttemptRevocationResult.CLEANUP_FAILED.value,
                                AttemptRevocationResult.AUTHORITY_REVOKED_RESOURCE_CLEANUP_INCOMPLETE.value,
                            )
                            or "revocation_error" in ev_data
                        ):
                            cleanup_failed = True
                            revocation_error = (
                                ev_data.get("revocation_error")
                                or ev_data.get("reasoning")
                                or ev_data.get("reason")
                            )
                            revocation_res = (
                                ev_data.get("revocation_result")
                                or ev_data.get("outcome")
                                or AttemptRevocationResult.CLEANUP_FAILED.value
                            )
                    except Exception:
                        pass
        status = self._task_status(completed.status)
        # Bidirectional scoped-assignment consistency for terminal resume: the
        # launch reference (or its omission) must match the live claim and
        # receipts. A scoped claim or receipt resumed with ref=None fails.
        audit_failure = None
        try:
            launch.store.audit_scoped_assignment(
                task.task_id, completed.attempt_id,
                launch.guardian_approval_id)
        except Exception as exc:
            status = TaskStatus.FAILED
            audit_failure = f"scoped assignment resume failed; reconcile before relaunch: {exc}"
        resume_verification = None
        resume_failure = None
        if completed.status is AttemptStatus.SUCCEEDED and audit_failure is None:
            try:
                resume_evidence = launch.store.read_resume_evidence(task.task_id, completed.attempt_id)
                resume_verification = IndependentVerifier().verify_provider_completion(
                    launch.packet, resume_evidence)
                if not resume_verification.aligned:
                    status = TaskStatus.FAILED
                    resume_failure = "resume completion evidence failed verification; reconciliation required"
            except Exception as exc:
                status = TaskStatus.FAILED
                resume_failure = f"resume completion evidence could not be verified; reconciliation required: {exc}"
        # The audit (reconciliation) failure dominates: a tampered or missing
        # scoped assignment must fail the resume even if completion evidence
        # verifies, and must never release dependents.
        if audit_failure is not None:
            resume_failure = audit_failure
        metadata: dict[str, object] = {
            "dispatch_path": "persisted_controller",
            "resumed_from_ledger": True,
            "attempt_id": completed.attempt_id,
            "attempt_status": completed.status.value,
            "result_status": completed.result_status,
            "evidence_id": evidence_id,
        }
        if resume_verification is not None:
            metadata["resume_verification"] = {
                "claim_type": resume_verification.claim_type,
                "aligned": resume_verification.aligned,
                "discrepancy": resume_verification.discrepancy,
                "evidence_digest": resume_verification.evidence_digest,
            }
        if resume_failure is not None:
            metadata["reconciliation_required"] = True
        if completed.provider_id is not None:
            metadata["provider_id"] = completed.provider_id
        if completed.adapter_id is not None:
            metadata["adapter_id"] = completed.adapter_id
        error = None if status is TaskStatus.SUCCEEDED else (resume_failure or completed.detail or completed.status.value)

        if cleanup_failed:
            metadata["cleanup_failed"] = True
            metadata["execution_status"] = completed.status.value
            status = TaskStatus.FAILED
            rev_outcome = (
                revocation_res.value
                if isinstance(revocation_res, AttemptRevocationResult)
                else (revocation_res if isinstance(revocation_res, str) else AttemptRevocationResult.CLEANUP_FAILED.value)
            )
            metadata["revocation_result"] = rev_outcome
            if revocation_error:
                metadata["revocation_error"] = str(revocation_error)
            cleanup_msg = f"revocation/cleanup failed: {rev_outcome}"
            if revocation_error:
                cleanup_msg = f"{cleanup_msg}: {revocation_error}"
            error = f"{error}; {cleanup_msg}" if error else cleanup_msg

        return TaskResult(task.task_id, status, error, metadata)

    @staticmethod
    def _validate_task_binding(task: TaskSpec, launch: PersistedLaunch) -> None:
        packet = launch.packet
        if (packet.task_id, packet.objective, packet.role, packet.provider) != (
            task.task_id,
            task.objective,
            task.role,
            task.provider,
        ):
            raise ValidationError("scheduler task does not match its persisted packet")
        for name in (
            "owned_paths",
            "allowed_tools",
            "required_tests",
            "acceptance_conditions",
        ):
            expected = getattr(task, name) or ()
            actual = getattr(packet, name)
            if actual != expected:
                raise ValidationError(f"scheduler task changed packet {name}")
        if packet.timeout_seconds != (task.timeout_seconds or 900):
            raise ValidationError("scheduler task changed packet timeout")
        if packet.correction_round_limit != (task.correction_round_limit or 0):
            raise ValidationError("scheduler task changed packet correction limit")
