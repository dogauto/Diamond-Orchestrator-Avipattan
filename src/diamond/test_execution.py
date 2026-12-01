"""Secure attempt-scoped test execution capability (R3-P2).

Runs Python standard-library unittest under the effective production macOS Seatbelt sandbox.
No arbitrary commands, no shell=True, no network, no dependencies, no privileged ops.
"""

from __future__ import annotations

import os
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .errors import ExecutionGuardError, ValidationError
from .evidence import digest_text
from .sandbox import executable as sandbox_executable, cleanup_runtime, read_only_profile
from .validation import bounded_int, text, utc_timestamp, utc_now


# ── Configuration Constants ────────────────────────────────────────────────

# Approved Python executable (validated at startup)
_APPROVED_PYTHON = "/opt/homebrew/bin/python3.11"
_APPROVED_PYTHON_PATH = _APPROVED_PYTHON

# Maximum output capture (1 MiB per stream)
_MAX_STDOUT = 1_048_576
_MAX_STDERR = 1_048_576

# Maximum test execution time (seconds)
_MAX_TIMEOUT_SECONDS = 300

# Maximum test discovery count
_MAX_DISCOVERY_COUNT = 10_000


# ── Data Structures ────────────────────────────────────────────────────────

@dataclass(frozen=True)
class TestExecutionRequest:
    """Authorized test execution request from capability-bound agent."""
    attempt_id: str
    task_id: str
    agent_id: str
    workspace_root: str
    test_directory: str  # Relative to workspace_root
    pattern: str = "test_*.py"
    timeout_seconds: int = 60
    owned_paths: tuple[str, ...] = ()
    ipc_socket_path: Optional[Path] = None
    ipc_capability: Optional[str] = None

    def __post_init__(self) -> None:
        text(self.attempt_id, "attempt_id", 64)
        text(self.task_id, "task_id", 64)
        text(self.agent_id, "agent_id", 64)
        text(self.workspace_root, "workspace_root", 4096)
        text(self.test_directory, "test_directory", 4096)
        text(self.pattern, "pattern", 256)
        bounded_int(self.timeout_seconds, "timeout_seconds", 1, _MAX_TIMEOUT_SECONDS)
        if not self.workspace_root.startswith("/"):
            raise ValidationError("workspace_root must be absolute")
        if ".." in self.test_directory.split("/"):
            raise ValidationError("test_directory must not contain traversal components")
        if not self.pattern.endswith(".py") or "*" not in self.pattern:
            raise ValidationError("pattern must be a valid unittest discovery pattern (e.g., test_*.py)")


@dataclass(frozen=True)
class TestExecutionResult:
    """Bounded test execution result for evidence persistence."""
    attempt_id: str
    task_id: str
    agent_id: str
    workspace_root: str
    test_directory: str
    pattern: str
    started_at: str
    completed_at: str
    exit_code: int
    signal: Optional[int]
    timeout: bool
    tests_run: int
    tests_passed: int
    tests_failed: int
    tests_errored: int
    tests_skipped: int
    stdout_sha256: Optional[str]
    stderr_sha256: Optional[str]
    stdout_bytes: int
    stderr_bytes: int
    sandbox_cleanup_ok: bool


# ── Validation Helpers ─────────────────────────────────────────────────────

def _validate_test_directory(workspace_root: Path, test_directory: str) -> Path:
    """Validate and resolve test directory within workspace. Reject escapes."""
    workspace = workspace_root.resolve(strict=True)
    test_dir = workspace / test_directory
    try:
        test_dir = test_dir.resolve(strict=True)
    except (OSError, RuntimeError):
        raise ValidationError(f"test_directory does not exist: {test_directory}")
    if not test_dir.is_relative_to(workspace):
        raise ValidationError(f"test_directory escapes workspace: {test_directory}")
    if not test_dir.is_dir():
        raise ValidationError(f"test_directory does not exist: {test_directory}")
    return test_dir


def _validate_approved_python() -> str:
    """Confirm the approved Python executable exists and is executable."""
    path = Path(_APPROVED_PYTHON)
    if not path.is_file() or not os.access(path, os.X_OK):
        raise ExecutionGuardError(f"approved Python executable not found or not executable: {_APPROVED_PYTHON}")
    return str(path)


def _build_test_argv(request: TestExecutionRequest) -> tuple[str, ...]:
    """Build the unittest invocation argv. No shell, no user-controlled args beyond pattern."""
    python = _validate_approved_python()
    return (
        python,
        "-m", "unittest",
        "discover",
        "-s", ".",
        "-p", request.pattern,
        "-v",
    )


# ── Sandbox Profile ────────────────────────────────────────────────────────

def _test_sandbox_profile(
    workspace: Path,
    runtime_dir: Path,
    ipc_socket_path: Optional[Path] = None,
) -> str:
    """Generate minimal Seatbelt profile for test execution (restricted reads).

    - Read workspace and approved Python + stdlib only
    - Write to runtime dir (temp files, cache)
    - No network
    - No provider state writes
    - IPC socket access if provided
    - Uses Diamond's established read-restriction logic (deny home, parent dirs)
    """
    workspace_path = str(workspace.resolve()).replace("\\", "\\\\").replace('"', '\\"')
    runtime_path = str(runtime_dir.resolve()).replace("\\", "\\\\").replace('"', '\\"')
    python_path = _APPROVED_PYTHON_PATH.replace("\\", "\\\\").replace('"', '\\"')

    # Python stdlib paths needed for imports
    import sysconfig
    stdlib_path = Path(sysconfig.get_path("stdlib")).resolve()
    platlib_path = Path(sysconfig.get_path("platstdlib")).resolve()

    ipc_rules = ""
    if ipc_socket_path is not None:
        ipc_path = str(ipc_socket_path.resolve()).replace("\\", "\\\\").replace('"', '\\"')
        ipc_rules = f'''
(allow network-outbound (literal "{ipc_path}"))
(allow file-read* (literal "{ipc_path}"))
(allow file-write* (literal "{ipc_path}"))
'''

    # Diamond's established restricted-read pattern: deny home and parent dirs,
    # then explicitly allow workspace, runtime, python stdlib, and python executable
    home_path = str(Path.home()).replace("\\", "\\\\").replace('"', '\\"')
    workspace_parent = str(workspace.resolve().parent).replace("\\", "\\\\").replace('"', '\\"')
    runtime_parent = str(runtime_dir.resolve().parent).replace("\\", "\\\\").replace('"', '\\"')
    stdlib_path_str = str(stdlib_path).replace("\\", "\\\\").replace('"', '\\"')
    platlib_path_str = str(platlib_path).replace("\\", "\\\\").replace('"', '\\"')

    return f'''(version 1)
(deny default)
(allow process-exec)
(allow process-fork)
(allow sysctl-read)
(allow file-read*)
(deny file-read* (subpath "{home_path}"))
(deny file-read* (subpath "{workspace_parent}"))
(deny file-read* (subpath "{runtime_parent}"))
(allow file-read-metadata)
(allow file-read* (subpath "{workspace_path}"))
(allow file-read* (subpath "{runtime_path}"))
(allow file-read* (literal "{python_path}"))
(allow file-read* (subpath "{stdlib_path_str}"))
(allow file-read* (subpath "{platlib_path_str}"))
(allow file-write* (subpath "{runtime_path}"))
(allow file-write* (literal "/dev/null"))
{ipc_rules}
(allow mach-lookup)
(allow ipc-posix-shm*)
'''


def _prepare_test_sandbox(
    request: TestExecutionRequest,
    environment: dict[str, str],
) -> tuple[tuple[str, ...], Path]:
    """Prepare sandbox for test execution. Returns (argv, cleanup_root)."""
    sandbox = sandbox_executable()
    if sandbox is None:
        raise ExecutionGuardError("macOS sandbox-exec is unavailable; test execution cannot be enforced")

    parent = Path(environment.get("TMPDIR") or tempfile.gettempdir())
    if not parent.is_dir():
        raise ValidationError(f"sandbox temporary parent is unavailable: {parent}")

    cleanup_root = Path(tempfile.mkdtemp(prefix="diamond-test-", dir=parent))
    (cleanup_root / ".diamond-sandbox-owned").write_text("owned\n", encoding="utf-8")
    runtime_dir = cleanup_root

    workspace = Path(request.workspace_root).resolve(strict=True)
    test_dir = _validate_test_directory(workspace, request.test_directory)

    profile = _test_sandbox_profile(workspace, runtime_dir, request.ipc_socket_path)

    # Build command argv
    argv = _build_test_argv(request)
    # Change working directory to test directory for discovery
    command = (sandbox, "-p", profile, *argv)

    # Minimal environment - no API keys, no provider credentials
    test_env = {
        "PATH": "/usr/bin:/bin:/opt/homebrew/bin",
        "HOME": str(Path.home()),
        "TMPDIR": str(runtime_dir),
        "XDG_CACHE_HOME": str(runtime_dir),
        "XDG_STATE_HOME": str(runtime_dir),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": "",
        "LC_ALL": "C",
    }

    return command, cleanup_root


# ── Test Execution ─────────────────────────────────────────────────────────

def _parse_unittest_output(stdout: str, stderr: str) -> tuple[int, int, int, int, int]:
    """Parse unittest verbose output for pass/fail/error/skip counts.

    Returns: (tests_run, passed, failed, errored, skipped)
    """
    tests_run = 0
    passed = 0
    failed = 0
    errored = 0
    skipped = 0

    # unittest verbose output goes to stderr, not stdout
    output = stderr if stderr else stdout

    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        # Verbose unittest output: "test_name ... ok" / "FAIL" / "ERROR" / "skipped"
        if line.endswith(" ... ok"):
            tests_run += 1
            passed += 1
        elif line.endswith(" ... FAIL"):
            tests_run += 1
            failed += 1
        elif line.endswith(" ... ERROR"):
            tests_run += 1
            errored += 1
        elif "skipped" in line.lower() and " ... " in line:
            tests_run += 1
            skipped += 1

    return tests_run, passed, failed, errored, skipped


def execute_tests(
    request: TestExecutionRequest,
    store,
    capability_binding_id: str,
) -> TestExecutionResult:
    """Execute authorized tests under Seatbelt sandbox. Fail closed on any violation.

    Authorization is enforced BEFORE subprocess creation via check_test_authorization().
    """
    # FIX B: Authorization check at launch boundary, before any subprocess creation
    if not check_test_authorization(store, request.attempt_id, request.agent_id, request.task_id, capability_binding_id):
        completed_at = utc_now()
        error_msg = "test execution unauthorized: invalid or revoked capability binding"
        stderr_sha256 = digest_text(error_msg)
        return TestExecutionResult(
            attempt_id=request.attempt_id,
            task_id=request.task_id,
            agent_id=request.agent_id,
            workspace_root=request.workspace_root,
            test_directory=request.test_directory,
            pattern=request.pattern,
            started_at=utc_now(),
            completed_at=completed_at,
            exit_code=-1,
            signal=None,
            timeout=False,
            tests_run=0,
            tests_passed=0,
            tests_failed=0,
            tests_errored=1,
            tests_skipped=0,
            stdout_sha256=None,
            stderr_sha256=stderr_sha256,
            stdout_bytes=0,
            stderr_bytes=len(error_msg.encode("utf-8")),
            sandbox_cleanup_ok=True,
        )

    started_at = utc_now()
    cleanup_root = None
    sandbox_cleanup_ok = True

    try:
        # Validate request
        if request.timeout_seconds > _MAX_TIMEOUT_SECONDS:
            raise ValidationError(f"timeout_seconds exceeds maximum: {_MAX_TIMEOUT_SECONDS}")

        workspace = Path(request.workspace_root).resolve(strict=True)
        test_dir = _validate_test_directory(workspace, request.test_directory)

        # Build minimal environment
        environment = {
            "PATH": "/usr/bin:/bin:/opt/homebrew/bin",
            "HOME": str(Path.home()),
            "LC_ALL": "C",
        }

        # Prepare sandbox
        command, cleanup_root = _prepare_test_sandbox(request, environment)

        # Execute
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            cwd=str(test_dir),
            env=environment,
            start_new_session=os.name == "posix",
        )

        try:
            stdout, stderr = process.communicate(timeout=request.timeout_seconds)
            exit_code = process.returncode
            signal_received = None
            timeout = False
        except subprocess.TimeoutExpired:
            # Kill the process group
            if process.pid and process.pid > 0:
                try:
                    os.killpg(os.getpgid(process.pid), signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    try:
                        process.kill()
                    except (ProcessLookupError, PermissionError):
                        pass
            stdout, stderr = process.communicate()
            exit_code = -1
            signal_received = signal.SIGKILL
            timeout = True

        completed_at = utc_now()

        # Bound output
        stdout = (stdout or "")[:_MAX_STDOUT]
        stderr = (stderr or "")[:_MAX_STDERR]
        stdout_bytes = len(stdout.encode("utf-8"))
        stderr_bytes = len(stderr.encode("utf-8"))
        stdout_sha256 = digest_text(stdout) if stdout else None
        stderr_sha256 = digest_text(stderr) if stderr else None

        # Parse results
        tests_run, passed, failed, errored, skipped = _parse_unittest_output(stdout, stderr)

        return TestExecutionResult(
            attempt_id=request.attempt_id,
            task_id=request.task_id,
            agent_id=request.agent_id,
            workspace_root=request.workspace_root,
            test_directory=request.test_directory,
            pattern=request.pattern,
            started_at=started_at,
            completed_at=completed_at,
            exit_code=exit_code,
            signal=signal_received,
            timeout=timeout,
            tests_run=tests_run,
            tests_passed=passed,
            tests_failed=failed,
            tests_errored=errored,
            tests_skipped=skipped,
            stdout_sha256=stdout_sha256,
            stderr_sha256=stderr_sha256,
            stdout_bytes=stdout_bytes,
            stderr_bytes=stderr_bytes,
            sandbox_cleanup_ok=sandbox_cleanup_ok,
        )

    except Exception as exc:
        completed_at = utc_now()
        # Return failure result with error in stderr
        error_msg = f"test execution failed: {exc}"
        stderr_sha256 = digest_text(error_msg)
        return TestExecutionResult(
            attempt_id=request.attempt_id,
            task_id=request.task_id,
            agent_id=request.agent_id,
            workspace_root=request.workspace_root,
            test_directory=request.test_directory,
            pattern=request.pattern,
            started_at=started_at,
            completed_at=completed_at,
            exit_code=-1,
            signal=None,
            timeout=False,
            tests_run=0,
            tests_passed=0,
            tests_failed=0,
            tests_errored=1,
            tests_skipped=0,
            stdout_sha256=None,
            stderr_sha256=stderr_sha256,
            stdout_bytes=0,
            stderr_bytes=len(error_msg.encode("utf-8")),
            sandbox_cleanup_ok=sandbox_cleanup_ok,
        )
    finally:
        # Cleanup sandbox runtime
        if cleanup_root is not None:
            try:
                cleanup_runtime(cleanup_root)
            except Exception:
                sandbox_cleanup_ok = False


# ── Evidence Persistence ──────────────────────────────────────────────────

def persist_test_evidence(
    store,
    result: TestExecutionResult,
    command_prefix: str,
    capability_binding_id: str,
) -> None:
    """Persist test execution evidence to EventStore.

    Ensures zero-test discovery is never recorded as successful verification.
    """
    if not store._database_present():
        return

    from .runtime_store import AgentRuntimeStoreMixin
    from .validation import canonical_json

    # REQUIREMENT: Successful verification requires ALL of the following:
    # 1. The test process completed successfully (exit_code == 0)
    # 2. The execution did not time out (timeout == False)
    # 3. At least one test was actually discovered and executed (tests_run > 0)
    # 4. No test failures occurred (tests_failed == 0)
    # 5. No test errors occurred (tests_errored == 0)
    # 6. The result is not malformed, incomplete, or otherwise unverifiable
    is_successful_verification = (
        result.exit_code == 0
        and not result.timeout
        and result.tests_run > 0
        and result.tests_failed == 0
        and result.tests_errored == 0
    )

    payload = {
        "attempt_id": result.attempt_id,
        "task_id": result.task_id,
        "agent_id": result.agent_id,
        "workspace_root": result.workspace_root,
        "test_directory": result.test_directory,
        "pattern": result.pattern,
        "started_at": result.started_at,
        "completed_at": result.completed_at,
        "exit_code": result.exit_code,
        "signal": result.signal,
        "timeout": result.timeout,
        "tests_run": result.tests_run,
        "tests_passed": result.tests_passed,
        "tests_failed": result.tests_failed,
        "tests_errored": result.tests_errored,
        "tests_skipped": result.tests_skipped,
        "stdout_sha256": result.stdout_sha256,
        "stderr_sha256": result.stderr_sha256,
        "stdout_bytes": result.stdout_bytes,
        "stderr_bytes": result.stderr_bytes,
        "sandbox_cleanup_ok": result.sandbox_cleanup_ok,
        "capability_binding_id": capability_binding_id,
        "is_successful_verification": is_successful_verification,
    }

    command_id = f"{command_prefix}:test:{result.attempt_id}:{int(time.time() * 1000)}"

    with store._connection(write=True) as conn:
        AgentRuntimeStoreMixin._runtime_event(
            conn,
            entity_type="test_execution",
            entity_id=result.agent_id,
            revision=1,
            event_type="COMPLETED" if is_successful_verification else "FAILED",
            command=command_id,
            payload=canonical_json(payload),
        )


# ── Capability Authorization Check (corrected for actual schema) ──────────

def check_test_authorization(
    store,
    attempt_id: str,
    agent_id: str,
    task_id: str,
    capability_binding_id: str,
) -> bool:
    """Verify the attempt holds a valid test execution capability binding.

    Checks capability_bindings table for authoritative binding matching
    the attempt_id and binding_id. Verifies task identity, agent identity,
    session identity (including affirmative identity_verified), attempt
    lifecycle state, and capability binding existence using authoritative
    persisted state. Fails closed on any error or missing DB.

    Authoritative relationships:
    - capability_bindings.binding_id = accepted_packet_id
    - capability_bindings.attempt_id = attempts.attempt_id
    - attempts.attempt_id -> attempt_session_bindings.attempt_id
      -> agent_sessions.session_id -> agent_sessions.agent_id
      -> agent_identities.agent_id
    - agent_identities.task_id = task_id, agent_identities.attempt_id = attempt_id
    - agent_identities.agent_id = agent_sessions.agent_id = requesting agent_id

    NOTE: Capability revocation cannot be verified within this function.
    The capability_bindings table is immutable (triggers prevent UPDATE/DELETE).
    There is no authoritative revocation flag or status column in the schema.
    The capability_usage table records usage observations but does not represent
    current authorization state. If revocation verification is required, it must
    be performed by an external authority before calling this function.
    """
    if not store._database_present():
        return False

    try:
        with store._connection(write=False) as conn:
            # Check for valid capability binding and authoritative agent/session identity
            # Diamond's production model: binding_id = accepted_packet_id
            # Require explicit identity_verified=1 on the session (default is 0 on creation)
            row = conn.execute(
                """SELECT cb.binding_id, cb.task_id, cb.attempt_id,
                          a.status,
                          ai.agent_id as ai_agent_id, ai.task_id as ai_task_id, ai.attempt_id as ai_attempt_id,
                          s.session_id, s.agent_id as s_agent_id, s.status as session_status,
                          s.identity_verified as session_identity_verified
                   FROM capability_bindings cb
                   JOIN attempts a ON a.attempt_id = cb.attempt_id
                   JOIN attempt_session_bindings asb ON asb.attempt_id = a.attempt_id
                   JOIN agent_sessions s ON s.session_id = asb.session_id
                   JOIN agent_identities ai ON ai.agent_id = s.agent_id
                   WHERE cb.binding_id = ? AND cb.attempt_id = ?""",
                (capability_binding_id, attempt_id),
            ).fetchone()

            if row is None:
                return False

            # Verify task identity matches (from capability_binding)
            if row["task_id"] != task_id:
                return False

            # Verify task identity matches (from agent_identities)
            if row["ai_task_id"] != task_id:
                return False

            # Verify agent identity matches across the chain
            if row["ai_agent_id"] != agent_id:
                return False
            if row["s_agent_id"] != agent_id:
                return False

            # Verify attempt identity matches (from agent_identities)
            if row["ai_attempt_id"] != attempt_id:
                return False

            # Verify attempt is in an authorized active state
            # Eligible states: INTENDED, STARTED
            # Ineligible: SUCCEEDED, FAILED, AMBIGUOUS, CANCELLED
            if row["status"] not in ("INTENDED", "STARTED"):
                return False

            # Verify session is active/valid
            if row["session_status"] not in ("ACTIVE", "CREATED"):
                return False

            # Verify session identity has been affirmatively verified
            # agent_sessions.identity_verified defaults to 0 (False) on creation
            # and must be explicitly set to 1 via verify_session_identity()
            if not row["session_identity_verified"]:
                return False

            # FAIL-CLOSED: Current capability revocation cannot be authoritatively
            # verified within this function. The capability_bindings table is immutable
            # (triggers prevent UPDATE/DELETE) and has no revocation flag/status column.
            # The capability_usage table records usage observations only, not current
            # authorization state. An immutable binding record is NOT sufficient for
            # ongoing authorization. External authority must verify revocation state
            # before calling this function. Until that check exists, deny all.
            return False
    except Exception:
        return False