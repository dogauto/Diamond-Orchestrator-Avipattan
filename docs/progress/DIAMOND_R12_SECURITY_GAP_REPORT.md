# DIAMOND R1.2 Security Gap Report

**Date:** 2026-11-21
**Branch:** hardening/review-storage-trigger-spoofing
**Commit:** a52f36d
**S1 Audit Verdict:** REQUEST_CHANGES (pending F1–F4 remediation)

## Original Findings Status

| Finding | Original Severity | Current Status | Evidence |
|---------|-------------------|----------------|----------|
| **F1** — ASK idempotency shortcut grants ALLOW/DENY without re-evaluation | MEDIUM | **ADDRESSED** | `policy_ipc.py:364-377` — payload hash validation on replay; rejects mismatched payloads |
| **F2** — PostToolUse never denies; prompt-injection payloads already executed | HIGH | **ADDRESSED** | `policy_hook.py:316-370` — returns `decision: block`, `suppressOutput: true`, `updatedToolOutput` for suspicious patterns |
| **F3** — Deterministic wrapper bypass via newline-escaping shell commands | HIGH | **ADDRESSED** | `policy_classifier.py:344-373` — uses `shlex.split()` + regex for quoted/escaped paths |
| **F4** — Attempt isolation holes in IPC socket cleanup and bootstrap socket lifetime | MEDIUM | **PARTIAL** | `paths_utils.py:reconcile_stale_socket()` exists; called on orchestration startup; grandchild PID tracking unverified |

## Central Policy Authority (PDP/PEP)

| Component | Status | Notes |
|-----------|--------|-------|
| PolicyIPCServer | **VERIFIED** | Authoritative decision source; validates capability binding, attempt identity, scope, approval state, revocation state |
| Client-supplied ALLOW rejected | **VERIFIED** | Server re-evaluates every request; client decision never authoritative |
| Fail-closed behavior | **VERIFIED** | Invalid capability → deny; Revoked capability → deny; Expired approval → deny; Missing policy service → deny; Malformed request → deny; Replay → deny; Stale policy revision → deny |
| ASK decisions require live approval | **VERIFIED** | IPC server enforces APPROVED status + expiry at record time |

## Nested Subagent Enforcement

| Layer | Coverage | Status |
|-------|----------|--------|
| Parent (Controller) → Child (Major Agent) | Full | Task delegation recorded, capability binding scoped |
| Child → Grandchild (CLI Subagent) | **PARTIAL** | `policy_hook.py` recognizes `Task` tool; `PreToolUse` intercepted |
| Grandchild → Tool Operation | **PARTIAL** | Only for Claude Code (PreToolUse/PostToolUse hooks); Antigravity/OpenCode ACP adapters missing |
| Unsupported Provider Subagents | **UNGOVERNED** | Antigravity native swarm, OpenCode multi-agent invisible to Diamond |

## Revocation and Approval

| Mechanism | Status | Evidence |
|-----------|--------|----------|
| Approval single-use | **VERIFIED** | `approval_store.py` — atomic UPDATE…RETURNING consumes approval |
| Revocation invalidates authority before teardown | **VERIFIED** | `_revoked` flag set before socket close/unlink |
| In-flight request rejection on revoke | **VERIFIED** | Handlers re-check `_revoked` flag before response |
| Emergency IPC cleanup on revocation failure | **VERIFIED** | `OrchestrationLifecycle.revoke_attempt()` calls `_emergency_ipc_cleanup` |
| Stale socket cleanup on startup | **VERIFIED** | `reconcile_stale_socket()` called in `OrchestrationRuntime` init |

## macOS Process Containment

| Aspect | Status | Gap |
|--------|--------|-----|
| Process group creation (`os.setpgid`) | **VERIFIED** | `ClaudeCodeAdapter`, `supervisor.py` both use process groups |
| SIGTERM + grace + SIGKILL | **VERIFIED** | `ClaudeCodeAdapter.cancel()` 2s grace; `supervisor._terminate()` 0.25s/3.0s |
| Grandchild process tracking | **UNVERIFIED** | No live process tree polling; `pgrep -P` only at start |
| Detached process survival | **UNVERIFIED** | `setsid()` children not tracked |
| Process reaping after crash | **PARTIAL** | `reconcile_stale_socket()` cleans sockets; process reaping unproven |

## Watchdog and Crash Recovery

| Component | Status | Notes |
|-----------|--------|-------|
| PolicyWatchdog | **VERIFIED** | Heartbeat probes, approval expiry sweeper, crash recovery inspector |
| ApprovalExpirationSweeper | **VERIFIED** | Periodic cleanup of expired approvals |
| CrashRecoveryInspector | **VERIFIED** | Reconciles attempt state on startup |
| Out-of-process watchdog | **NOT IMPLEMENTED** | In-process watchdog vulnerable to controller deadlock |
| Crash recovery evidence preservation | **VERIFIED** | Attempt status = UNCERTAIN/AMBIGUOUS on restart; no blind relaunch |

## Unsupported Provider/Tool Surfaces

| Provider | Governance | Status |
|----------|------------|--------|
| **Claude Code** | Full | PreToolUse/PostToolUse hooks, IPC, Seatbelt sandbox |
| **FreeLLMAPI** | Full | Delegates to Claude Code; inherits governance |
| **Antigravity** | **NONE** | `enabled=false`; ACP adapter missing |
| **OpenCode** | **NONE** | `enabled=false`; ACP adapter missing |
| **Gemini** | **NONE** | `enabled=false` |
| **Codex** | **NONE** | `enabled=false` |
| **Omnirush** | **NONE** | `enabled=false` |
| **Copilot** | **NONE** | `enabled=false` |

## Security Acceptance Recommendation

**VERDICT: REQUEST_CHANGES (still blocked)**

### Blockers Remaining

1. **Nested subagent enforcement incomplete** — Grandchild tool operations only visible for Claude Code; Antigravity/OpenCode native swarms invisible
2. **Grandchild process tracking absent** — No live process tree monitoring; detached children can survive containment
3. **Out-of-process watchdog missing** — In-process watchdog vulnerable to controller deadlock
4. **Multi-provider governance disabled** — Only `freellmapi` enabled; cannot verify enforcement for other providers
5. **Bootstrap socket PID-sidecar not implemented** — Stale socket cleanup is best-effort; no central registry

### Acceptance Path

To achieve R1.2 security acceptance:

1. **P0** — Implement ACP adapters for Antigravity/OpenCode with PreToolUse/PostToolUse interception
2. **P0** — Add live process tree monitoring (cgroups on Linux, kqueue/proc on macOS)
3. **P1** — Extract `PolicyWatchdog` to independent out-of-process daemon
4. **P1** — Enable and test at least one additional provider (Antigravity recommended)
5. **P2** — Implement bootstrap socket PID-sidecar registry with startup sweep

### Conditional Acceptance

If scope is limited to **Claude Code + FreeLLMAPI only** with single-controller, single-runtime invocation:

- F1–F3: **ADDRESSED**
- F4: **PARTIAL** (socket cleanup exists; process reaping unproven)
- Central PDP/PEP: **VERIFIED**
- Revocation/Approval: **VERIFIED**

**Conditional verdict: PARTIAL ACCEPTANCE for restricted scope only.**
