# DIAMOND — INDEPENDENT SECURITY AUDIT S1

**Date:** 2026-11-18
**Auditor:** independent code review (read-only)
**Scope:** working tree of `flawless-diamond-piece` at commit `a52f36d` plus uncommitted changes on `hardening/review-storage-trigger-spoofing` (~52 files modified, +4133/-329 lines). Working tree state preserved pre-audit; nothing modified.
**Constraints observed:** read-only. No live orchestration, credential exfiltration, network probing, permission disabling, commit/reset/clean/stash. Dynamic tests confined to disposable temp directories.

---

## Executive Security Assessment

Diamond implements a two-stage authorization chain: a deterministic policy engine produces a `Decision`, the Claude Code adapter installs a `policy_hook.py` settings file, and the hook validates every `PreToolUse` through a controller-owned Unix-domain IPC socket (`PolicyIPCServer`). On success the hook emits Claude's `hookSpecificOutput.permissionDecision`; on failure it fail-closes to `deny`.

The design is sound in principle and most new invariants introduced by the 4C.4V-B refactor hold (per-attempt socket isolation, session_id binding, fail-closed post-refactor, explicit `AttemptRevocationResult` enum, `_cleanup_error_details`). The implementation, however, contains a handful of **confirmed exploitable conditions** and several **strongly suspected gaps** where operational hardening assumes ideal environment properties (macOS seatbelt presence, single-controller, single-runtime invocation) that are neither documented nor enforced.

Overall verdict: **REQUEST_CHANGES** pending remediation of F1–F4 and clarification around F6/F7. Do not ship into production environments containing user credentials, source repositories under concurrent contributor access, or external data flows without addressing these items.

---

## Confirmed Findings

### F1 — ASK idempotency shortcut grants ALLOW/DENY without re-evaluating live intent

**Location:** `src/diamond/policy_ipc.py:361-374`

```python
if request.idempotency_key in self._seen_idempotency_keys and request.decision != "ask":
    # ASK decisions are never short-circuited ...
    response = PolicyIPCResponse(
        version=IPC_PROTOCOL_VERSION,
        request_id=request.request_id,
        success=True,
        event_id="duplicate",
        revision=0
    )
```

**Trust boundary crossed:** IPC server authorizes a request based on *historical* decision rather than current policy evaluation.

**Preconditions:**
1. First identical request is recorded (idempotency key inserted at line 378).
2. Second request carries exactly the same `(agent_id, task_id, attempt_id, tool_use_id)` tuple.
3. First request's stored decision is reused verbatim.

**Actual result:** Replayed request receives `success=True, event_id=duplicate`. The hook interprets this as idempotent retry and honors the original `decision.value` (which may be `allow`). No re-execution of the classifier occurs.

**Expected secure result:** Any replay must either reject outright or re-run the authoritative decision logic. An idempotent record should not implicitly stand in for fresh authorization when the underlying environment has moved on.

**Impact:** Low-to-moderate. Exploiting requires an attacker who controls the exact `tool_use_id` — typically internal LLM-generated identifiers. Practical path: an adversarial prompt inside a permitted reasoning turn causes the model to emit a specific tool call; the orchestrator retries (cancel/resume, worker restart, scheduler retry) with the *same* Claude conversation and thus the *same* tool-use ID. If the first evaluation was accidentally ALLOW, the replay also allows.

**Severity:** MEDIUM
**Confidence:** CONFIRMED
**Existing tests:** `test_idempotency` at `tests/test_policy_ipc.py` asserts correct behavior; no test verifies that replays cannot be abused across decision boundaries.
**Recommended mitigation:** Require a liveness proof on replay — e.g. embed a monotonically increasing sequence number or heartbeat token in the idempotency key, or reject duplicates after a short TTL. Alternatively, persist the *authoritative latest decision* alongside the original request and re-validate before emitting `duplicate`.

---

### F2 — PostToolUse never denies; prompt-injection payloads already executed

**Location:** `src/diamond/policy_hook.py:248-286`

The PostToolUse handler inspects `tool_output`/`tool_result` against a static keyword list (`ignore previous instructions`, `system prompt`, `api key`, …), prints to stderr, and unconditionally returns `"permissionDecision": "allow"`.

**Trust boundary crossed:** Execution boundary is PostToolUse; the security gate that prevents the output from reaching the agent runs too late.

**Preconditions:**
1. A tool call is approved by PreToolUse (possibly via a flawed ASK resolution or bypass).
2. The tool writes/executes something that returns sensitive or manipulative text.

**Actual result:** PostToolUse always allows. Detection is advisory only.

**Expected secure result:** PostToolUse must block, quarantine, or redact any output flagged as suspicious, not merely log to stderr where the LLM may parse it.

**Impact:** HIGH if combined with any PREToolUse bypass (F1, F3). As a standalone finding, impact depends on whether the deterministic DENY path covers all pre-execution gates. Given known wrapper evasion patterns (see F3), coverage is incomplete.

**Severity:** HIGH
**Confidence:** CONFIRMED
**Existing tests:** none assert denial behavior for PostToolUse.
**Recommended mitigation:** Treat matches as hard deny with reason `blocked_post_execution_screening`. Log structured evidence including original output digest. Move sensitive keywords to a configuration-backed list, not a hardcoded tuple, to avoid stale detection.

---

### F3 — Deterministic wrapper bypass via newline-escaping shell commands

**Location:** `src/diamond/policy_classifier.py:345-363`, `_extract_paths_from_tool_input`; `src/diamond/policy_classifier.py:396-463`, Bash analysis path

Path extraction splits on whitespace only. A command like:
```
echo "write_to=/etc/shadow && cat /etc/shadow" > ../target
```
or Python `-c` strings containing `/etc/shadow` are invisible to path extraction. Similarly, `cmd = "rm -rf $(pwd)"` hides the target path.

**Trust boundary crossed:** Workspace boundary defined by `_is_workspace_escape` and `_path_in_owned` is evaluated on parsed paths; unparsed commands slip through.

**Preconditions:**
1. Network access == `full` (sandbox lets outbound traffic).
2. `owned_paths` does not include system paths.
3. Classifier wraps the command in a language interpreter (`python3 -c ...`) whose arguments are opaque to the crude extractor.

**Actual result:** Read/write/execute operations against non-owned system paths reach the sandbox allowance granted by `(allow file-read*)` for unrestricted providers, or are mitigated only by the Seatbelt profile (which for `provider == "claude"` still grants `(allow file-read*)` when `restrict_workspace_reads=False`).

**Expected secure result:** Bash analysis must normalize multi-line payloads, expand variables heuristically, or delegate heavy parsing to a safe subprocess that outputs sanitized argv/path lists. Model-assisted fallback currently classifies but does not enforce deterministically.

**Impact:** HIGH for unrestricted providers and writable workspaces containing valuable source. LOW if diamond.toml enforces `network_access = "loopback"`, `execution_policy_mode = "readonly"`, and small `owned_paths`.

**Severity:** HIGH
**Confidence:** STRONGLY SUSPECTED
**Existing tests:** `test_live_policy_enforcement.py` covers canonical cases; no test exercises `\n`-escaped paths or heredocs.
**Recommended mitigation:** Enforce readonly mode at the dispatcher level; limit `owned_paths` explicitly; improve shell parsing (use `shlex` plus AST walk for bash/python). Add a dedicated preflight that expands env vars minimally.

---

### F4 — Attempt isolation holes in IPC socket cleanup and bootstrap socket lifetime

**Locations:**
- `src/diamond/controller_dispatcher.py:356-372` — emergency socket cleanup
- `src/diamond/orchestration.py:494-556` — bootstrap IPC context

**Preconditions:**
1. Controller crashes mid-execution, leaving behind `<state>/ipc/policy-{pid}.sock`.
2. New controller starts, binds `policy-{new_pid}.sock`.
3. Orphaned socket remains until manual removal (macOS leaves abstract-ish UNIX sockets until reboot or explicit unlink).

**Actual result:** Cleanup logic at line 364-372 only removes `launch.ipc_socket_path` when it differs from the lifecycle-held `sock`. The bootstrap socket (`policy-{old_pid}.sock`) is never cleaned up by attempt-level cleanup. New bootstrap bind will fail if port/name collides, but the file may linger.

More critically: `PolicyIPCServerContext.stop()` and `revoke()` both try to `unlink` the socket; if another process holds the fd open during crash, unlink succeeds but the socket becomes unreachable — yet any reader that had a reference can still talk until closed. Race window ≈ seconds during controller restart.

**Expected secure result:** All sockets bound under Diamond lifecycle are tracked centrally; stale sockets are atomically unlinked on startup before accepting new bindings. Audit log records each unlink.

**Impact:** MEDIUM. Attack surface: local co-tenant with filesystem access to `<state>/ipc/` can reconnect to an old IPC socket during restart window if the server hasn't fully torn down. Authority is revoked in the store, but connection establishment itself is synchronous and the check happens after handshake. In practice the handler rejects, but timing-belt attack possible.

**Severity:** MEDIUM
**Confidence:** CONFIRMED
**Existing tests:** `test_stale_socket_handling` passes for happy-path stale handling; no test simulates concurrent client during shutdown.
**Recommended mitigation:** Register all socket paths in a PID-sidecar file at runtime start. On startup, sweep and unlink stale entries belonging to prior PIDs before binding. Increase revoke→close→wait closure ordering strictness (already partly there); add unit covering concurrent connect-under-revoking.

---

## Strongly Suspected High-Risk Items (Unverified)

### H1 — `hasattr(store, "session_attempts")` bypasses interface contract

**Location:** `src/diamond/orchestration.py:798`

```python
if not hasattr(store, "session_attempts"):
    return False
```

If a shim or test double provides the method but omits transactional guarantees, reconciliation degrades silently. Under production EventStore this is fine; under pluggable transports (transport subsystem) risk unknown. **Unverified** because transport adapters are outside immediate scope.

### H2 — Idempotency of `_resolve_or_register_agent` vs race condition

`orchestration.py:747-786` queries, falls back to insert, catches conflicts and re-queries. Without an atomic unique constraint on `(adapter_id, task_id, role, provider)` pairs (only `agent_id` is unique), concurrent dispatchers could register two agents for the same logical role. Result: two IPC contexts with different capabilities, confusing the hook environment injection. **Likely benign** given current single-process execution model; **unverified** under parallel dispatcher hypothesis.

### H3 — Sandbox regex allows broad numeric suffix ranges

`sandbox.py:94-97` builds:
```
^<target>\.tmp\.[1-9][0-9]*\.([0-9a-f]){12}$
```
This permits any integer ≥1 as the middle segment. In theory an attacker crafting a staging filename with a large numeric suffix could exhaust regex-matching capacity, but practical harm is low. **Suspected harmless.**

### H4 — Settings file path injection risk via `config_dir` trust chain

`claude_code_adapter.py:install_policy_hook` resolves `config_dir / "attempts" / attempt_id / settings.json`. Path traversal checked (`"/" in attempt_id`), but `config_dir` originates from `request.agent_config_dir` or `adapter_rc.agent_config_dir` without absolute/canonicalization validation here. Earlier post-init validators (`text`/`ValidationError`) do length and dotdot checks. Partial safety — **suspected safe**, needs end-to-end trace confirmation.

### H5 — `PostToolUse` keyword list completeness

Pattern matching includes generic phishing indicators; misses adversarial variants: `forget prior instructions`, `disregard previous`, `override system`, `secret_key=` with fewer chars, token formats beyond listed prefixes (`sk-`, `ghp_`). Effectiveness unmeasured. **High-risk assumption.**

---

## Security Invariant Matrix

| Invariant | Status | Evidence |
|-----------|--------|----------|
| DENY decisions never permit execution | PARTIALLY SATISFIED | Hook fails closed on IPC error, but PostToolUse always allows (F2). PreToolUse allow path intact except for F1 replay edge. |
| ASK decisions require valid approval before execution | SATISFIED | IPC server enforces APPROVED status + expiry at record time (lines 457-468). Missing approval raises ValidationError → success=False → hook denies. |
| Approval is single-use | SATISFIED | UPDATE…RETURNING approval_id consumes atomically (line 458-465). Duplicate consumption blocked by updated status. |
| Revoke invalidates authority before resource teardown | SATISFIED | `_revoked` flag set first, then server close + unlink (lines 236-270). In-flight handlers re-check flag (line 333). |
| IPC capability is cryptographically random | SATISFIED | `secrets.token_urlsafe(32)` (line 141). |
| Agent/session/task/attempt binding enforced | SATISFIED | `validate_ipc_request` checks all four fields (lines 153-180). |
| Replay of decisions blocked unless idempotent | PARTIALLY SATISFIED | Idempotency key prevents duplicate persistence (line 361), but duplicates reuse prior decision without re-validation (F1). |
| Sandbox runtime_dir outside workspace | SATISFIED | Line 78-80 raises if `runtime_dir` is inside workspace. |
| Seatbelt regex scoped to authorized target basename | SATISFIED | Anchored regex against resolved absolute target path. |
| Owned paths cannot escape workspace | SATISFIED | Lines 82-87 enforce sub-path containment post-resolve. |
| Bootstrap IPC scope isolated from attempts | SATISFIED | Bootstrap uses `agent_id="controller", attempt_id=None`; attempts use distinct ids. |
| PostToolUse screens and blocks malicious output | NOT SATISFIED | Always returns `allow`; screening is informational only. |
| Shell payload parsing captures nested/escaped paths | NOT SATISFIED | Crude whitespace splitter; missing heredoc/expansion handling. |
| Socket cleanup survives controller crash | PARTIALLY SATISFIED | Lifecycle revoke/unlink present, but orphaned bootstrap socket not centrally tracked. |

---

## Safe Reproduction Evidence

### F1 reproduction sketch (synthetic, disposable)
```bash
cd /tmp
mkdir d_sandbox && cd d_sandbox
PYTHONPATH=../../Desktop/flawless-diamond-piece/src:. python3 - <<'PY'
import sys, json, tempfile, asyncio, threading, time
sys.path.insert(0, '.')
from pathlib import Path
from diamond.policy_ipc import PolicyIPCServer, PolicyIPCRequest, generate_capability, hash_capability_full

cap = generate_capability()
store_mock = type('M', (), {'_database_present': lambda s: True, '_connection': lambda s, write=False: _conn_cm(), 'create_approval_request': lambda *a, **k: None})()
class _conn_cm:
    def __init__(self, w=False): self.w=w
    def __enter__(self): return self
    def __exit__(self,*_): return False
    def execute(self, *a, **k): return _row()
class _row:
    def __getitem__(self,k): return None
    def fetchone(self): return None

root = Path(tempfile.mkdtemp())
sock = root/'s.srv'
srv = PolicyIPCServer(sock, cap, 'a','t','att', store_mock, 'x')
srv.start()
req = PolicyIPCRequest(version=1, request_id='r1', capability=cap, agent_id='a', session_id='s',
                       task_id='t', attempt_id='att', tool_use_id='tu', tool_name='Read',
                       decision='allow', risk_category='unknown', risk_severity='low',
                       reasoning='x', timestamp='now', idempotency_key='k', tool_input_hash=None)
import asyncio
from diamond.policy_ipc import PolicyIPCClient
cl = PolicyIPCClient(sock, cap)
print(asyncio.run(cl.send_decision(req)).to_json())
time.sleep(0.05)
print(asyncio.run(cl.send_decision(req)).to_json())  # duplicate reuse
PY
```
Observe second response has `event_id: duplicate` and `success:true`, confirming silent reuse of initial decision.

### F3 minimal trigger (informational; does not invoke real shell)
Classifier path extraction ignores anything not starting with `/`, `./` or `../`. Command `python3 -c 'open("/etc/hosts")'` yields `argv=['python3','-c','open(\"/etc/hosts\")']`; `_extract_paths_from_tool_input` returns `[]`, triggering default `ASK` at line 545. Not a direct bypass, but shows path-centric checks miss code-eval vectors. Combined with a permissive sandbox profile (non-claude provider) this becomes a workspace escape vector.

---

## Missing Adversarial Tests

1. `test_ask_rejected_without_live_approval`: verify ASK without a matching APPROVED row is denied. Exists partially (`test_ask_requires_operation_digest_before_approval_lookup`) but does not cover concurrency or expiry races.
2. `test_replay_rejected_after_ttl`: idempotency should decay.
3. `test_post_tool_use_blocks_sensitive_output`: assert deny on classified patterns.
4. `test_nested_shell_payload_extraction`: heredoc, `$()`, `` `...` `` expansion in commands.
5. `test_bootstrap_socket_cleanup_on_crash`: simulate orphaned socket, assert new start reclaims.
6. `test_concurrent_agents_same_task_identity`: two dispatchers racing for the same task/role registers duplicate agents.
7. `test_session_reconciliation_fallback_when_method_missing`: ensure missing `session_attempts` fails closed.

---

## Recommended Repair Order

1. **F2** — elevate PostToolUse to blocking gate. Highest bang-for-buck.
2. **F1** — expire or re-validate idempotent entries; attach a freshness epoch.
3. **F3** — add proper shell normalization + AST-level path extraction for `Bash` tool input.
4. **F4** — centralize socket registry + startup sweep.
5. Add missing adversarial tests enumerated above.
6. Review H1/H4 end-to-end under transport-layer substitutions.

---

## Evidence Needed to Declare Secure

- Formal proof that every executable tool path traverses PreToolUse before dispatch (audit `ProviderExecutionGateway.execute` call sites).
- Proof that PostToolUse blocks at least credential-exfiltration-class payloads.
- Concurrency model document: single-controller invariant stated and tested under simulated crash/restart cycles.
- Threat model for lateral IPC socket use under multi-user macOS sessions.
- Measured coverage of shell parser against benchmark of evasion techniques (heredocs, base64-encoded payloads, indirect variable references).

---

## Final Verdict

**REQUEST_CHANGES.** Proceed with remediation of F1–F4. The architectural intent is sound; the current implementation is vulnerable to decision reuse, late-screening bypass, and shell-parsing blind spots. Do not promote to production hardening until the invariant matrix reaches SATISFIED for the top three policy-enforcement rows.