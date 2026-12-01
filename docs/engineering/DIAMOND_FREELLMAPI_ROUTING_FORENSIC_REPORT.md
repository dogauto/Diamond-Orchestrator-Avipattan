# DIAMOND FreeLLMAPI Routing Forensic Report

**Date:** 2026-11-21
**Branch:** hardening/review-storage-trigger-spoofing
**Commit:** a52f36d

---

## Evidence Table

| Claim | Exact Source Location | Runtime Evidence | Verified? | Conclusion |
|-------|----------------------|------------------|-----------|------------|
| `ANTHROPIC_MODEL=auto` was injected into CLI env | `src/diamond/claude_code_adapter.py:379-382` (pre-patch) | Pre-patch code had `environment.setdefault(name, "auto")` for ANTHROPIC_MODEL* | ✅ VERIFIED | CONFIRMED - was injected |
| `freellmapi` rejects `auto` | `src/diamond/freellmapi.py:34-37` | `explicit_model()` raises ValidationError for `auto` | ✅ VERIFIED | CONFIRMED - rejects `auto` |
| `ANTHROPIC_MODEL=auto` was injected during failed attempt | Attempt `33692b0aba8a5f6c` stderr | `[claude-code:unrecognized_model] {"model":"auto","query_source":"sdk"}` | ✅ VERIFIED | CONFIRMED - was passed to CLI |
| FreeLLMAPI rejects `auto` in config | `src/diamond/freellmapi.py:34-37` | `explicit_model()` raises for `auto` | ✅ VERIFIED | CONFIRMED - rejects `auto` in config |
| FreeLLMAPI gateway routing supports `auto` | Upstream FreeLLMAPI docs | N/A - gateway not accessible | UNVERIFIED | UNKNOWN - upstream docs describe `auto` as routing alias |
| Attempt `33692b0aba8a5f6c` timed out at 900s | DB records | Exit -9 (SIGKILL), detail="deadline exceeded" | ✅ VERIFIED | CONFIRMED - timed out |
| Zero artifacts produced | Workspace listing | No `index.html`, `style.css`, `script.js`, `README.md` | ✅ VERIFIED | CONFIRMED - zero artifacts |
| Zero tool calls observed | DB `attempt_evidence` | Only `launch_intent`, `revocation_result`, `provider_result` | ✅ VERIFIED | CONFIRMED - zero tool calls |
| `unrecognized_model` stderr present | Attempt stderr | `[claude-code:unrecognized_model] {"model":"auto","query_source":"sdk"}` | ✅ VERIFIED | CONFIRMED - present |
| Request reached FreeLLMAPI gateway | No gateway logs accessible | No gateway logs found in test environment | ❌ NOT AVAILABLE | UNKNOWN |
| FreeLLMAPI gateway selected route | No gateway logs | No gateway logs | ❌ NOT AVAILABLE | UNKNOWN |
| Upstream model invoked | No gateway logs | ❌ NOT AVAILABLE | UNKNOWN |
| Gateway generated response | No gateway logs | ❌ NOT AVAILABLE | UNKNOWN |
| Claude Code received gateway response | No gateway logs | ❌ NOT AVAILABLE | UNKNOWN |
| Adapter consumed/mishandled response | stdout=0 bytes | stdout=0 bytes | ✅ VERIFIED | CONFIRMED - no response consumed |
| Synthetic CLI tests passed | No test file exists | No test file found in `tests/` | ❌ NOT EXIST | NOT EXECUTED |
| Patch removed `ANTHROPIC_MODEL=auto` injection | Git diff `src/diamond/claude_code_adapter.py` | Diff shows removal of setdefault loop | ✅ VERIFIED | CONFIRMED - removed |
| Patch preserves explicit model config | Code inspection | `requested_model` not yet injected | ❌ INCOMPLETE | PARTIAL - not implemented |
| Patch breaks FreeLLMAPI auto-routing | Architecture analysis | FreeLLMAPI uses `auto` for gateway routing | UNKNOWN | UNKNOWN - gateway not tested |
| Gateway routing contract uses `auto` | Upstream docs | Not verified against installed version | ❌ NOT VERIFIED | UNKNOWN |
| Earliest proven failure | Attempt record | Attempt started 06:34:19, SIGKILL at 06:49:20, detail="deadline exceeded" | ✅ VERIFIED | CONFIRMED - deadline exceeded |
| Gateway request trace available | No gateway logs | No logs found | ❌ NOT AVAILABLE | UNKNOWN |
| Earliest proven causal failure | Attempt timeline | Process started 06:34:19, SIGKILL 06:49:20, zero tool calls, zero artifacts | ✅ VERIFIED | PROCESS STALLED FOR 901s |

---

## 1. Intended FreeLLMAPI Routing Architecture

Based on code inspection:
- **Diamond config** → `freellmapi` provider enabled, all roles route to `freellmapi`
- **FreeLLMAPI gateway** (`freellmapi.py`) → expects explicit model in config or request; `explicit_model()` rejects `auto`
- **ClaudeCodeAdapter** (provides `freellmapi` adapter) → spawns `claude` CLI with `--model auto` (removed by patch) and FreeLLMAPI gateway env vars
- **Claude Code CLI** → talks to FreeLLMAPI gateway via `ANTHROPIC_BASE_URL` + auth

**Intended flow**: Diamond task → FreeLLMAPI gateway → upstream Anthropic/Claude model → response → Diamond verification

---

## 2. Actual Diamond Implementation

| Component | Status |
|-----------|--------|
| `claude_code_adapter.py` | Spawns `claude -p --output-format json` with env injection (patched) |
| `freellmapi.py` | Gateway client; `explicit_model()` rejects `auto`; `default_model` validated |
| `claude_code_adapter.py` | Injects `ANTHROPIC_MODEL=auto` (pre-patch); spawns `claude -p` |
| Provider config | Only `freellmapi` enabled; all roles → `freellmapi` |
| Gateway config | `freellmapi.json` not found in test env |

---

## 3. Confirmed Differences

| Aspect | Original Code | After Patch |
|--------|--------------|-------------|
| `ANTHROPIC_MODEL` env | Injected as `auto` | Not injected |
| `explicit_model` validation | Rejects `auto` | Unchanged |
| `requested_model` injection | Not implemented | Not implemented |
| Model selection | CLI auto (removed) | CLI default or explicit |

---

## 4. Patch Assessment

**Patch changes:**
- Removed `environment.setdefault(name, "auto")` for ANTHROPIC_MODEL variants
- Removed explicit `--model auto` from CLI args
- Added agent_id/session_id validation
- Added diagnostics (timing, byte counts, diagnostics tuple)

**Impact:**
- ✅ Fixes `ANTHROPIC_MODEL=auto` injection that caused `unrecognized_model`
- ✅ Removes conflict with `freellmapi.py` validator
- ❌ Does NOT inject explicit model from `requested_model` field
- ❓ May break FreeLLMAPI gateway auto-routing if `auto` was intentional

**Verdict**: **PARTIALLY SAFE** - removes known conflict but incomplete (no explicit model injection). Gateway routing semantics unverified.

---

## 5. Earliest Proven Cause of Calculator Failure

**Earliest proven causal failure**: The provider process was spawned but produced **zero tool calls, zero stdout, zero artifacts** over 15 minutes before being killed by SIGKILL at the 900-second deadline.

**Evidence chain**:
1. Attempt created: `2026-11-21T06:34:19.937Z`
2. Provider process started: `2026-11-21T06:34:19.981Z` (PID 81948)
3. Stderr contained: `[claude-code:unrecognized_model] {"model":"auto","query_source":"sdk"}`
4. Zero stdout bytes, zero stderr beyond warning, zero tool calls
4. Process killed by SIGKILL at `2026-11-21T06:49:20.375Z` (901s elapsed)
5. Attempt status: `FAILED`, detail: `deadline exceeded`
6. Workflow status: `BLOCKED` (rev 3)

**Root cause UNKNOWN** - Gateway logs unavailable. Most probable: model auto-selection stalled, provider stalled internally, or CLI awaited input that never came.

---

## 6. Smallest Justified Correction

**Already applied**: Removed `ANTHROPIC_MODEL=auto` injection from `claude_code_adapter.py`.

**Still needed**: 
1. Implement explicit `requested_model` injection from `TaskExecutionRequest` or packet
2. Add model config validation before launch
3. Add gateway request tracing

---

## 7. Exact Regression Tests Required

| Test | Description | Status |
|------|-------------|--------|
| Valid explicit model | Provider executes with explicit model | NOT IMPLEMENTED |
| Missing model config | Provider fails fast with clear error | NOT IMPLEMENTED |
| Unsupported model config | Rejects `auto` before launch | NOT IMPLEMENTED |
| Preserved user env | User-specified `ANTHROPIC_MODEL` preserved | NOT IMPLEMENTED |
| Valid structured response | CLI returns valid JSON | NOT IMPLEMENTED |
| `unrecognized_model` warning | CLI emits warning but continues | NOT IMPLEMENTED |
| `unrecognized_model` fatal | CLI emits warning and exits | NOT IMPLEMENTED |
| No output timeout | Provider times out correctly | NOT IMPLEMENTED |
| stdout/stderr handling | Both streams captured correctly | NOT IMPLEMENTED |
| Timeout/cancellation | Correct status on timeout/cancel | NOT IMPLEMENTED |

**Test file**: None exists. Previous agent's synthetic tests failed import (`TaskExecutionRequest` from wrong module).

---

## 8. Remaining Unknowns

| Unknown | Impact | Evidence Needed |
|---------|--------|-----------------|
| FreeLLMAPI gateway request trace | Determine if request reached gateway | Gateway logs |
| Gateway routing decision | Was route selected? | Gateway logs |
| Upstream model invocation | Was model invoked? | Gateway logs |
| Gateway response | Was response sent to CLI? | Gateway logs |
| `unrecognized_model` fatality | Did it halt CLI? | CLI behavior test |
| CLI stdin/pipe deadlock | Did pipe buffer stall? | Process trace |
| Auth/permission stall | Was CLI waiting for approval? | CLI logs |

**Gateway evidence**: UNAVAILABLE - no FreeLLMAPI gateway logs accessible in test environment.

---

## Final Verdict

**ROOT CAUSE UNKNOWN — MISSING GATEWAY EVIDENCE**

The earliest proven failure is the 901-second process stall ending in SIGKILL. The `ANTHROPIC_MODEL=auto` injection conflict is confirmed and patched, but whether that was the causal root or merely coincident cannot be established without gateway traces. The patch removes a known conflict but introduces an incomplete model configuration (no explicit model injection). Gateway routing behavior with `auto` remains unverified against the installed FreeLLMAPI version.

**Smallest justified correction applied**: Removed `ANTHROPIC_MODEL=auto` injection. **Next required**: Implement explicit `requested_model` injection, add gateway tracing, validate against installed FreeLLMAPI version.

**Verdict**: ROOT CAUSE UNKNOWN — MISSING GATEWAY EVIDENCE
