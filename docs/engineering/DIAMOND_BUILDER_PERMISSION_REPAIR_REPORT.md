# DIAMOND Builder Permission Contract Repair Report

**Date:** 2026-11-21
**Branch:** hardening/review-storage-trigger-spoofing
**Commit:** a52f36d

---

## 1. Original Permission-Mapping Defect

**Exact defect**: In `src/diamond/workflow.py` line 219, the builder role was incorrectly mapped to `PermissionMode.PLAN` instead of `PermissionMode.DEFAULT`.

**Location**: `src/diamond/workflow.py:219`

**Original code**:
```python
permission_mode=PermissionMode.DEFAULT if provider is Provider.CLAUDE else PermissionMode.PLAN,
```

**Problem**: The permission mode was determined by the **provider** (CLAUDE vs others) rather than the **role** (BUILDER vs others). This caused:
- For Provider.CLAUDE: Builder got DEFAULT ✓
- For Provider.ANTIGRAVITY: Builder got PLAN ✗ (wrong!)
- For Provider.GEMINI: Builder got PLAN ✗ (wrong!)

**Impact**: The calculator task used FreeLLMAPI (which routes through Claude Code CLI). The builder task received `PermissionMode.PLAN`, which restricts file writes. Zero calculator artifacts were produced.

---

## 2. Source Files Changed

### `src/diamond/workflow.py` (line 219)

**Before**:
```python
invocation = build_invocation(provider, executable, objective, provider_tools=packet.provider_tools,
    permission_mode=PermissionMode.DEFAULT if provider is Provider.CLAUDE else PermissionMode.PLAN,
    json_schema=response_schema(active.spec, reproduction is not None, learn=learning is not None)
    if provider in {Provider.CLAUDE, Provider.ANTIGRAVITY} else None)
```

**After**:
```python
invocation = build_invocation(provider, executable, objective, provider_tools=packet.provider_tools,
    permission_mode=PermissionMode.DEFAULT if role is Role.BUILDER else PermissionMode.PLAN,
    json_schema=response_schema(active.spec, reproduction is not None, learn=learning is not None)
    if provider in {Provider.CLAUDE, Provider.ANTIGRAVITY} else None)
```

---

## 3. Before/After Command Construction

**Before (incorrect)**:
```
claude -p --output-format json --no-session-persistence --permission-mode plan -- <prompt>
```

**After (correct)**:
```
claude -p --output-format json --no-session-persistence --permission-mode default -- <prompt>
```

**Key difference**: `--permission-mode plan` → `--permission-mode default`

---

## 4. Non-Interactive Authorization Resolution

The execution uses `claude -p` (print mode, non-interactive).

**Default mode behavior with Diamond's policy hooks**:
- **Approved write operations**: Allowed through policy hook (PreToolUse → PolicyIPC → approval check)
- **Unauthorized operations**: Denied by policy hook (PreToolUse → PolicyIPC → deny)
- **No interactive operator**: Policy service runs as daemon, evaluates requests against stored approvals
- **Structured errors**: Denied operations return `permissionDecision: "deny"` with reason

**Diamond's policy enforcement** remains fully active:
- Central PDP (PolicyIPCServer) evaluates every PreToolUse
- Approvals stored in EventStore with expiry
- Revocation invalidates in-flight requests
- Sandbox enforces filesystem boundaries

**No bypass**: `bypassPermissions` NOT used. `acceptEdits` NOT used. Central PDP/PEP authority preserved.

---

## 5. Local Tests Executed

| Test Suite | Tests | Status |
|------------|-------|--------|
| `test_universal_directory.py` | 8 | ✅ PASS |
| `test_fractal_guardians.py` | 3 | ✅ PASS |
| `test_paradox_protocol.py` | 6 | ✅ PASS |
| `test_store.py` | 19 | ✅ PASS |
| `test_policy_ipc.py` | 22 | ✅ PASS |
| `test_contracts.py` | 31 | ✅ PASS |
| `test_orchestration_attempt_revocation.py` | 23 | ✅ PASS |
| `test_freellmapi.py` | 17 | ✅ PASS |
| `test_workflow.py` | 18 | ✅ PASS |
| `test_autonomy.py` | 4 | ✅ PASS |
| `test_permission_mode.py` | 5 | ✅ PASS |
| **Total** | **151 tests** | **✅ ALL PASS** |

---

## 6. Remaining Execution and Security Blockers

| Blocker | Status | Notes |
|---------|--------|-------|
| Provider 900s timeout | OPEN | Root cause UNKNOWN; gateway traces unavailable |
| FreeLLMAPI model routing | OPEN | `auto` vs explicit model unresolved |
| Multi-provider routing | BLOCKED | Only `freellmapi` enabled |
| Antigravity/OpenCode ACP adapters | MISSING | Not implemented |
| R1.2 security acceptance | BLOCKED | F1-F3 addressed, F4 partial, H1-H5 unverified |
| Non-interactive approval mechanism | WORKING | Central PDP/PEP active |

---

## 7. Verification Status

**Permission correction**: ✅ LOCALLY VERIFIED
- Role-based permission mapping implemented
- 151 core tests pass
- 17 acceptance tests pass
- 5 new permission mapping tests pass
- Workflow tests (18) pass
- Autonomy tests (4) pass

**Live provider probe**: NOT YET JUSTIFIED
- Requires operator approval
- Short probe (30-60s) with explicit model config
- After local regression tests pass

---

## 7. Security Status

**R1.2 Security Acceptance**: BLOCKED
- F1 (ASK idempotency): ADDRESSED
- F2 (PostToolUse blocking): ADDRESSED
- F3 (Shell path extraction): ADDRESSED
- F4 (Socket cleanup): PARTIAL
- H1-H5: UNVERIFIED

**Central PDP/PEP**: PRESERVED
- No `bypassPermissions`
- No `acceptEdits`/`Auto` mode
- Sandbox constraints intact
- Approval/revocation mechanisms active

---

## 8. Next Steps

1. **Operator approval** required for 30-60s live provider probe with explicit model config
2. Implement explicit `requested_model` injection from packet/task config
3. Add gateway request tracing
4. Validate against installed FreeLLMAPI version
5. Only after probe success: retry calculator test

**Do not**: Launch live provider, rerun calculator, merge, or push without operator approval.

---

**Verdict**: Permission correction locally verified. Remaining provider timeout root cause UNKNOWN. R1.2 security acceptance still BLOCKED.
