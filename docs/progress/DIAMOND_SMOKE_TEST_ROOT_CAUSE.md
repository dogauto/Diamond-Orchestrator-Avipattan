# DIAMOND Smoke Test Root Cause Analysis

**Date:** 2026-11-21
**Branch:** hardening/review-storage-trigger-spoofing
**Commit:** a52f36d

## Executive Summary

The live provider smoke test returns `ok: false` and `status: FAIL` despite the attempt executing successfully (`attempt_status: SUCCEEDED`, `returncode: 0`). The root cause is a **marker mismatch** between the test contract expectation and the actual worker output.

## Exact Configured Provider

From `config/diamond.toml`:
```toml
[providers.freellmapi]
executable = "/Users/avipattan/.local/bin/claude"
enabled = true

[roles]
planner = "freellmapi"
researcher = "freellmapi"
architect = "freellmapi"
builder = "freellmapi"
integrator = "freellmapi"
debugger = "freellmapi"
qa = "freellmapi"
reviewer = "freellmapi"
release = "freellmapi"
```

**Configured Provider:** `freellmapi` (only enabled provider)

## Actual Invoked Provider

The execution chain:
1. `diamond smoke --provider freellmapi` → CLI entry
2. `live.smoke()` loads config, selects `Provider.FREELLMAPI`
3. `OrchestrationRuntime` → `ProviderExecutionGateway`
4. `ClaudeCodeAdapter` invoked via `freellmapi` routing
5. FreeLLMAPI client delegates to **Claude Code CLI** (version 2.1.330)
6. Worker process executes under macOS Seatbelt sandbox

**Actual Worker:** Claude Code CLI (invoked via FreeLLMAPI delegation)

## Expected vs Actual Markers

| Field | Value | Source |
|-------|-------|--------|
| **Expected** | `DIAMOND_PERSISTED_FREELLMAPI_OK` | `src/diamond/live.py:127` → `f"DIAMOND_PERSISTED_{provider.value.upper()}_OK"` |
| **Actual** | `DIAMOND_PERSISTED_CLAUDE_OK` | Worker output from underlying Claude Code execution |

The smoke test contract (`live.py` line 100-130) builds the expected marker from the **configured provider** (`freellmapi`), but the actual worker (Claude Code) outputs a marker based on its **own identity**.

## Root Cause

The FreeLLMAPI provider **delegates to Claude Code CLI** as its execution backend. The smoke test assumes the provider's identity determines the marker, but the worker (Claude Code) emits its own canonical marker (`DIAMOND_PERSISTED_CLAUDE_OK`).

This is a **contract mismatch**, not an execution failure:
- Attempt execution: **SUCCEEDED** (`returncode: 0`, `attempt_status: SUCCEEDED`)
- Workspace modification: **YES** (`.claude-flow/` directory created)
- Policy authorization: **WORKED** (IPC socket, capability binding, revocation all functional)
- Marker verification: **FAIL** (test contract expects wrong value)

## Files Involved

| File | Role |
|------|------|
| `src/diamond/live.py:127` | Builds expected marker from `provider.value.upper()` |
| `src/diamond/live.py:100-130` | Smoke test contract verification |
| `src/diamond/routing.py` | Maps `freellmapi` → `ClaudeCodeAdapter` |
| `src/diamond/claude_code_adapter.py` | Executes Claude Code CLI |
| `config/diamond.toml` | Hard-locks all roles to `freellmapi` |

## Root Cause Classification

**Configuration/Contract Defect**, not execution failure.

The smoke test contract assumes `provider.value` uniquely determines the worker's output marker. This assumption breaks when a provider delegates to another CLI as its execution backend.

## Resolution Options

### Option A: Fix Contract (Recommended)
Update smoke test to accept **any valid provider marker** for successful attempts, or derive expected marker from the **actual execution path** rather than configured provider.

```python
# In live.py smoke(): accept any DIAMOND_PERSISTED_*_OK that matches a known provider
valid_markers = {f"DIAMOND_PERSISTED_{p.value.upper()}_OK" for p in Provider}
marker_matches = actual_marker in valid_markers
```

### Option B: Fix Routing
Route `freellmapi` to a provider-specific handler that emits `FREELLMAPI` marker. Requires FreeLLMAPI-native execution path (not currently implemented).

### Option C: Fix Worker Output
Modify FreeLLMAPI client to emit its own marker instead of passing through Claude Code output. Requires worker-side changes.

## Before-and-After Test Results

| Test | Before | After |
|------|--------|-------|
| `diamond smoke --provider freellmapi` | `ok: false`, `status: FAIL` | Pending fix |

## Remaining Live-Provider Limitations

1. **No authenticated Claude Code session** — smoke test uses raw CLI, not OAuth session
2. **Multi-provider routing disabled** — all roles hard-locked to `freellmapi`
3. **Antigravity/OpenCode ACP adapters missing** — no ACP binaries in environment
4. **No live Antigravity/OpenCode smoke tests** — cannot verify their execution paths
5. **Marker contract assumes 1:1 provider:worker identity** — breaks for delegated providers

## Recommendation

Implement **Option A** (contract fix) as minimal safe repair. Add regression test for marker contract. Defer provider-specific execution paths to separate engineering mission.
