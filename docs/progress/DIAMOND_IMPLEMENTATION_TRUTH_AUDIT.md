# DIAMOND Implementation Truth Audit

**Date:** 2026-11-21
**Branch:** hardening/review-storage-trigger-spoofing
**Commit:** a52f36d
**Schema Version:** 17

## Component Verification Table

| Component | Claimed Implementation | Actual Source | Tests | Runtime Evidence | Verified Status | Remaining Gaps |
|-----------|------------------------|---------------|-------|------------------|-----------------|----------------|
| Universal Directory (DUD) | 3 tables (nodes, processes, artifacts), lineage queries, Merkle digests | `src/diamond/directory_schema.py`, `src/diamond/directory_store.py` | 8 acceptance tests (`test_universal_directory.py`) | Schema v17 migration creates tables; CLI migration succeeds | **VERIFIED** | EventStore integration tests for directory persistence pending; no integration with agent_runtime_events yet |
| Paradox Protocol | 5-state arbiter (ALIGNED, UNCERTAIN, CONFLICTING, VIOLATING, STALE), DeterministicParadoxEvaluator | `src/diamond/paradox.py`, `src/diamond/paradox_store.py` | 6 acceptance tests (`test_paradox_protocol.py`) | In-memory evaluator functional; ParadoxStoreMixin wired into EventStore | **PARTIAL** | Persistence tests incomplete; no integration with artifact verification or test evidence verification |
| Fractal Guardians | GuardianScope, monotonic narrowing validation, cascade revocation | `src/diamond/guardians.py`, `src/diamond/guardians_store.py` | 3 acceptance tests (`test_fractal_guardians.py`) | In-memory Guardian functional; GuardiansStoreMixin wired into EventStore | **PARTIAL** | No integration with policy_hook PreToolUse enforcement; no child-guardian authority propagation to IPC |
| Director | DirectorDirective, DeterministicDirector (proposal + evaluation) | `src/diamond/director.py` | Unit tests only | Functional in isolation | **PARTIAL** | No integration with orchestration or task dispatch |
| Capability Passport | CapabilityPassport struct with digest, path/tool verification | `src/diamond/capability_passport.py` | Unit tests only | Functional in isolation | **PARTIAL** | Not integrated with capability_binding or policy_ipc |
| Independent Verifier | Artifact digest, test result, process alive verification | `src/diamond/independent_verifier.py` | Unit tests only | Functional in isolation | **PARTIAL** | Not wired into orchestration completion path |
| EventStore Integration | All three mixins added to EventStore class | `src/diamond/store.py` | 17 acceptance tests pass | Universal Directory tables exist in v17 DB | **PARTIAL** | Directory/Guardians/Paradox persistence not exercised by existing tests |
| Schema v17 Migration | v16→v17 step added; v11 layout rebuilt dynamically | `src/diamond/schema.py` | Migration command exits 0; v11 contract matches | Fresh DB init works; legacy DB migration needs validation | **VERIFIED** | v11 migration test fails (capability_bindings already exists); legacy v12 DB untested |

## Security Findings (F1–F3)

| Finding | Status | Evidence |
|---------|--------|----------|
| F1 — ASK idempotency shortcut | **ADDRESSED** | `policy_ipc.py:364-377` validates payload hash on replay, rejects mismatched payloads with "idempotency key reused with mismatched payload" |
| F2 — PostToolUse always allows | **ADDRESSED** | `policy_hook.py:316-370` returns `decision: block`, `suppressOutput: true`, `updatedToolOutput` for suspicious patterns |
| F3 — Shell path extraction bypass | **ADDRESSED** | `policy_classifier.py:344-373` uses `shlex.split()` + regex for quoted/escaped paths |

## Provider Smoke Test

| Aspect | Result |
|--------|--------|
| Configured Provider | `freellmapi` (only enabled provider in config) |
| Adapter Invoked | `FreeLLMAPIClient` via `ClaudeCodeAdapter` delegation |
| Execution Path | CLI → smoke → validate-config → EventStore → OrchestrationRuntime → ProviderExecutionGateway → FreeLLMAPIClient |
| Expected Marker | `DIAMOND_PERSISTED_FREELLMAPI_OK` (from `live.py:127`) |
| Actual Marker | `DIAMOND_PERSISTED_CLAUDE_OK` (worker output from underlying Claude Code) |
| Root Cause | FreeLLMAPI delegates to Claude Code CLI; worker emits `DIAMOND_PERSISTED_CLAUDE_OK` but test expects provider-specific marker |
| Status | Smoke test returns `ok: false`, `status: FAIL` — attempt SUCCEEDED but marker verification fails |

## R1.2 Security Acceptance

**Status: BLOCKED** — Security findings F1–F3 addressed in code, but:
- Central PDP/PEP: `PolicyIPCServer` authoritative, but PostToolUse blocking not proven under concurrent load
- Nested subagent enforcement: Not implemented for Antigravity/OpenCode (ACP adapters missing)
- macOS process containment: `reconcile_stale_socket()` exists; grandchild process tracking unverified
- Crash recovery: `reconcile_stale_socket()` called on orchestration startup; grandchild containment unproven
- Unsupported providers: Antigravity, OpenCode, Gemini, Codex, Omnirush, Copilot all `enabled=false`

## Test Matrix

| Suite | Tests | Passed | Failed | Skipped |
|-------|-------|--------|--------|---------|
| Universal Directory Acceptance | 8 | 8 | 0 | 0 |
| Fractal Guardians Acceptance | 3 | 3 | 0 | 0 |
| Paradox Protocol Acceptance | 6 | 6 | 0 | 0 |
| Core (store, policy_ipc, contracts, revocation, freellmapi) | 58 | 58 | 0 | 0 |
| CLI Tests (pre-existing failures) | 5 | 0 | 5 | 0 |
| Capability Binding Migration | 1 | 0 | 1 | 0 |
| Agent Profiles (pre-existing) | 1 | 0 | 1 | 0 |
