# Diamond bounded provider diagnostic implementation

Date: 2026-11-21. Live inference was not authorized or run in this task.

## Decision

**READY FOR ONE OPERATOR-APPROVED LIVE DIAGNOSTIC.** This decision covers a response-only probe through the direct persisted provider boundary. It does not declare the original 900-second calculator timeout fixed, the calculator working, the native tool-writing adapter accepted, or R1.2 security complete. The next live request can consume upstream usage and may be billable depending on the FreeLLMAPI route and configured accounts; cost cannot be guaranteed zero from Diamond.

## Reused execution boundary

The new `provider response-diagnostic freellmapi` command loads the normal project `config/diamond.toml` and uses its enabled FreeLLMAPI executable. It creates a distinct diagnostic `TaskSpec` and `TaskPacket` with zero owned paths, zero required tests, an empty provider tool list, and a text output contract. It invokes the existing `build_invocation()` → `run_persisted()` → `supervisor.run()` → `parse_result()` chain exactly once. `run_persisted()` retains its task/attempt reservation, launch evidence, process supervision, result evidence, cleanup, and EventStore state transitions. No `WorkflowSpec` or `WorkflowStore` is created, and `WorkflowStore.publish()` is never called.

The fixed request is: `Return exactly DIAMOND_PROBE_OK. Do not use tools, modify files, execute commands, or perform additional tasks.` A diagnostic PASS requires the parsed assistant content to equal `DIAMOND_PROBE_OK`, a successful persisted attempt, and an unchanged disposable workspace. A normal provider completion with a different marker is FAIL; a process deadline is TIMEOUT; preflight rejection or cancellation is BLOCKED. A successful diagnostic task is not a completed software-development workflow.

## Modified files

- `src/diamond/provider_diagnostic.py` (new): preflight, one-shot diagnostic task/packet, marker comparison, separate diagnostic outcome evidence and result envelope.
- `src/diamond/provider_cli.py`: explicit `provider response-diagnostic freellmapi --deadline 1..60 --confirm` entry point using the normal project config and an isolated temporary workspace. No confirmation means no attempt.
- `src/diamond/adapters.py`: permit only the empty Claude tool list for `Provider.FREELLMAPI`. Its generated CLI command has `--permission-mode plan`, `--permission-prompts none`, `--tools ''`, `--strict-mcp-config`, empty MCP config, and no pinned `--model`. The diagnostic deliberately omits `--safe-mode` because that option disables non-managed hooks.
- `src/diamond/packets.py`: validate that FreeLLMAPI packet tool selection is exactly empty when supplied; invocation authorization checks the corresponding CLI argument.
- `src/diamond/supervisor.py` and `src/diamond/controller.py`: thread optional sandbox settings through the existing direct launcher. The diagnostic uses an empty owned-path grant, loopback-only network, restricted workspace reads, and no provider-state write grants. Defaults for existing callers remain unchanged.
- `tests/test_provider_diagnostic.py` (new): deterministic diagnostic contracts, CLI confirmation gate, persisted attempt/evidence, routing, redaction, deadline cap, cancellation, malformed/nonzero/timeout, no publication, sandbox policy, and no Diamond retry.

## Deadline, scope, and routing

Preflight accepts an integer deadline from 1 to 60 seconds. The same value is written into the diagnostic task packet and passed to the existing supervisor. Its process group is terminated and cleanup checked on timeout. Tests use synthetic results and short existing supervisor deadlines rather than waiting 60 seconds. The diagnostic never invokes a second Diamond provider attempt automatically. FreeLLMAPI's own automatic route may choose or fall back among upstream models; that gateway behavior is distinct from a Diamond retry.

Preflight requires the configured researcher route to be `freellmapi`, an available host sandbox, an empty canonical temporary workspace, `ANTHROPIC_BASE_URL` at the loopback gateway port supported by the Seatbelt policy (`127.0.0.1:31415` or `localhost:31415`), `ANTHROPIC_AUTH_TOKEN`, no ambiguous `ANTHROPIC_API_KEY`, and `ANTHROPIC_MODEL=auto`. It rejects conflicting `FREELLMAPI_URL`. The installed project configuration currently selects `/Users/avipattan/.local/bin/claude`; the current environment points at `http://127.0.0.1:31415` with `auto`. No credential is written to a report. The subprocess inherits the configured automatic route; Diamond does not add `--model` or pin an upstream model. An `unrecognized_model` stderr warning alone is not treated as a fatal result; completion and parsing decide the outcome.

The host sandbox denies workspace and source writes, allows only the disposable runtime directory, and restricts network access to the existing gateway. Empty `--tools` also removes Claude's built-in tool surface. The diagnostic does not disable hooks, switch providers, change credentials, bypass permissions, or grant editing rights. If Claude Code cannot complete under these restrictions, the live attempt must fail closed.

## Observability and limits

Existing launch, process, provider result, and `direct_provider_diagnostics` evidence persists task/attempt identity, executable/version, non-secret gateway and model-routing summary, launch timestamp, elapsed time, first stdout/stderr timing, last activity, parse status, valid-response timestamp, exit code, output byte counts, timeout/cancellation, and cleanup state. Prompt argv is represented by a digest marker; tokens are redacted. The new `provider_diagnostic` evidence records run ID, marker match, unchanged workspace, outcome, and `diamond_retries: 0`. The CLI returns the actual parsed response and those bounded fields. The gateway does not currently expose a matching request ID to Diamond; `gateway_request_id` is reported as null, not fabricated.

The original calculator attempt remains unexplained. A bounded response-only success would prove this path can complete now, not why that earlier process stalled. A failure would preserve the diagnostic attempt and evidence and must stop without an automatic retry.

## Local verification

All commands below were non-generative and made no live provider inference request.

1. `env PYTHONPATH=src:tests PYTHONDONTWRITEBYTECODE=1 DIAMOND_TEST_TMPDIR=/private/tmp .venv-test/bin/python -m pytest -p no:cacheprovider -q --tb=short tests/test_provider_diagnostic.py` → **12 passed, 2 subtests**, exit 0, 1.34 seconds.
2. The same pytest prefix with `tests/test_provider_diagnostic.py tests/test_adapters.py tests/test_execution.py tests/test_workflow.py tests/test_publication.py tests/test_permission_mode.py tests/test_freellmapi.py tests/test_policy_ipc.py tests/test_policy_classifier.py tests/test_policy_hook.py tests/test_results.py tests/test_contracts.py tests/test_sandbox_preflight.py` → **195 passed, 121 subtests, 2 collection warnings**, exit 0, 24.46 seconds. This run preceded one small cancellation-evidence assertion; the 12-test diagnostic rerun above passed after that assertion.
3. A non-generative `claude --version` through `supervisor.run()` with the diagnostic Seatbelt options → `succeeded`, exit 0, `2.1.330 (Claude Code)`, zero stderr bytes, confirmed cleanup, empty workspace.
4. Scoped `git diff --check` and import check for the new module → exit 0.
5. Separate native `tests/test_claude_adapter.py` → **4 failed, 9 passed**, exit 1. Failures remain in concurrency cancellation, session resume, timeout isolation, and simultaneous-execution tests. This separate adapter path was not changed by the diagnostic and is not counted as green.
6. Actual Diamond CLI without `--confirm`: `PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 python3 -B -m diamond --project /Users/avipattan/Desktop/flawless-diamond-piece --json provider response-diagnostic freellmapi --deadline 60` → `status: BLOCKED`, reason `one live diagnostic requires explicit operator confirmation`, exit 1. No attempt or inference was launched.

The normal workflow contract still requires 1–32 owned files and 1–32 trusted tests. The existing single-file publication, workspace containment, rollback, and artifact verification tests are included in the passing direct-path suite. No full repository test suite is claimed green.

## Proposed next invocation

Only after separate operator authorization, one invocation can use the existing project config:

```text
PYTHONPATH=src .venv-test/bin/python -B -m diamond --project /Users/avipattan/Desktop/flawless-diamond-piece --json provider response-diagnostic freellmapi --deadline 60 --confirm
```

This command may consume external usage or incur charges through FreeLLMAPI's configured upstream route. It launches at most one Diamond attempt and does not run a workflow, publish an artifact, or retry. The returned diagnostic status and persisted evidence must determine the result; no calculator or security acceptance follows automatically.
