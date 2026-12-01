# Diamond direct workflow repair — local evidence

Date: 2026-11-21  
Scope: Direct workflow through Claude Code and FreeLLMAPI. No provider inference, calculator rebuild, merge, or push was performed.

## Decision

**READY FOR BOUNDED PROVIDER PROBE**, limited to a response-only invocation after operator approval. This is not acceptance of the 900-second timeout, calculator functionality, native tool-writing authorization, or R1.2 security. The gateway request ID remains unavailable to Diamond; the probe must be interpreted from its own attempt evidence and a quiet, bounded gateway observation window, without claiming request-level correlation that does not exist.

## Original attempt and first causal failure

The persisted calculator attempt `33692b0aba8a5f6c8f39ab9faaff9d55` launched at 2026-11-21T06:34:19Z with provider `freellmapi`, executable Claude Code 2.1.330, `--permission-mode plan`, JSON output, and a 900-second deadline. It ended at 06:49:20Z with status FAILED, return code -9, zero stdout bytes, 71 stderr bytes, and detail `deadline exceeded`. Its workflow is BLOCKED. The diagnostic `[claude-code:unrecognized_model] {"model":"auto","query_source":"sdk"}` is observed, but is not proven fatal. The first *confirmed* failure is the deadline; the first *causal* failure is unknown.

No calculator application artifacts exist in the test workspace. The old task owned the single relative path `workspace` under an already named workspace root and asked for a multi-file application. Its prompt told the model to return replacement file contents and not use tools, commands, or file edits. Consequently, zero tool calls were expected in that path. A directory cannot be published as a replacement file.

## Execution paths and source changes

The direct path is `workflow_cli.py` → `workflow.py` → `adapters.py` → `controller.run_persisted()` → `supervisor.run()` → strict result parsing → `workspace.apply_response()`. The controller validates and publishes model-generated file contents, then runs trusted checks. The native tool-writing path uses `claude_code_adapter.py`, Claude Code tool calls, policy hooks, and PolicyIPC. The original calculator attempt did not use that adapter.

Local changes for this mission:

- `tests/test_workflow.py`: synthetic FreeLLMAPI direct-workflow fixture with one owned `index.html` relative to the approved root; controller publication, verification evidence, and digest checks. The HTML is intentionally minimal contract material, not a functional calculator. A separate test rejects directory replacement and traversal paths.
- `tests/test_permission_mode.py`: replaced five placeholder/tautological tests with behavioral checks of FreeLLMAPI CLI `dontAsk`, `plan`, and unpinned/explicit `auto` arguments.
- `tests/test_policy_classifier.py`: verifies that a Builder identity and owned path without authorization evidence cannot obtain an ALLOW decision for a native Write tool call.
- `src/diamond/supervisor.py`: bounded monotonic stream timing for first stdout, first stderr, last activity, and total elapsed time; no output text in timing fields.
- `src/diamond/evidence.py` and `src/diamond/controller.py`: redact private prompt arguments in persisted direct-launch and result argv. Launch evidence captures attempt ID, permission mode, model selector category, non-secret endpoint summary, and gateway-request-ID availability. Separate `direct_provider_diagnostics` evidence captures timing and parse outcome; the strict `provider_result` schema remains unchanged.
- `tests/test_adapters.py` and `tests/test_execution.py`: deterministic evidence and supervisor regression coverage.

The previous `claude_code_adapter.py` model-default removal remains in the working tree, but does not repair the direct workflow used by the failed attempt. The prior `workflow.py` Builder mode change is present: `PermissionMode.DEFAULT` becomes Claude Code `dontAsk` for FreeLLMAPI; Planner/Debugger still use `plan`. The direct fixture does not grant tool-writing authority. Neither patch proves the live timeout fixed.

## Corrected first calculator contract

For a future bounded calculator build, use an existing disposable workspace root and one exact owned file: `index.html`. The Builder response must be a JSON object with `files: [{relative_path: "index.html", base_sha256: null, content: "..."}]` and a nonempty `summary`. The model supplies the HTML/CSS/JavaScript source as content; Diamond alone publishes it. Acceptance must separately verify the requested arithmetic, decimal, clear, backspace, division-by-zero, keyboard, and responsive behavior. The current synthetic fixture validates only the publication contract.

## FreeLLMAPI routing and provider evidence

Installed FreeLLMAPI app version: 0.12.0. One authenticated, non-generative GET to the local `127.0.0.1:31415/v1/models` returned HTTP 200, 298 entries, including `auto`. Claude Code uses the Anthropic Messages endpoint at this server root. FreeLLMAPI documents `auto` and Claude-family routing. Diamond's `freellmapi.py::explicit_model()` rejects `auto` only in its separate diagnostic client/configuration path, which the failed calculator did not take. `ANTHROPIC_MODEL=auto` is currently present in the shell environment. The direct supervisor inherits that environment and does not pin a specific model when `requested_model` is unset.

The gateway database contains Claude Code request traffic during the calculator window, but concurrent sessions were active and its `requests` table has no Diamond attempt ID or request ID field. A gateway request from this specific attempt, its upstream model, and any returned response therefore cannot be confirmed. New evidence records `gateway_request_id: null` until an actual transport correlation mechanism is available. No token or prompt content is needed for these diagnostics.

## Local authorization and evidence limits

Publication authority is defined by the accepted workflow specification, exact owned paths, workspace manifest/base digest, and controller-side `apply_response`; the Builder's label is insufficient. Existing publication tests exercise rollback, quarantine, and preservation of human edits. A native Claude Code Write call follows a distinct hook/PolicyIPC decision and still requires central authorization. Passing tests for one path do not prove the other path. Full R1.2 security and descendant containment remain unverified.

## Deterministic tests

- Baseline focused run before this mission: `env PYTHONPATH=src:tests PYTHONDONTWRITEBYTECODE=1 DIAMOND_TEST_TMPDIR=/private/tmp .venv-test/bin/python -m pytest -p no:cacheprovider -q --tb=short tests/test_workflow.py tests/test_permission_mode.py tests/test_freellmapi.py tests/test_policy_ipc.py tests/test_policy_classifier.py tests/test_policy_hook.py` → 110 passed, 64 subtests, one collection warning, exit 0. Five of those permission-mode tests were placeholders, not behavioral evidence.
- Contract/publication run: same pytest prefix, `tests/test_workflow.py tests/test_publication.py` → 28 passed, 3 subtests, two collection warnings, exit 0.
- Permission/policy run: same pytest prefix, `tests/test_permission_mode.py tests/test_policy_classifier.py` → 39 passed, exit 0.
- Observability focused run: same pytest prefix, `tests/test_adapters.py tests/test_execution.py tests/test_workflow.py tests/test_store.py::StoreTests::test_provider_evidence_redacts_output_and_argv_before_persistence` → 55 passed, 3 subtests, one collection warning, exit 0. A subsequent three-test run confirmed the publication replay compatibility correction (3 passed, exit 0).
- Integrated direct-path run: same pytest prefix, `tests/test_adapters.py tests/test_execution.py tests/test_workflow.py tests/test_publication.py tests/test_permission_mode.py tests/test_freellmapi.py tests/test_policy_ipc.py tests/test_policy_classifier.py tests/test_policy_hook.py` → **153 passed, 67 subtests, two collection warnings, exit 0**, in 25.03 seconds.
- Strict output parsing run: same pytest prefix, `tests/test_results.py` → 11 passed, 3 subtests, exit 0. This includes invalid JSON rejection.
- A wider integrated run including `tests/test_claude_adapter.py` returned **5 failed, 161 passed, 67 subtests, exit 1** before the publication compatibility correction. One failure was the new evidence-schema regression, which was corrected and then passed in the direct-path rerun. Four failures remained in native adapter concurrency/session/timeout tests; that adapter was not changed by this mission and those failures require a separate diagnosis. They are not counted as passing or as evidence of direct-workflow failure.

The earlier sandboxed run that showed 13 failures was interrupted; representative workflow and PolicyIPC socket tests passed outside that sandbox. It is not counted as a product regression. No full repository suite or live provider inference has been claimed passing.

## Next experiment, subject to separate approval

One response-only direct workflow probe: 30–60-second deadline, one invocation, no retries, no files or tool calls, minimal structured response, and a fresh attempt ID. Capture launch, first output timing, parse outcome, model selector category, endpoint digest, and the gateway's request window. A successful response would establish that this direct path can complete; it would not retroactively identify the cause of the original stall. A file-publication probe and calculator retry remain separate later gates.

`Hook failed — invalid stop hook JSON output` belongs to Codex tooling investigation and is not classified here as a Diamond provider failure.
