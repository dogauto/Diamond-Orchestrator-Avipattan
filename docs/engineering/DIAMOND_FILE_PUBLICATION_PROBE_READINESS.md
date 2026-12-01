# Diamond file-publication probe readiness

Date: 2026-11-21. No live provider inference or file-publication probe was run.

## Decision

**READY FOR ONE APPROVED FILE-PUBLICATION PROBE**, for a one-shot workflow with `--correction-limit 0`, `--deadline 60`, one owned file (`probe.txt`), and one trusted content assertion. The deadline is a workflow-step budget covering provider execution, staged trusted tests, and the gate before final publication. Process cleanup may consume the supervisor's bounded cleanup grace after a provider timeout; this is separately persisted as `cleanup_complete`. This does not provide a hard cap on CLI startup, configuration loading, SQLite operations, or machine-wide scheduling latency.

## Publication and deadline behavior

For one-shot workflows, Diamond now builds the candidate in a disposable workspace containing only entries in the accepted workspace manifest. It applies the model response through the existing `apply_response` controller contract, runs the trusted test against that staged candidate, checks the artifact digest, checks the step deadline and current workflow authorization, and only then calls `WorkflowStore.publish` against the authorized workspace. A timeout or failed trusted test blocks the workflow before the actual workspace is published. Existing correction workflows (`correction_round_limit > 0`) retain the established publication-before-test behavior so a later debugger can inspect the failed candidate; this probe must set the correction limit to zero.

The accepted deadline is stored in `WorkflowSpec.timeout_seconds`, defaults to the existing configured controller limit when omitted, and cannot exceed that limit. `run_step` validates an optional tighter timeout and maintains one monotonic deadline. The provider attempt receives only the remaining time. Trusted test subprocesses are capped to the remaining seconds, and the one-shot branch refuses publication if the deadline expires during verification. The supervisor cleans process groups with a bounded TERM/KILL grace; elapsed cleanup is reported separately and may extend the wall-clock return slightly beyond the task deadline.

The normal workflow contract remains unchanged: one or more exact relative owned-file paths and one or more trusted tests are required. The task does not grant native Claude tools; the direct response contract asks for JSON file content, while the controller performs publication. Existing path containment, workspace manifests, base digests, atomic publication rollback, artifact digest checks, and ledger workflow authorization remain in force.

## Proposed task

- Objective: return a single file `probe.txt` whose UTF-8 contents are exactly `DIAMOND_FILE_PUBLICATION_OK`.
- Owned path: `probe.txt` relative to a fresh, isolated empty workspace.
- Trusted test: Python reads `probe.txt` and asserts its stripped contents equal the marker.
- Provider: the configured FreeLLMAPI route via Claude Code CLI; model selection remains inherited as `auto`.
- Correction limit: zero, preventing additional provider attempts.
- Deadline: 60 seconds per workflow step, including provider attempt and staged trusted verification.
- Workspace: disposable and outside the source checkout; EventStore remains outside that workspace.
- Publication: controller publishes only after staged verification succeeds. No manual file creation or native tool calls.

The probe may consume FreeLLMAPI upstream usage or incur charges. The gateway does not expose a request ID correlated to Diamond attempts. No upstream model is pinned. No retries/fallback attempts are initiated by Diamond.

## Command shape

After separate operator approval, prepare an empty disposable workspace and isolated state directory:

```bash
mkdir /private/tmp/diamond-file-publication-workspace
mkdir /private/tmp/diamond-file-publication-state
```

Both commands intentionally fail if their paths already exist. Inspect or choose fresh paths before proceeding; do not reuse a workspace or EventStore from an earlier run.

Create the workflow (no inference occurs during creation):

```bash
PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 python3 -B -m diamond \
  --project /Users/avipattan/Desktop/flawless-diamond-piece \
  --state-dir /private/tmp/diamond-file-publication-state --json workflow create \
  --objective 'Create probe.txt containing exactly DIAMOND_FILE_PUBLICATION_OK' \
  --workspace /private/tmp/diamond-file-publication-workspace \
  --owned-path probe.txt --correction-limit 0 --deadline 60 \
  --test '{"name":"probe content","argv":["/Users/avipattan/Desktop/flawless-diamond-piece/.venv-test/bin/python","-B","-c","from pathlib import Path; assert Path(\u0027probe.txt\u0027).read_text(encoding=\u0027utf-8\u0027).strip() == \u0027DIAMOND_FILE_PUBLICATION_OK\u0027"],"timeout_seconds":30,"output_limit":1024}' \
  --workflow-id d1a6f824d5704a4293aab5018d7f0a61 \
  --command-id file-probe:create:d1a6f824d5704a4293aab5018d7f0a61
```

Inspect the returned `CREATED` workflow, accepted revision, route, owned path, deadline, and test. Then invoke exactly one step:

```bash
PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 python3 -B -m diamond \
  --project /Users/avipattan/Desktop/flawless-diamond-piece \
  --state-dir /private/tmp/diamond-file-publication-state --json workflow step \
  d1a6f824d5704a4293aab5018d7f0a61 --expected-revision 1
```

The `workflow step` command is the only live inference boundary. Diamond does not retry automatically. Stop after this invocation regardless of result. Remove or preserve the disposable state/workspace only after reviewing its persisted evidence; neither path is part of the source checkout.

## Local evidence

- Focused workflow/publication regression command:
  `env PYTHONPATH=src:tests PYTHONDONTWRITEBYTECODE=1 DIAMOND_TEST_TMPDIR=/private/tmp .venv-test/bin/python -m pytest -p no:cacheprovider -q --tb=short tests/test_workflow.py tests/test_publication.py`
  Result: **31 passed, 8 subtests, 2 collection warnings**, exit 0.
- Broader direct/provider/policy regression command:
  `env PYTHONPATH=src:tests PYTHONDONTWRITEBYTECODE=1 DIAMOND_TEST_TMPDIR=/private/tmp .venv-test/bin/python -m pytest -p no:cacheprovider -q --tb=short tests/test_adapters.py tests/test_execution.py tests/test_workflow.py tests/test_publication.py tests/test_permission_mode.py tests/test_freellmapi.py tests/test_policy_ipc.py tests/test_policy_classifier.py tests/test_policy_hook.py tests/test_results.py`
  Result: **167 passed, 75 subtests, 2 collection warnings**, exit 0. This is focused coverage, not the full suite.
- One-shot staged-publication checks: `test_single_file_calculator_contract_publishes_verified_index`, `test_one_shot_failed_trusted_test_does_not_publish_candidate`, and `test_builder_runs_required_tests_and_only_then_verifies_artifact` → **3 passed**, exit 0.
- Deadline/non-publication checks additionally include `test_per_attempt_deadline_is_forwarded_and_timeout_cannot_publish` and `test_one_shot_verification_timeout_does_not_publish_candidate`; the combined focused suite includes these cases.
- The five CLI failures remain: provider selection expectations and doctor availability assertions conflict with current FreeLLMAPI configuration. Four corresponding tests passed against isolated `HEAD a52f36d`; two doctor tests were absent from that baseline. The self-improvement lifecycle failure caused by the new optional `deadline` attribute was fixed and passes.

The latest broad focused rerun produced **168 passed, 75 subtests, 2 collection warnings**, exit 0, in 27.99 seconds. It used the command above against the current worktree.

## Remaining limits

This approval decision is restricted to the described one-shot staged-publication task. It does not resolve the old 900-second provider stall, prove gateway-level request attribution, validate calculator functionality, fix the native Claude adapter failures, or accept R1.2 security. No live request has been sent for this file-publication task.
