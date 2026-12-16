import argparse
import asyncio
import hashlib
import json
from pathlib import Path
from typing import Any
from uuid import NAMESPACE_URL, uuid5

from .config import DiamondConfig
from .delivery import run_discriminating_experiment, run_stage
from .delivery_contracts import DeliverySpec, DeliveryStatus, ROLES, next_role
from .delivery_store import DeliveryStore
from .domain import Role
from .diagnostics import probe_version
from .errors import ValidationError
from .integration import capture_components
from .store import EventStore
from .validation import canonical_json
from .workflow_cli import protect_inputs
from .workflow_contracts import TestCommand
from .workspace import workspace_manifest


def register_commands(root_commands) -> None:
    deliveries = root_commands.add_parser("delivery", help="candidate-bound integration, independent QA/review and scoped release audit")
    commands = deliveries.add_subparsers(dest="delivery_command", required=True)
    create = commands.add_parser("create")
    create.add_argument("--objective", required=True)
    create.add_argument("--workspace", required=True)
    create.add_argument("--component", action="append", required=True, help="verified workflow_id:revision")
    create.add_argument("--test", action="append", required=True, help="trusted TestCommand JSON")
    create.add_argument("--requirements", required=True, help="JSON requirement ID to description/tests mapping")
    create.add_argument("--supersedes", help="inherit findings from the latest rejected/stale delivery")
    create.add_argument("--delivery-id")
    create.add_argument("--command-id", required=True)
    listing = commands.add_parser("list")
    readers = []
    for name in ("show", "validate", "certificate", "status"):
        reading = commands.add_parser(name)
        reading.add_argument("delivery_id")
        readers.append(reading)
    stages = []
    for name in ("step", "run", "resume"):
        stage = commands.add_parser(name, help="invoke one bounded, explicitly routed delivery stage")
        stage.add_argument("delivery_id")
        stage.add_argument("--expected-revision", type=int, required=True)
        stages.append(stage)
    reconcile = commands.add_parser("reconcile", help="quarantine an interrupted delivery; retain ownership")
    reconcile.add_argument("delivery_id")
    reconcile.add_argument("--expected-revision", type=int, required=True)
    reconcile.add_argument("--reason", required=True)
    experiment = commands.add_parser("experiment", help="request and run a separately approved discriminating test")
    actions = experiment.add_subparsers(dest="experiment_command", required=True)
    request = actions.add_parser("request", help="create a pending exact-test approval request")
    request.add_argument("delivery_id")
    request.add_argument("--expected-revision", type=int, required=True)
    request.add_argument("--stage", choices=("qa", "reviewer", "release"), required=True)
    request.add_argument("--test-name", required=True)
    request.add_argument("--rationale", required=True)
    request.add_argument("--command-id", required=True)
    run_experiment = actions.add_parser("run", help="consume an approved request and run its exact declared test")
    run_experiment.add_argument("delivery_id")
    run_experiment.add_argument("--expected-revision", type=int, required=True)
    run_experiment.add_argument("--approval-id", required=True)
    run_experiment.add_argument("--command-id", required=True)
    for action in (create, listing, *readers, *stages, reconcile, request, run_experiment):
        action.add_argument("--json", action="store_true", default=argparse.SUPPRESS)


def delivery_command(args: argparse.Namespace, config_path: Path, config: DiamondConfig,
                     ledger: EventStore) -> tuple[dict[str, Any], int]:
    deliveries = DeliveryStore(ledger)
    digest = hashlib.sha256(config_path.read_bytes()).hexdigest()
    if args.delivery_command == "create":
        identifier = args.delivery_id or uuid5(NAMESPACE_URL, f"diamond:delivery-create:{args.command_id}").hex
        try:
            root = Path(args.workspace).expanduser().resolve(strict=True)
            refs = tuple((value.split(":")[0], int(value.split(":")[1])) for value in args.component)
            tests = tuple(TestCommand.from_dict(json.loads(value)) for value in args.test)
            acceptance = canonical_json(json.loads(args.requirements))
        except (OSError, ValueError, TypeError, IndexError, RecursionError) as exc:
            raise ValidationError("delivery needs an existing target, workflow_id:revision components and trusted test/requirement JSON") from exc
        manifest = workspace_manifest(root)
        components = capture_components(ledger, refs, root, manifest)
        spec = DeliverySpec(identifier, args.objective, str(root), manifest, components, tests, acceptance,
                            tuple(config.resolve_provider(role) for role in ROLES), digest, supersedes=args.supersedes,
                            timeout_seconds=min(config.controller.task_timeout_seconds, 900), max_workers=config.controller.max_workers)
        protect_inputs(spec.work_spec(), config_path, config)
        return {"delivery": deliveries.create(spec, args.command_id).to_dict()}, 0
    if args.delivery_command == "list":
        return {"deliveries": [item.to_dict() for item in deliveries.list()]}, 0
    if args.delivery_command == "show":
        return {"delivery": deliveries.replay(args.delivery_id).to_dict(), "evidence_scope": "historical_candidate_snapshot"}, 0
    if args.delivery_command == "validate":
        current = deliveries.validate(args.delivery_id, digest)
        return {"delivery": current.to_dict()}, 0 if current.status is DeliveryStatus.ACCEPTED else 1
    if args.delivery_command == "certificate":
        return {"certificate": deliveries.certificate(args.delivery_id, digest)}, 0
    if args.delivery_command == "experiment":
        if args.experiment_command == "request":
            approval = deliveries.request_discriminating_test_approval(
                args.delivery_id, args.expected_revision, Role(args.stage), args.test_name,
                args.rationale, args.command_id)
            return {"approval": approval}, 0
        result = asyncio.run(run_discriminating_experiment(
            ledger, args.delivery_id, args.expected_revision, args.approval_id, args.command_id))
        return {"experiment": result}, 0 if result["result"]["passed"] else 1
    current = deliveries.get(args.delivery_id)
    if args.delivery_command == "reconcile":
        if current.revision != args.expected_revision:
            from .errors import ConflictError
            raise ConflictError("delivery reconciliation revision is stale")
        return {"delivery": deliveries.invalidate(current, args.reason).to_dict()}, 1
    role = next_role(current.status)
    provider = config.resolve_provider(role, current.spec.provider(role))
    if provider.value == "gemini":
        raise ValidationError("Gemini remains quota-blocked; no probe or stage invocation is authorized")
    diagnostic = probe_version(provider, config.providers[provider].executable)
    if diagnostic.status != "available" or diagnostic.executable is None:
        raise ValidationError(f"delivery provider is unavailable: {diagnostic.status}")
    protect_inputs(current.spec.work_spec(), config_path, config)
    result = asyncio.run(run_stage(ledger, args.delivery_id, args.expected_revision, digest, diagnostic.executable, diagnostic.version))
    return {"delivery": result.to_dict()}, 0 if result.status in {DeliveryStatus.INTEGRATED, DeliveryStatus.QA_PASSED,
        DeliveryStatus.REVIEW_PASSED, DeliveryStatus.ACCEPTED} else 1
