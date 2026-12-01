"""Operator commands for reviewing, recalling and maintaining Diamond's learned context."""

import argparse
from pathlib import Path

from .daily_improve import analyze_ledger
from .errors import ConflictError, StorageError, ValidationError
from .learning import KINDS, LearningStore, checked_text
from .paths import ProjectPaths
from .store import EventStore
from .validation import bounded_int


def add_learning_commands(commands: argparse._SubParsersAction) -> None:
    learning = commands.add_parser("learning", help="review and reuse project memory and learned skills")
    actions = learning.add_subparsers(dest="learning_command", required=True)
    propose = actions.add_parser("propose", help="stage a lesson, preference or skill for review")
    propose.add_argument("--kind", choices=KINDS, required=True)
    consolidate = actions.add_parser("consolidate", help="stage a skill that combines existing approved revisions")
    consolidate.add_argument("--from", dest="source_skills", action="append", required=True, metavar="NAME:REVISION")
    for draft in (propose, consolidate):
        draft.add_argument("name")
        draft.add_argument("--title", required=True)
        body = draft.add_mutually_exclusive_group(required=True)
        body.add_argument("--body")
        body.add_argument("--body-file", type=Path)
        draft.add_argument("--reference", action="append", default=[])
        draft.add_argument("--expected-revision", type=int, default=0)
        draft.add_argument("--command-id", required=True)
    for action in ("approve", "reject", "archive", "restore", "pin", "unpin", "lock", "unlock", "rollback"):
        edit = actions.add_parser(action)
        edit.add_argument("name")
        edit.add_argument("--expected-revision", type=int, required=True)
        edit.add_argument("--command-id", required=True)
        if action == "rollback":
            edit.add_argument("--to-revision", type=int, required=True)
    for action in ("list", "pending"):
        actions.add_parser(action)
    for action in ("history", "journey"):
        history = actions.add_parser(action)
        history.add_argument("name", nargs="?")
        history.add_argument("--limit", type=int, default=25)
    recall = actions.add_parser("recall", help="find learned entries and matching retained workflow history")
    recall.add_argument("query")
    recall.add_argument("--limit", type=int, default=10)
    context = actions.add_parser("context", help="preview relevant approved context for an objective")
    context.add_argument("objective")
    context.add_argument("--limit", type=int, default=4)
    curator = actions.add_parser("curate", help="find inactive or overlapping skills for review")
    curator.add_argument("--stale-days", type=int, default=14)
    curator.add_argument("--archive-days", type=int, default=30)
    curator.add_argument("--apply", action="store_true", help="archive eligible unused skills in one transaction")
    refine = actions.add_parser("refine", help="stage lessons from recurring, resolved test failures")
    refine.add_argument("--window-hours", type=int, default=168)
    refine.add_argument("--limit", type=int, default=5)
    for command in actions.choices.values():
        command.add_argument("--json", action="store_true", default=argparse.SUPPRESS)


def stage_evidence_lessons(learning: LearningStore, report: dict, limit: int) -> list[dict]:
    bounded_int(limit, "evidence lesson limit", 1, 100)
    if report["read_window"]["truncated"]:
        raise ValidationError("learning review requires a complete evidence window; narrow the interval or increase the evidence budget")
    results = []
    recorded = {entry["name"] for entry in learning.list()}
    for item in report["historical_candidates"]:
        if (item["adjudication"] != "later_pass_observed" or item["category"] != "test_failure"
                or item["known_task_lineages"] < 2):
            continue
        name = f"verified-test-{item['signature'][:24]}"
        if name in recorded:
            continue
        references = tuple(sorted(set(item["evidence_ids"][:32] + item["resolution_evidence_ids"][:32])))
        body = ("Reproduce the failure against the exact candidate, keep the failing test as a regression check, "
                "and compare the candidate with the baseline. A later passing run was observed for each recorded failure.")
        try:
            entry = learning.propose(name, "memory", "Verify recurring test failures against the exact candidate",
                                     body, f"review:{item['signature']}", source="evidence_review", references=references)
        except ConflictError:
            # This review has already produced a draft, or an operator has taken ownership of the record.
            continue
        results.append(entry)
        if len(results) == limit:
            break
    return results


def _read_body(source: Path) -> str:
    try:
        if not source.is_file():
            raise ValidationError("learning body file must be a regular UTF-8 file")
        with source.open("rb") as stream:
            data = stream.read(16001)
        if len(data) > 16000:
            raise ValidationError("learning body file exceeds 16,000 bytes")
        return data.decode("utf-8")
    except (OSError, UnicodeError) as exc:
        raise ValidationError("learning body file must be readable UTF-8") from exc


def learning_command(args: argparse.Namespace, paths: ProjectPaths, ledger: EventStore) -> dict:
    learning = LearningStore(paths.state, paths.project)
    action = args.learning_command
    if action in {"propose", "consolidate"}:
        body = args.body if args.body is not None else _read_body(args.body_file)
        source_skills = ()
        if action == "consolidate":
            try:
                source_skills = tuple((name, int(revision)) for name, revision in
                                      (source.split(":", 1) for source in args.source_skills))
            except ValueError as exc:
                raise ValidationError("source skills require NAME:REVISION") from exc
        return {"entry": learning.propose(args.name, args.kind if action == "propose" else "skill", args.title, body,
            args.command_id, expected=args.expected_revision, references=tuple(args.reference),
            source="consolidation" if action == "consolidate" else "operator", source_skills=source_skills)}
    if action in {"list", "pending"}:
        return {"entries": [entry for entry in learning.list() if action != "pending" or entry["draft"] is not None]}
    if action in {"history", "journey"}:
        history = learning.history(args.name, args.limit)
        return {"history": history if action == "history" else list(reversed(history))}
    if action == "context":
        return {"entries": learning.context(args.objective, limit=args.limit)}
    if action == "recall":
        from .learning_recall import recall_history

        query = checked_text(args.query, "learning search query", 160).casefold()
        bounded_int(args.limit, "learning recall limit", 1, 50)
        entries = []
        for entry in learning.list():
            item = entry["approved"]
            if item is not None and any(query in value.casefold() for value in (entry["name"], item["title"], item["body"])):
                entries.append({"name": entry["name"], "kind": entry["kind"], "archived": entry["archived"], **item})
        history = recall_history(ledger, paths.project, args.query, limit=args.limit,
                                 scoped_attempts=learning.scoped_attempts())
        return {"entries": entries[:args.limit], "history": history}
    if action == "curate":
        return learning.curate(args.stale_days, args.archive_days, apply=args.apply)
    if action == "refine":
        report = analyze_ledger(ledger, args.window_hours, 100, project=paths.project).to_dict()
        return {"entries": stage_evidence_lessons(learning, report, args.limit), "evidence_window": report["read_window"]}
    return {"entry": learning.change(args.name, action, args.command_id, expected=args.expected_revision,
                                     previous=getattr(args, "to_revision", None))}
