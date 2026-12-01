"""Project-scoped learning records. Approved content is advisory workflow context."""

from __future__ import annotations

import os
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator

from .errors import CommandConflictError, ConflictError, NotFoundError, StorageError, ValidationError
from .evidence import digest_text, environment_secrets, redact_text
from .paths import storage_stat
from .validation import bounded_int, canonical_json, command_id, parse_canonical_json, task_id, utc_now
from .validation import text as validate_text


KINDS = ("memory", "preference", "skill")
MAX_BODY = {"memory": 750, "preference": 750, "skill": 4000}
MAX_ENTRIES = 250
SCHEMA = (
    """CREATE TABLE learning_events (
        project TEXT NOT NULL, name TEXT NOT NULL, revision INTEGER NOT NULL,
        command_id TEXT NOT NULL, request_digest TEXT NOT NULL, action TEXT NOT NULL,
        created_at TEXT NOT NULL, snapshot_json TEXT NOT NULL,
        PRIMARY KEY(project,name,revision), UNIQUE(project,command_id)) WITHOUT ROWID""",
    """CREATE TABLE learning_uses (
        project TEXT NOT NULL, name TEXT NOT NULL, revision INTEGER NOT NULL,
        attempt_id TEXT NOT NULL, created_at TEXT NOT NULL,
        PRIMARY KEY(project,name,attempt_id),
        FOREIGN KEY(project,name,revision) REFERENCES learning_events(project,name,revision)) WITHOUT ROWID""",
    """CREATE TABLE learning_runs (
        project TEXT NOT NULL, attempt_id TEXT NOT NULL, created_at TEXT NOT NULL,
        PRIMARY KEY(project,attempt_id)) WITHOUT ROWID""",
    "CREATE INDEX learning_runs_recent ON learning_runs(project,created_at DESC,attempt_id)",
) + tuple(
    f"CREATE TRIGGER {table}_no_{action} BEFORE {action} ON {table} "
    f"BEGIN SELECT RAISE(ABORT, '{table} is append-only'); END"
    for table in ("learning_events", "learning_uses", "learning_runs") for action in ("update", "delete")
) + tuple(
    f"CREATE TRIGGER {table}_no_replace BEFORE INSERT ON {table} WHEN EXISTS "
    f"(SELECT 1 FROM {table} WHERE project=NEW.project AND ({identity})) "
    f"BEGIN SELECT RAISE(ABORT, '{table} is append-only'); END"
    for table, identity in (
        ("learning_events", "(name=NEW.name AND revision=NEW.revision) OR command_id=NEW.command_id"),
        ("learning_uses", "name=NEW.name AND attempt_id=NEW.attempt_id"),
        ("learning_runs", "attempt_id=NEW.attempt_id"),
    )
)
CURRENT = """
    SELECT name,snapshot_json FROM learning_events e WHERE project=? AND revision=(
        SELECT max(revision) FROM learning_events WHERE project=e.project AND name=e.name)
    ORDER BY name
"""


def checked_text(value: str, label: str, size: int) -> str:
    value = validate_text(value, label, size)
    if redact_text(value, secrets=environment_secrets()) != value:
        raise ValidationError(f"{label} contains credential-like text")
    if any(0xD800 <= ord(character) <= 0xDFFF for character in value):
        raise ValidationError(f"{label} must be valid Unicode")
    return value


def _name(value: str) -> None:
    if not isinstance(value, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", value):
        raise ValidationError("learning names require 1..64 lowercase letters, numbers or hyphens")


def _tokens(text: str) -> set[str]:
    return set(re.findall(r"[\w-]{3,}", text.casefold()))


class LearningStore:
    def __init__(self, state: Path, project: Path) -> None:
        self.database = state / "learning.sqlite3"
        self.project = str(project.resolve(strict=True))

    @contextmanager
    def _read(self) -> Iterator[sqlite3.Connection | None]:
        if storage_stat(self.database) is None and not self.database.is_symlink():
            yield None
        else:
            with self._connect(write=False) as connection:
                yield connection

    @contextmanager
    def _connect(self, *, write: bool) -> Iterator[sqlite3.Connection | None]:
        connection = None
        try:
            if write:
                self.database.parent.mkdir(parents=True, exist_ok=True)
            if self.database.resolve() != self.database or (self.database.exists() and not self.database.is_file()):
                raise StorageError("learning store requires a regular, non-symlink database")
            if write:
                try:
                    fd = os.open(self.database, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                except FileExistsError:
                    pass
                else:
                    os.close(fd)
            mode = "rw" if write else "ro"
            connection = sqlite3.connect(self.database.as_uri() + f"?mode={mode}", uri=True, isolation_level=None)
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("PRAGMA recursive_triggers=ON")
            connection.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            app = connection.execute("PRAGMA application_id").fetchone()[0]
            if version == 0 and app == 0 and not connection.execute("SELECT 1 FROM sqlite_schema LIMIT 1").fetchone():
                if not write:
                    # A concurrent first writer can have created the empty file.
                    yield None
                    return
                for statement in SCHEMA:
                    connection.execute(statement)
                connection.execute("PRAGMA application_id=1145651533")
                connection.execute("PRAGMA user_version=1")
            elif version != 1 or app != 1145651533:
                raise StorageError("unsupported learning store schema")
            yield connection
            if write:
                connection.commit()
        except (OSError, RuntimeError, sqlite3.Error) as exc:
            raise StorageError(f"learning store operation failed: {exc}") from exc
        finally:
            if connection is not None:
                connection.close()

    def _latest(self, connection: sqlite3.Connection, name: str) -> dict | None:
        row = connection.execute("SELECT snapshot_json FROM learning_events WHERE project=? AND name=? "
                                 "ORDER BY revision DESC LIMIT 1", (self.project, name)).fetchone()
        return parse_canonical_json(row[0]) if row else None

    def list(self) -> list[dict]:
        with self._read() as connection:
            return self._entries(connection) if connection is not None else []

    def _entries(self, connection: sqlite3.Connection) -> list[dict]:
        entries = [parse_canonical_json(row["snapshot_json"]) for row in connection.execute(CURRENT, (self.project,))]
        usage = {row["name"]: (row["uses"], row["last_used"]) for row in connection.execute(
            "SELECT name,count(*) AS uses,max(created_at) AS last_used FROM learning_uses WHERE project=? GROUP BY name",
            (self.project,))}
        for entry in entries:
            entry["uses"], entry["last_used"] = usage.get(entry["name"], (0, None))
        return entries

    def history(self, name: str | None = None, limit: int = 25) -> list[dict]:
        bounded_int(limit, "learning history limit", 1, 100)
        if name is not None:
            _name(name)
        where, params = ("AND name=?", (name,)) if name is not None else ("", ())
        with self._read() as connection:
            if connection is None:
                return []
            return [{"action": row["action"], "at": row["created_at"], "entry": parse_canonical_json(row["snapshot_json"])}
                    for row in connection.execute(f"SELECT * FROM learning_events WHERE project=? {where} "
                        "ORDER BY created_at DESC,name,revision DESC LIMIT ?", (self.project, *params, limit))]

    def _retry(self, connection: sqlite3.Connection, key: str, digest: str) -> dict | None:
        row = connection.execute("SELECT request_digest,snapshot_json FROM learning_events WHERE project=? AND command_id=?",
                                 (self.project, key)).fetchone()
        if row is None:
            return None
        if row["request_digest"] != digest:
            raise CommandConflictError("learning command ID was used with different input")
        return parse_canonical_json(row["snapshot_json"])

    def _append(self, connection: sqlite3.Connection, snapshot: dict, key: str, digest: str, action: str) -> dict:
        snapshot["revision"] += 1
        snapshot["updated_at"] = utc_now()
        connection.execute("INSERT INTO learning_events VALUES (?,?,?,?,?,?,?,?)",
            (self.project, snapshot["name"], snapshot["revision"], key, digest, action,
             snapshot["updated_at"], canonical_json(snapshot)))
        return snapshot

    def propose(self, name: str, kind: str, title: str, body: str, key: str, *, expected: int = 0,
                source: str = "operator", references: tuple[str, ...] = (),
                source_skills: tuple[tuple[str, int], ...] = ()) -> dict:
        _name(name)
        command_id(key)
        bounded_int(expected, "learning expected revision", 0, 2**31 - 1)
        if kind not in KINDS or source not in {"operator", "evidence_review", "verified_workflow", "consolidation"}:
            raise ValidationError("invalid learning kind or provenance")
        if source == "consolidation":
            names = {item[0] for item in source_skills}
            if kind != "skill" or not 2 <= len(names) == len(source_skills) <= 8 or name in names:
                raise ValidationError("consolidation requires two to eight distinct source skills and a separate target name")
            for origin, revision in source_skills:
                _name(origin)
                bounded_int(revision, "source skill revision", 1, 2**31 - 1)
            references += tuple(f"skill:{origin}:{revision}" for origin, revision in source_skills)
        elif source_skills:
            raise ValidationError("source skills require consolidation provenance")
        if len(references) > 64 or len(set(references)) != len(references):
            raise ValidationError("learning references must contain at most 64 distinct identifiers")
        draft = {"title": checked_text(title, "learning title", 160),
                 "body": checked_text(body, "learning body", MAX_BODY[kind]), "source": source,
                 "references": [checked_text(ref, "learning reference", 128) for ref in sorted(references)]}
        digest = digest_text(canonical_json(["propose", name, kind, expected, draft]))
        with self._connect(write=True) as connection:
            retry = self._retry(connection, key, digest)
            if retry is not None:
                return retry
            for origin, revision in source_skills:
                skill = self._latest(connection, origin)
                if (skill is None or skill["kind"] != "skill" or skill["archived"] or skill["approved"] is None
                        or skill["approved"]["revision"] != revision):
                    raise ConflictError(f"source skill {origin} no longer has the selected approved revision")
            entry = self._latest(connection, name)
            if entry is None:
                count = connection.execute("SELECT count(*) FROM (SELECT DISTINCT name FROM learning_events WHERE project=?)",
                                           (self.project,)).fetchone()[0]
                if count >= MAX_ENTRIES:
                    raise ConflictError("learning store has reached its project entry limit")
                entry = {"name": name, "kind": kind, "revision": 0, "draft": None, "approved": None,
                         "archived": False, "pinned": False, "locked": False, "active_since": None}
            if entry["revision"] != expected or entry["kind"] != kind:
                raise ConflictError("learning entry revision or kind changed")
            if entry["locked"] or entry["archived"]:
                raise ConflictError("unlock or restore the learning entry before revising it")
            if source == "verified_workflow" and entry["draft"] is not None:
                raise ConflictError("a draft is already awaiting review")
            entry["draft"] = draft
            return self._append(connection, entry, key, digest, "propose")

    def change(self, name: str, action: str, key: str, *, expected: int, previous: int | None = None) -> dict:
        _name(name)
        command_id(key)
        bounded_int(expected, "learning expected revision", 1, 2**31 - 1)
        if action not in {"approve", "reject", "archive", "restore", "pin", "unpin", "lock", "unlock", "rollback"}:
            raise ValidationError("invalid learning action")
        if action == "rollback":
            bounded_int(previous, "learning rollback revision", 1, expected)
        elif previous is not None:
            raise ValidationError("previous revision is only valid for rollback")
        digest = digest_text(canonical_json([action, name, expected, previous]))
        with self._connect(write=True) as connection:
            retry = self._retry(connection, key, digest)
            if retry is not None:
                return retry
            entry = self._latest(connection, name)
            if entry is None:
                raise NotFoundError(f"learning entry {name} was not found")
            if entry["revision"] != expected:
                raise ConflictError("learning entry revision changed")
            if entry["locked"] and action != "unlock":
                raise ConflictError("learning entry is locked")
            if action in {"approve", "reject"}:
                if entry["archived"] or entry["draft"] is None:
                    raise ConflictError("learning action requires a pending draft on an unarchived entry")
                if action == "approve":
                    entry["approved"] = {**entry["draft"], "revision": expected + 1}
                    entry["active_since"] = utc_now()
                entry["draft"] = None
            elif action == "rollback":
                if entry["archived"]:
                    raise ConflictError("restore the learning entry before rolling back")
                row = connection.execute("SELECT snapshot_json FROM learning_events WHERE project=? AND name=? AND revision=?",
                                         (self.project, name, previous)).fetchone()
                old = parse_canonical_json(row[0])["approved"] if row else None
                if old is None:
                    raise ConflictError("rollback requires an earlier approved revision")
                entry["draft"] = {field: value for field, value in old.items() if field != "revision"}
            else:
                field, value = {"archive": ("archived", True), "restore": ("archived", False), "pin": ("pinned", True),
                                "unpin": ("pinned", False), "lock": ("locked", True), "unlock": ("locked", False)}[action]
                if entry[field] == value or (action == "archive" and entry["pinned"]):
                    raise ConflictError(f"cannot {action} learning entry in its current state")
                entry[field] = value
                if action == "restore":
                    entry["active_since"] = utc_now()
            return self._append(connection, entry, key, digest, action)

    def context(self, objective: str, *, limit: int = 4, budget: int = 4800) -> list[dict]:
        bounded_int(limit, "learning context limit", 1, 20)
        bounded_int(budget, "learning context budget", 256, 16_384)
        words = _tokens(validate_text(objective, "learning objective", 65_536))
        ranked = []
        for entry in self.list():
            item = entry["approved"]
            if item is None or entry["archived"]:
                continue
            score = len(words & _tokens(entry["name"] + " " + item["title"] + " " + item["body"]))
            if entry["kind"] == "skill" and score == 0 and not entry["pinned"]:
                continue
            ranked.append((not entry["pinned"], score == 0, -score, entry["kind"] == "skill", entry["name"],
                           {"name": entry["name"], "kind": entry["kind"], "revision": item["revision"],
                            "state_revision": entry["revision"], "title": item["title"], "body": item["body"]}))
        result = []
        for *_, item in sorted(ranked):
            if len(canonical_json([*result, item]).encode("utf-8")) <= budget:
                result.append(item)
                if len(result) == limit:
                    break
        return result

    def record_use(self, entries: list[dict], attempt_id: str) -> None:
        task_id(attempt_id)
        with self._connect(write=True) as connection:
            existing = connection.execute("SELECT 1 FROM learning_runs WHERE project=? AND attempt_id=?",
                                          (self.project, attempt_id)).fetchone()
            if existing is not None:
                return
            now = utc_now()
            connection.execute("INSERT INTO learning_runs VALUES (?,?,?)", (self.project, attempt_id, now))
            connection.executemany("INSERT INTO learning_uses VALUES (?,?,?,?,?)",
                ((self.project, entry["name"], entry["revision"], attempt_id, now) for entry in entries))

    def scoped_attempts(self) -> tuple[str, ...]:
        with self._read() as connection:
            if connection is None:
                return ()
            return tuple(row[0] for row in connection.execute("SELECT attempt_id FROM learning_runs WHERE project=? "
                "ORDER BY created_at DESC,attempt_id LIMIT 250", (self.project,)))

    def curate(self, stale_days: int, archive_days: int, *, apply: bool = False) -> dict:
        bounded_int(stale_days, "learning stale days", 1, 3650)
        bounded_int(archive_days, "learning archive days", stale_days + 1, 3651)
        if not apply or not self.database.exists():
            return self._curate(self.list(), stale_days, archive_days)
        with self._connect(write=True) as connection:
            entries = self._entries(connection)
            report = self._curate(entries, stale_days, archive_days)
            due = {item["name"] for item in report["skills"] if item["state"] == "archive_candidate"}
            archived = []
            for entry in entries:
                if entry["name"] not in due:
                    continue
                entry.pop("uses")
                entry.pop("last_used")
                entry["archived"] = True
                digest = digest_text(canonical_json([entry["name"], entry["revision"], archive_days]))
                self._append(connection, entry, f"curator:{digest}", digest, "curator_archive")
                archived.append(entry["name"])
            return {**report, "archived": archived}

    @staticmethod
    def _curate(entries: list[dict], stale_days: int, archive_days: int) -> dict:
        now = datetime.now(timezone.utc)
        skills, similar = [], []
        for entry in entries:
            item = entry["approved"]
            if entry["kind"] != "skill" or item is None or entry["archived"]:
                continue
            last = datetime.fromisoformat(max(entry["active_since"], entry["last_used"] or ""))
            eligible = not (entry["pinned"] or entry["locked"] or entry["draft"] is not None)
            state = "active"
            if eligible and now - last >= timedelta(days=stale_days):
                state = "archive_candidate" if now - last >= timedelta(days=archive_days) else "stale"
            words = _tokens(item["title"] + " " + item["body"])
            if eligible and len(similar) < 50:
                for other, other_words in skills:
                    if other["eligible"] and len(words & other_words) >= max(5, len(words | other_words) * 0.65):
                        similar.append([other["name"], entry["name"]])
                        if len(similar) == 50:
                            break
            skills.append(({"name": entry["name"], "revision": entry["revision"], "state": state,
                            "eligible": eligible, "last_used": entry["last_used"], "uses": entry["uses"]}, words))
        return {"skills": [item for item, _ in skills], "consolidation_candidates": similar}
