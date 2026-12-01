import errno
import io
import json
import os
import sqlite3
from contextlib import closing, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from diamond.cli import main
from diamond.domain import Provider, Role, TaskSpec, TaskStatus
from diamond.errors import StorageError
from diamond.schema import (
    HISTORICAL_SCHEMA_CONTRACTS,
    RUNTIME_SCHEMA_STATEMENTS,
    RUNTIME_TABLES,
    SCHEMA_STATEMENTS,
    SCHEMA_VERSION,
    _normalize_sql,
)
from diamond.store import EventStore
from support import TASK_ID, ProjectCase


class ReviewStorageTests(ProjectCase):
    def setUp(self) -> None:
        super().setUp()
        self.database = self.project / ".diamond" / "diamond.sqlite3"
        self.store = EventStore(self.database)
        self.spec = TaskSpec(TASK_ID, "Preserve ledger facts", Role.BUILDER, Provider.CLAUDE)

    def operations(self):
        return (self.store.list, lambda: self.store.get(TASK_ID), lambda: self.store.events(TASK_ID),
                lambda: self.store.transition(TASK_ID, TaskStatus.CANCELLED, 1, "cancel"))

    def test_stat_permission_and_io_errors_are_storage_errors_without_mutation(self) -> None:
        original = self.store.create(self.spec, "create")
        before = self.database.read_bytes()
        original_stat = Path.stat
        for error in (PermissionError(errno.EACCES, "injected denied access"), OSError(errno.EIO, "injected I/O error")):
            def failing_stat(path, *args, **kwargs):
                if path == self.store.database:
                    raise error
                return original_stat(path, *args, **kwargs)

            with patch.object(Path, "stat", new=failing_stat), \
                 patch.object(Path, "exists", side_effect=AssertionError("exists() must not classify storage")):
                for operation in self.operations():
                    with self.subTest(error=error, operation=operation), self.assertRaises(StorageError):
                        operation()
        self.assertEqual(self.database.read_bytes(), before)
        self.assertEqual(self.store.get(TASK_ID), original)

    def test_parent_stat_and_resolution_errors_are_storage_errors(self) -> None:
        self.store.create(self.spec, "create")
        before = self.database.read_bytes()
        original_stat, original_resolve = Path.stat, Path.resolve

        def parent_denied(path, *args, **kwargs):
            if path == self.store.database.parent:
                raise PermissionError(errno.EACCES, "injected parent access denied")
            return original_stat(path, *args, **kwargs)

        with patch.object(Path, "stat", new=parent_denied), self.assertRaises(StorageError):
            EventStore(self.store.database)

        def resolution_denied(path, *args, **kwargs):
            if path == self.store.database:
                raise PermissionError(errno.EACCES, "injected symlink resolution access denied")
            return original_resolve(path, *args, **kwargs)

        with patch.object(Path, "resolve", new=resolution_denied):
            with self.assertRaises(StorageError):
                EventStore(self.store.database)
            for operation in self.operations():
                with self.assertRaises(StorageError):
                    operation()
        self.assertEqual(self.database.read_bytes(), before)

    def test_cli_storage_errors_for_mocked_database_and_parent_permissions(self) -> None:
        self.store.create(self.spec, "create")
        before = self.database.read_bytes()
        original_stat = Path.stat
        for inaccessible in (self.store.database, self.store.database.parent):
            def denied_stat(path, *args, **kwargs):
                if path == inaccessible:
                    raise PermissionError(errno.EACCES, "injected inaccessible state")
                return original_stat(path, *args, **kwargs)

            with patch.object(Path, "stat", new=denied_stat):
                for arguments in (("list",), ("show", TASK_ID), ("events", TASK_ID)):
                    output, errors = io.StringIO(), io.StringIO()
                    with redirect_stdout(output), redirect_stderr(errors):
                        code = main(["--project", str(self.project), "--json", "task", *arguments])
                    self.assertEqual(code, 5, output.getvalue() + errors.getvalue())
                    self.assertEqual(json.loads(output.getvalue())["error"]["code"], "STORAGE_ERROR")
                    self.assertEqual(errors.getvalue(), "")
        self.assertEqual(self.database.read_bytes(), before)

    def test_real_inaccessible_state_directory_is_not_missing_and_cli_exits_five(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("root bypasses directory permission restrictions; mocked checks still run")
        original = self.store.create(self.spec, "create")
        before = self.database.read_bytes()
        state = self.database.parent
        mode = state.stat().st_mode & 0o777
        try:
            state.chmod(0)
            for operation in self.operations():
                with self.assertRaises(StorageError):
                    operation()
            for arguments in (("list",), ("show", TASK_ID), ("events", TASK_ID)):
                result = self.cli_process("--json", "task", *arguments)
                self.assertEqual(result.returncode, 5, result.stdout + result.stderr)
                self.assertEqual(json.loads(result.stdout)["error"]["code"], "STORAGE_ERROR")
        finally:
            state.chmod(mode)
        self.assertEqual(self.database.read_bytes(), before)
        self.assertEqual(self.store.get(TASK_ID), original)

    def test_implicit_rowid_and_explicit_key_replacements_preserve_ledger(self) -> None:
        original = self.store.create(self.spec, "create")
        blocked = self.store.transition(TASK_ID, TaskStatus.BLOCKED, 1, "block", "waiting")
        events = self.store.events(TASK_ID)
        with closing(sqlite3.connect(self.database)) as connection, connection:
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
            for table in ("events", "commands"):
                for alias in ("rowid", "_rowid_", "oid"):
                    with self.subTest(table=table, alias=alias), self.assertRaises(sqlite3.OperationalError):
                        if table == "events":
                            connection.execute(f"""INSERT OR REPLACE INTO events
                                ({alias},event_id,schema_version,task_id,revision,event_type,timestamp,actor,command_id,payload_json)
                                VALUES (1,?,1,?,3,'TASK_TRANSITIONED',?,'controller','fresh-command','{{}}')""",
                                ("f" * 32, TASK_ID, original.created_at))
                        else:
                            connection.execute(f"INSERT OR REPLACE INTO commands ({alias},command_id,request_json,snapshot_json) VALUES (1,'fresh-command','{{}}','{{}}')")
            for statement in (
                "INSERT OR REPLACE INTO events SELECT event_id,schema_version,task_id,revision+10,event_type,timestamp,actor,'fresh-command',payload_json FROM events WHERE revision=1",
                "INSERT OR REPLACE INTO commands SELECT command_id,'{}','{}' FROM commands WHERE command_id='create'",
            ):
                with self.subTest(statement=statement), self.assertRaises(sqlite3.IntegrityError):
                    connection.execute(statement)
        reopened = EventStore(self.database)
        self.assertEqual(reopened.events(TASK_ID), events)
        self.assertEqual(reopened.get(TASK_ID), blocked)
        self.assertEqual(reopened.replay(TASK_ID), blocked)
        self.assertEqual(reopened.create(self.spec, "create"), original)
        self.assertEqual(reopened.transition(TASK_ID, TaskStatus.BLOCKED, 1, "block", "waiting"), blocked)

    def test_legacy_schema_and_forged_version_rejected_without_migration(self) -> None:
        self.database.parent.mkdir()
        with closing(sqlite3.connect(self.database)) as connection, connection:
            for statement in SCHEMA_STATEMENTS:
                connection.execute(statement.replace(" WITHOUT ROWID", ""))
            connection.execute("PRAGMA user_version=1")
        for version in (1, SCHEMA_VERSION):
            with closing(sqlite3.connect(self.database)) as connection, connection:
                connection.execute(f"PRAGMA user_version={version}")
            before = self.database.read_bytes()
            for operation in (self.store.list, lambda: self.store.create(self.spec, "create")):
                with self.subTest(version=version), self.assertRaises(StorageError):
                    operation()
            self.assertEqual(self.database.read_bytes(), before)
            with closing(sqlite3.connect(self.database)) as connection:
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], version)
                self.assertEqual(connection.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)

    def test_schema_two_requires_explicit_evidence_migration(self) -> None:
        self.database.parent.mkdir()
        with closing(sqlite3.connect(self.database)) as connection, connection:
            for statement in SCHEMA_STATEMENTS[:9]:
                connection.execute(statement)
            connection.execute("PRAGMA user_version=2")
        self.assertEqual(self.store.migrate(), SCHEMA_VERSION)
        with closing(sqlite3.connect(self.database)) as connection, connection:
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
            for table in ("attempts", "attempt_commands", "attempt_evidence"):
                self.assertIsNotNone(connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone())
        self.assertEqual(self.store.list(), ())

    def test_cli_migration_is_explicit_and_does_not_require_provider_config(self) -> None:
        self.database.parent.mkdir()
        with closing(sqlite3.connect(self.database)) as connection, connection:
            for statement in SCHEMA_STATEMENTS[:9]:
                connection.execute(statement)
            connection.execute("PRAGMA user_version=2")
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            code = main(["--project", str(self.project), "--json", "migrate"])
        self.assertEqual(code, 0, output.getvalue() + errors.getvalue())
        self.assertEqual(json.loads(output.getvalue())["result"]["schema_version"], SCHEMA_VERSION)
        self.assertEqual(errors.getvalue(), "")

    def test_schema_three_migration_preserves_tasks_and_rejects_trigger_spoofing(self) -> None:
        self.database.parent.mkdir()
        with closing(sqlite3.connect(self.database)) as connection, connection:
            for statement in SCHEMA_STATEMENTS[:18]:
                connection.execute(statement)
            connection.execute("PRAGMA user_version=3")
        before = self.database.read_bytes()
        with self.assertRaises(StorageError):
            self.store.list()
        self.assertEqual(self.database.read_bytes(), before)
        self.assertEqual(self.store.migrate(), SCHEMA_VERSION)
        snapshot = self.store.create(self.spec, "create")
        self.assertEqual(self.store.replay(TASK_ID), snapshot)
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("DROP TRIGGER dispatch_claims_no_update")
            connection.execute("CREATE TRIGGER dispatch_claims_no_update BEFORE UPDATE ON dispatch_claims BEGIN SELECT 1; END")
        before = self.database.read_bytes()
        with self.assertRaises(StorageError):
            self.store.list()
        self.assertEqual(self.database.read_bytes(), before)

    def test_trigger_spoofing_attempts_on_critical_tables_rejected(self) -> None:
        self.store.create(self.spec, "create")
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("DROP TRIGGER events_no_delete")
            connection.execute("CREATE TRIGGER events_no_delete BEFORE DELETE ON events BEGIN SELECT 1; END")
        before = self.database.read_bytes()
        with self.assertRaises(StorageError):
            self.store.list()
        self.assertEqual(self.database.read_bytes(), before)

    def test_missing_trigger_rejected(self) -> None:
        self.store.create(self.spec, "create")
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("DROP TRIGGER commands_no_update")
        before = self.database.read_bytes()
        with self.assertRaises(StorageError):
            self.store.list()
        self.assertEqual(self.database.read_bytes(), before)

    def test_trigger_when_condition_string_whitespace_mutation_rejected(self) -> None:
        self.store.create(self.spec, "create")
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("DROP TRIGGER agent_approval_state_only_pending_update")
            connection.execute("""CREATE TRIGGER agent_approval_state_only_pending_update
                BEFORE UPDATE ON agent_approval_state
                WHEN OLD.approval_status NOT IN ('PENDING', 'EXPIRED ', 'APPROVED')
                BEGIN SELECT RAISE(ABORT, 'approval state is immutable once resolved'); END""")
        before = self.database.read_bytes()
        with self.assertRaises(StorageError):
            self.store.list()
        self.assertEqual(self.database.read_bytes(), before)

    def test_trigger_raise_message_whitespace_mutation_rejected(self) -> None:
        self.store.create(self.spec, "create")
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("DROP TRIGGER dispatch_claims_no_update")
            connection.execute("""CREATE TRIGGER dispatch_claims_no_update BEFORE UPDATE ON dispatch_claims
                BEGIN SELECT RAISE(ABORT, 'dispatch claims  are immutable'); END""")
        before = self.database.read_bytes()
        with self.assertRaises(StorageError):
            self.store.list()
        self.assertEqual(self.database.read_bytes(), before)

    def test_trigger_string_literal_case_mutation_rejected(self) -> None:
        self.store.create(self.spec, "create")
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("DROP TRIGGER dispatch_claims_no_update")
            connection.execute("""CREATE TRIGGER dispatch_claims_no_update BEFORE UPDATE ON dispatch_claims
                BEGIN SELECT RAISE(ABORT, 'DISPATCH CLAIMS ARE IMMUTABLE'); END""")
        before = self.database.read_bytes()
        with self.assertRaises(StorageError):
            self.store.list()
        self.assertEqual(self.database.read_bytes(), before)

    def test_trigger_escaped_quote_handling_and_preservation(self) -> None:
        self.store.create(self.spec, "create")
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("DROP TRIGGER events_no_update")
            connection.execute("""CREATE TRIGGER events_no_update BEFORE UPDATE ON events
                BEGIN SELECT RAISE(ABORT, 'events are not ''append-only'''); END""")
        before = self.database.read_bytes()
        with self.assertRaises(StorageError):
            self.store.list()
        self.assertEqual(self.database.read_bytes(), before)

    def test_trigger_comment_cannot_hide_body_mutation(self) -> None:
        self.store.create(self.spec, "create")
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("DROP TRIGGER dispatch_claims_no_update")
            connection.execute("""CREATE TRIGGER dispatch_claims_no_update BEFORE UPDATE ON dispatch_claims
                BEGIN
                    -- SELECT RAISE(ABORT, 'dispatch claims are immutable');
                    SELECT 1;
                END""")
        before = self.database.read_bytes()
        with self.assertRaises(StorageError):
            self.store.list()
        self.assertEqual(self.database.read_bytes(), before)

    def test_trigger_semantic_mutation_timing_action_event_rejected(self) -> None:
        self.store.create(self.spec, "create")
        # Timing change (BEFORE -> AFTER)
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("DROP TRIGGER dispatch_claims_no_update")
            connection.execute("""CREATE TRIGGER dispatch_claims_no_update AFTER UPDATE ON dispatch_claims
                BEGIN SELECT RAISE(ABORT, 'dispatch claims are immutable'); END""")
        with self.assertRaises(StorageError):
            self.store.list()

        # Event change (UPDATE -> DELETE)
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("DROP TRIGGER dispatch_claims_no_update")
            connection.execute("""CREATE TRIGGER dispatch_claims_no_update BEFORE DELETE ON dispatch_claims
                BEGIN SELECT RAISE(ABORT, 'dispatch claims are immutable'); END""")
        with self.assertRaises(StorageError):
            self.store.list()

        # Action change (RAISE(ABORT) -> RAISE(IGNORE))
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("DROP TRIGGER dispatch_claims_no_update")
            connection.execute("""CREATE TRIGGER dispatch_claims_no_update BEFORE UPDATE ON dispatch_claims
                BEGIN SELECT RAISE(IGNORE); END""")
        with self.assertRaises(StorageError):
            self.store.list()

    def test_trigger_legitimate_formatting_variations_accepted(self) -> None:
        self.store.create(self.spec, "create")
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("DROP TRIGGER dispatch_claims_no_update")
            connection.execute("""CREATE TRIGGER "dispatch_claims_no_update"
                before update ON [dispatch_claims]
                /* benign comment */
                begin
                    SELECT raise( abort , 'dispatch claims are immutable' ) ;
                end""")
        records = self.store.list()
        self.assertIsInstance(records, tuple)

    def test_historical_v9_mixed_state_trigger_spoofing_rejected_on_ordinary_path(self) -> None:
        """Historical v9 database with agent_identities and spoofed trigger must be rejected on ordinary read/write paths."""
        db_path = self.project / ".diamond" / "v9_spoofed.sqlite3"
        db_path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(db_path)) as conn, conn:
            conn.execute("PRAGMA foreign_keys=OFF")
            for statement in HISTORICAL_SCHEMA_CONTRACTS[9]:
                conn.execute(statement)
            conn.execute(RUNTIME_SCHEMA_STATEMENTS[0])  # agent_identities
            conn.execute("PRAGMA user_version=9")
            conn.execute("DROP TRIGGER events_no_delete")
            conn.execute("CREATE TRIGGER events_no_delete BEFORE DELETE ON events BEGIN SELECT 1; END;")

        store = EventStore(db_path)
        before_bytes = db_path.read_bytes()

        # Ordinary read operations must reject the spoofed trigger
        with self.assertRaises(StorageError):
            store.list()
        with self.assertRaises(StorageError):
            store.get(TASK_ID)

        # Database bytes must remain completely unmodified
        self.assertEqual(db_path.read_bytes(), before_bytes)

    def test_historical_v9_mixed_state_migration_rejects_spoofed_triggers_and_legitimate_succeeds(self) -> None:
        """v9 mixed-state migration rejects spoofed triggers with rollback, while legitimate migration succeeds."""
        # 1. Spoofed trigger rejected during migration with bytes preserved
        spoofed_path = self.project / ".diamond" / "v9_mig_spoofed.sqlite3"
        spoofed_path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(spoofed_path)) as conn, conn:
            conn.execute("PRAGMA foreign_keys=OFF")
            for statement in HISTORICAL_SCHEMA_CONTRACTS[9]:
                conn.execute(statement)
            conn.execute(RUNTIME_SCHEMA_STATEMENTS[0])
            conn.execute("PRAGMA user_version=9")
            conn.execute("DROP TRIGGER events_no_delete")
            conn.execute("CREATE TRIGGER events_no_delete BEFORE DELETE ON events BEGIN SELECT 1; END;")

        before_bytes = spoofed_path.read_bytes()
        store_spoofed = EventStore(spoofed_path)
        with self.assertRaises(StorageError):
            store_spoofed.migrate()
        self.assertEqual(spoofed_path.read_bytes(), before_bytes)

        # 2. Legitimate v9 mixed-state database succeeds on ordinary path and migration
        legit_path = self.project / ".diamond" / "v9_legit.sqlite3"
        with closing(sqlite3.connect(legit_path)) as conn, conn:
            conn.execute("PRAGMA foreign_keys=OFF")
            for statement in HISTORICAL_SCHEMA_CONTRACTS[9]:
                conn.execute(statement)
            conn.execute(RUNTIME_SCHEMA_STATEMENTS[0])
            conn.execute("PRAGMA user_version=9")

        store_legit = EventStore(legit_path)
        # Ordinary path succeeds on legitimate mixed compatibility database
        records = store_legit.list()
        self.assertEqual(records, ())

        # Migration succeeds on legitimate mixed database
        migrated_version = store_legit.migrate()
        self.assertGreaterEqual(migrated_version, 9)
        # Re-opening store after migration succeeds
        reopened = EventStore(legit_path)
        self.assertEqual(reopened.list(), ())

    def test_tokenizer_preserves_double_quoted_string_and_identifier_distinction(self) -> None:
        """Tokenizer distinguishes double-quoted string literals in expressions, keywords, and identifiers."""
        # Expression value position (ambiguous under DQS): must not match single-quoted string or bare identifier
        single_quoted = _normalize_sql("WHEN command_id = 'protected'")
        double_quoted = _normalize_sql('WHEN command_id = "protected"')
        bare_ident = _normalize_sql("WHEN command_id = protected")
        self.assertNotEqual(single_quoted, double_quoted)
        self.assertNotEqual(double_quoted, bare_ident)

        # Reserved SQL keyword in double quotes: must not match bare unquoted keyword
        kw_quoted = _normalize_sql('CREATE TABLE "table" (id INT)')
        kw_bare = _normalize_sql("CREATE TABLE table (id INT)")
        self.assertNotEqual(kw_quoted, kw_bare)

        # Unambiguous DDL identifier: double quotes match bare identifier
        ddl_bare = _normalize_sql("CREATE TABLE events (event_id TEXT)")
        ddl_quoted = _normalize_sql('CREATE TABLE "events" ("event_id" TEXT)')
        self.assertEqual(ddl_bare, ddl_quoted)

    def test_ascii_only_folding_prevents_unicode_identifier_collisions(self) -> None:
        """SQLite ASCII-only case folding prevents Unicode identifier collisions and false matches."""
        # Non-ASCII Unicode identifiers differing in case must NOT normalize to the same value
        norm_lower = _normalize_sql("CREATE TABLE café (id INT)")
        norm_upper = _normalize_sql("CREATE TABLE CAFÉ (id INT)")
        self.assertNotEqual(norm_lower, norm_upper)

        # Attempting to substitute a trigger with Unicode case variation must be rejected
        self.store.create(self.spec, "create")
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("DROP TRIGGER dispatch_claims_no_update")
            connection.execute("""CREATE TRIGGER dispatch_claims_no_update BEFORE UPDATE ON dispatch_claims
                WHEN NEW.claim_id = 'café'
                BEGIN SELECT RAISE(ABORT, 'dispatch claims are immutable'); END""")

        # Validated against expected with 'CAFÉ'
        expected_statement = """CREATE TRIGGER dispatch_claims_no_update BEFORE UPDATE ON dispatch_claims
            WHEN NEW.claim_id = 'CAFÉ'
            BEGIN SELECT RAISE(ABORT, 'dispatch claims are immutable'); END"""
        self.assertNotEqual(_normalize_sql(expected_statement), _normalize_sql("""CREATE TRIGGER dispatch_claims_no_update BEFORE UPDATE ON dispatch_claims
            WHEN NEW.claim_id = 'café'
            BEGIN SELECT RAISE(ABORT, 'dispatch claims are immutable'); END"""))

    def test_dqs_parenthesized_and_function_argument_expressions_preserved(self) -> None:
        """Tokenizer preserves double quotes in parenthesized and function argument expressions."""
        # 1. Behavioral probe on isolated connection demonstrating SQLite DQS evaluation
        with closing(sqlite3.connect(":memory:")) as probe_conn:
            probe_conn.execute("CREATE TABLE dqs_probe (id INTEGER PRIMARY KEY, status TEXT)")
            probe_conn.execute("INSERT INTO dqs_probe VALUES (1, 'protected')")
            # In SQLite with DQS, unresolved ("protected") is evaluated as string literal 'protected'
            matched = probe_conn.execute('SELECT id FROM dqs_probe WHERE ("protected") = status').fetchall()
            self.assertEqual(matched, [(1,)])
            matched_coalesce = probe_conn.execute('SELECT id FROM dqs_probe WHERE COALESCE("protected", \'\') = status').fetchall()
            self.assertEqual(matched_coalesce, [(1,)])

        # 2. Tokenizer normalization must preserve distinct tokens
        paren_dqs = _normalize_sql('CREATE TRIGGER trg BEFORE UPDATE ON records WHEN ("protected") = command_id BEGIN SELECT 1; END;')
        paren_bare = _normalize_sql('CREATE TRIGGER trg BEFORE UPDATE ON records WHEN (protected) = command_id BEGIN SELECT 1; END;')
        paren_str = _normalize_sql("CREATE TRIGGER trg BEFORE UPDATE ON records WHEN ('protected') = command_id BEGIN SELECT 1; END;")
        self.assertNotEqual(paren_dqs, paren_bare)
        self.assertNotEqual(paren_dqs, paren_str)

        func_dqs = _normalize_sql('CREATE TRIGGER trg BEFORE UPDATE ON records WHEN COALESCE("protected", \'\') = command_id BEGIN SELECT 1; END;')
        func_bare = _normalize_sql('CREATE TRIGGER trg BEFORE UPDATE ON records WHEN COALESCE(protected, \'\') = command_id BEGIN SELECT 1; END;')
        func_str = _normalize_sql('CREATE TRIGGER trg BEFORE UPDATE ON records WHEN COALESCE(\'protected\', \'\') = command_id BEGIN SELECT 1; END;')
        self.assertNotEqual(func_dqs, func_bare)
        self.assertNotEqual(func_dqs, func_str)

        # 3. Changed trigger condition using DQS expression is rejected during schema validation
        self.store.create(self.spec, "create")
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("DROP TRIGGER events_no_replace")
            connection.execute("""CREATE TRIGGER events_no_replace BEFORE INSERT ON events WHEN EXISTS (
                SELECT 1 FROM events WHERE ("event_id")=NEW.event_id OR command_id=NEW.command_id
            ) BEGIN SELECT RAISE(ABORT, 'events cannot be replaced'); END""")
        before = self.database.read_bytes()
        with self.assertRaises(StorageError):
            self.store.list()
        self.assertEqual(self.database.read_bytes(), before)

    def test_historical_v9_existing_runtime_table_missing_trigger_rejected(self) -> None:
        """When a runtime table exists in a v9 mixed-state database, missing required triggers are rejected."""
        db_path = self.project / ".diamond" / "v9_missing_trig.sqlite3"
        db_path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(db_path)) as conn, conn:
            conn.execute("PRAGMA foreign_keys=OFF")
            for statement in HISTORICAL_SCHEMA_CONTRACTS[9]:
                conn.execute(statement)
            # Add agent_identities and agent_runtime_events (with 2 of its 3 triggers, omitting no_delete)
            for stmt in RUNTIME_SCHEMA_STATEMENTS:
                if "agent_identities" in stmt:
                    conn.execute(stmt)
                elif "agent_runtime_events" in stmt and "no_delete" not in stmt:
                    conn.execute(stmt)
            conn.execute("PRAGMA user_version=9")

        store = EventStore(db_path)
        before_bytes = db_path.read_bytes()

        # Ordinary read must reject missing required trigger
        with self.assertRaises(StorageError):
            store.list()
        self.assertEqual(db_path.read_bytes(), before_bytes)

        # Ordinary write must reject missing required trigger
        with self.assertRaises(StorageError):
            store.create(self.spec, "create-missing")
        self.assertEqual(db_path.read_bytes(), before_bytes)

        # Migration must reject missing required trigger
        with self.assertRaises(StorageError):
            store.migrate()
        self.assertEqual(db_path.read_bytes(), before_bytes)

    def test_historical_v9_existing_runtime_table_same_name_noop_trigger_rejected(self) -> None:
        """When a runtime table exists in a v9 mixed-state database, a same-name no-op trigger is rejected."""
        db_path = self.project / ".diamond" / "v9_noop_runtime_trig.sqlite3"
        db_path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(db_path)) as conn, conn:
            conn.execute("PRAGMA foreign_keys=OFF")
            for statement in HISTORICAL_SCHEMA_CONTRACTS[9]:
                conn.execute(statement)
            # Add agent_identities and agent_runtime_events
            for stmt in RUNTIME_SCHEMA_STATEMENTS:
                if "agent_identities" in stmt or "agent_runtime_events" in stmt:
                    conn.execute(stmt)
            conn.execute("PRAGMA user_version=9")
            # Replace agent_runtime_events_no_delete with a no-op trigger
            conn.execute("DROP TRIGGER agent_runtime_events_no_delete")
            conn.execute("CREATE TRIGGER agent_runtime_events_no_delete BEFORE DELETE ON agent_runtime_events BEGIN SELECT 1; END;")

        store = EventStore(db_path)
        before_bytes = db_path.read_bytes()

        # Ordinary read rejected
        with self.assertRaises(StorageError):
            store.list()
        self.assertEqual(db_path.read_bytes(), before_bytes)

        # Ordinary write rejected
        with self.assertRaises(StorageError):
            store.create(self.spec, "create-noop")
        self.assertEqual(db_path.read_bytes(), before_bytes)

        # Migration rejected
        with self.assertRaises(StorageError):
            store.migrate()
        self.assertEqual(db_path.read_bytes(), before_bytes)

    def test_historical_v9_partial_runtime_state_legitimate_migration(self) -> None:
        """Legitimate partial runtime state (agent_identities only) passes and migrates cleanly."""
        db_path = self.project / ".diamond" / "v9_partial_legit.sqlite3"
        db_path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(db_path)) as conn, conn:
            conn.execute("PRAGMA foreign_keys=OFF")
            for statement in HISTORICAL_SCHEMA_CONTRACTS[9]:
                conn.execute(statement)
            conn.execute(RUNTIME_SCHEMA_STATEMENTS[0])  # agent_identities only
            conn.execute("PRAGMA user_version=9")

        store = EventStore(db_path)
        # Ordinary read succeeds on legitimate partial historical database
        self.assertEqual(store.list(), ())

        # Migration succeeds on legitimate partial historical database
        migrated_version = store.migrate()
        self.assertGreaterEqual(migrated_version, 9)

        # Reopening store succeeds
        reopened = EventStore(db_path)
        self.assertEqual(reopened.list(), ())

    def test_historical_v9_complete_runtime_state_accepted(self) -> None:
        """Complete v9 runtime state with all tables and triggers is accepted."""
        db_path = self.project / ".diamond" / "v9_complete_runtime.sqlite3"
        db_path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(db_path)) as conn, conn:
            conn.execute("PRAGMA foreign_keys=OFF")
            for statement in HISTORICAL_SCHEMA_CONTRACTS[9]:
                conn.execute(statement)
            for stmt in RUNTIME_SCHEMA_STATEMENTS:
                conn.execute(stmt)
            conn.execute("PRAGMA user_version=9")

        store = EventStore(db_path)
        # Ordinary read succeeds on complete runtime state
        self.assertEqual(store.list(), ())

        # Migration succeeds
        migrated_version = store.migrate()
        self.assertGreaterEqual(migrated_version, 9)

        reopened = EventStore(db_path)
        self.assertEqual(reopened.list(), ())

    def test_historical_v9_deleted_runtime_table_rejected(self) -> None:
        """A v9 database that once had a runtime table then deleted it is rejected."""
        db_path = self.project / ".diamond" / "v9_deleted_runtime.sqlite3"
        db_path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(db_path)) as conn, conn:
            conn.execute("PRAGMA foreign_keys=OFF")
            for statement in HISTORICAL_SCHEMA_CONTRACTS[9]:
                conn.execute(statement)
            for stmt in RUNTIME_SCHEMA_STATEMENTS:
                conn.execute(stmt)
            conn.execute("PRAGMA user_version=9")
            # Delete a runtime table (simulating adversarial removal)
            conn.execute("DROP TABLE agent_runtime_events")

        store = EventStore(db_path)
        before_bytes = db_path.read_bytes()

        # Ordinary read must reject the arbitrary partial state
        with self.assertRaises(StorageError):
            store.list()
        self.assertEqual(db_path.read_bytes(), before_bytes)

        # Ordinary write must reject
        with self.assertRaises(StorageError):
            store.create(self.spec, "create-deleted")
        self.assertEqual(db_path.read_bytes(), before_bytes)

        # Migration must reject
        with self.assertRaises(StorageError):
            store.migrate()
        self.assertEqual(db_path.read_bytes(), before_bytes)

    def test_historical_v9_arbitrary_runtime_subset_rejected(self) -> None:
        """Arbitrary subsets of runtime tables (not matching historical profiles) are rejected."""
        db_path = self.project / ".diamond" / "v9_arbitrary_subset.sqlite3"
        db_path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(db_path)) as conn, conn:
            conn.execute("PRAGMA foreign_keys=OFF")
            for statement in HISTORICAL_SCHEMA_CONTRACTS[9]:
                conn.execute(statement)
            # agent_identities + one additional runtime table = not a historical profile
            conn.execute(RUNTIME_SCHEMA_STATEMENTS[0])  # agent_identities
            conn.execute(RUNTIME_SCHEMA_STATEMENTS[1])  # delegations
            conn.execute("PRAGMA user_version=9")

        store = EventStore(db_path)
        before_bytes = db_path.read_bytes()

        # Ordinary read must reject
        with self.assertRaises(StorageError):
            store.list()
        self.assertEqual(db_path.read_bytes(), before_bytes)

        # Ordinary write must reject
        with self.assertRaises(StorageError):
            store.create(self.spec, "create-arbitrary")
        self.assertEqual(db_path.read_bytes(), before_bytes)

        # Migration must reject
        with self.assertRaises(StorageError):
            store.migrate()
        self.assertEqual(db_path.read_bytes(), before_bytes)

    def test_historical_v9_runtime_trigger_missing_still_rejected(self) -> None:
        """Missing trigger on existing runtime table is still rejected."""
        db_path = self.project / ".diamond" / "v9_missing_runtime_trig.sqlite3"
        db_path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(db_path)) as conn, conn:
            conn.execute("PRAGMA foreign_keys=OFF")
            for statement in HISTORICAL_SCHEMA_CONTRACTS[9]:
                conn.execute(statement)
            for stmt in RUNTIME_SCHEMA_STATEMENTS:
                conn.execute(stmt)
            conn.execute("PRAGMA user_version=9")
            conn.execute("DROP TRIGGER agent_runtime_events_no_delete")

        store = EventStore(db_path)
        before_bytes = db_path.read_bytes()

        with self.assertRaises(StorageError):
            store.list()
        self.assertEqual(db_path.read_bytes(), before_bytes)

        with self.assertRaises(StorageError):
            store.create(self.spec, "create-missing-trig")
        self.assertEqual(db_path.read_bytes(), before_bytes)

        with self.assertRaises(StorageError):
            store.migrate()
        self.assertEqual(db_path.read_bytes(), before_bytes)

    def test_historical_v9_runtime_trigger_spoofed_still_rejected(self) -> None:
        """Spoofed trigger on existing runtime table is still rejected."""
        db_path = self.project / ".diamond" / "v9_spoofed_runtime_trig.sqlite3"
        db_path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(db_path)) as conn, conn:
            conn.execute("PRAGMA foreign_keys=OFF")
            for statement in HISTORICAL_SCHEMA_CONTRACTS[9]:
                conn.execute(statement)
            for stmt in RUNTIME_SCHEMA_STATEMENTS:
                conn.execute(stmt)
            conn.execute("PRAGMA user_version=9")
            conn.execute("DROP TRIGGER agent_runtime_events_no_update")
            conn.execute("CREATE TRIGGER agent_runtime_events_no_update BEFORE UPDATE ON agent_runtime_events BEGIN SELECT 1; END;")

        store = EventStore(db_path)
        before_bytes = db_path.read_bytes()

        with self.assertRaises(StorageError):
            store.list()
        self.assertEqual(db_path.read_bytes(), before_bytes)

        with self.assertRaises(StorageError):
            store.create(self.spec, "create-spoofed-trig")
        self.assertEqual(db_path.read_bytes(), before_bytes)

        with self.assertRaises(StorageError):
            store.migrate()
        self.assertEqual(db_path.read_bytes(), before_bytes)


