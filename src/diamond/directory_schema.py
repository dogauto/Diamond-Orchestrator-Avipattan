"""Immutable SQLite layout for the Diamond Universal Directory (v17)."""

from __future__ import annotations

UNIVERSAL_DIRECTORY_SCHEMA_STATEMENTS = (
    """CREATE TABLE universal_directory_nodes (
        node_id TEXT PRIMARY KEY,
        schema_version INTEGER NOT NULL CHECK(schema_version = 1),
        node_type TEXT NOT NULL CHECK(node_type IN (
            'DIRECTOR', 'MAJOR_AGENT', 'CLI_SUBAGENT', 'SWARM',
            'SKILL', 'TOOL', 'PROCESS', 'TASK', 'ARTIFACT'
        )),
        parent_node_id TEXT REFERENCES universal_directory_nodes(node_id),
        depth INTEGER NOT NULL CHECK(depth >= 0),
        lineage_path TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        owner_id TEXT NOT NULL,
        provider TEXT,
        runtime_session_id TEXT REFERENCES agent_sessions(session_id),
        capability_binding_id TEXT REFERENCES capability_bindings(binding_id),
        parent_digest TEXT NOT NULL,
        self_digest TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN (
            'DECLARED', 'ACTIVE', 'COMPLETED', 'REVOKED', 'FAILED', 'QUARANTINED'
        )),
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        metadata_json TEXT NOT NULL,
        command_id TEXT NOT NULL UNIQUE,
        request_json TEXT NOT NULL) WITHOUT ROWID""",
    """CREATE TABLE directory_processes (
        process_node_id TEXT PRIMARY KEY REFERENCES universal_directory_nodes(node_id),
        attempt_id TEXT NOT NULL REFERENCES attempts(attempt_id),
        pid INTEGER NOT NULL CHECK(pid >= 1),
        pgid INTEGER NOT NULL CHECK(pgid >= 1),
        fingerprint TEXT NOT NULL,
        launcher_pid INTEGER,
        sandbox_profile TEXT NOT NULL,
        started_at TEXT NOT NULL,
        terminated_at TEXT,
        exit_code INTEGER,
        exit_signal INTEGER,
        cleanup_verified INTEGER NOT NULL CHECK(cleanup_verified IN (0, 1)),
        command_id TEXT NOT NULL UNIQUE,
        request_json TEXT NOT NULL) WITHOUT ROWID""",
    """CREATE TABLE directory_artifacts (
        artifact_id TEXT PRIMARY KEY REFERENCES universal_directory_nodes(node_id),
        task_id TEXT NOT NULL REFERENCES tasks(task_id),
        attempt_id TEXT NOT NULL REFERENCES attempts(attempt_id),
        agent_id TEXT NOT NULL REFERENCES agent_identities(agent_id),
        name TEXT NOT NULL,
        relative_path TEXT NOT NULL,
        digest_sha256 TEXT NOT NULL,
        size_bytes INTEGER NOT NULL CHECK(size_bytes >= 0),
        content_type TEXT NOT NULL,
        derived_from_artifact_id TEXT REFERENCES directory_artifacts(artifact_id),
        created_at TEXT NOT NULL,
        command_id TEXT NOT NULL UNIQUE,
        request_json TEXT NOT NULL) WITHOUT ROWID""",
    """CREATE TRIGGER universal_directory_nodes_no_update BEFORE UPDATE ON universal_directory_nodes
        BEGIN SELECT RAISE(ABORT, 'universal directory is append-only'); END""",
    """CREATE TRIGGER universal_directory_nodes_no_delete BEFORE DELETE ON universal_directory_nodes
        BEGIN SELECT RAISE(ABORT, 'universal directory is append-only'); END""",
    """CREATE TRIGGER universal_directory_nodes_no_replace BEFORE INSERT ON universal_directory_nodes
        WHEN EXISTS (
            SELECT 1 FROM universal_directory_nodes WHERE node_id=NEW.node_id OR command_id=NEW.command_id
        )
        BEGIN SELECT RAISE(ABORT, 'universal directory cannot be replaced'); END""",
    """CREATE TRIGGER directory_processes_no_update BEFORE UPDATE ON directory_processes
        BEGIN SELECT RAISE(ABORT, 'directory processes are immutable'); END""",
    """CREATE TRIGGER directory_processes_no_delete BEFORE DELETE ON directory_processes
        BEGIN SELECT RAISE(ABORT, 'directory processes are immutable'); END""",
    """CREATE TRIGGER directory_processes_no_replace BEFORE INSERT ON directory_processes
        WHEN EXISTS (
            SELECT 1 FROM directory_processes WHERE process_node_id=NEW.process_node_id OR command_id=NEW.command_id
        )
        BEGIN SELECT RAISE(ABORT, 'directory processes cannot be replaced'); END""",
    """CREATE TRIGGER directory_artifacts_no_update BEFORE UPDATE ON directory_artifacts
        BEGIN SELECT RAISE(ABORT, 'directory artifacts are immutable'); END""",
    """CREATE TRIGGER directory_artifacts_no_delete BEFORE DELETE ON directory_artifacts
        BEGIN SELECT RAISE(ABORT, 'directory artifacts are immutable'); END""",
    """CREATE TRIGGER directory_artifacts_no_replace BEFORE INSERT ON directory_artifacts
        WHEN EXISTS (
            SELECT 1 FROM directory_artifacts WHERE artifact_id=NEW.artifact_id OR command_id=NEW.command_id
        )
        BEGIN SELECT RAISE(ABORT, 'directory artifacts cannot be replaced'); END""",
)

UNIVERSAL_DIRECTORY_OBJECTS = frozenset(
    statement.split()[2] for statement in UNIVERSAL_DIRECTORY_SCHEMA_STATEMENTS
    if statement.startswith("CREATE TABLE")
)
