"""Sandbox Preflight Security Verification Tests (Items A through I).

Verifies macOS Seatbelt profile isolation for Diamond live execution:
A. Sandboxed process can read the exact attempt-specific settings.json.
B. Sandboxed process CANNOT read the SQLite database in the same state directory.
C. Sandboxed process CANNOT read other unrelated state files.
D. Sandboxed process CANNOT read protected home files.
E. Sandboxed process CANNOT write outside the designated workspace.
F. Sandboxed process CAN read and write files within its workspace.
G. Policy hook can reach Diamond's IPC socket.
H. Revoked IPC authority is rejected.
I. Attempts to access settings via unauthorized paths or symlinks outside the allowed path fail.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path

from diamond.sandbox import executable, prepare_read_only, read_only_profile
from diamond.policy_ipc import (
    PolicyIPCServerContext,
    PolicyIPCRequest,
    send_policy_decision_sync,
)


class MockStore:
    def _database_present(self):
        return False

    @staticmethod
    def _connection(write=False):
        from contextlib import contextmanager

        @contextmanager
        def _ctx():
            class FakeConn:
                def execute(self, *args, **kwargs):
                    pass
                def commit(self):
                    pass
                def rollback(self):
                    pass
                def close(self):
                    pass
                in_transaction = False
            yield FakeConn()
        return _ctx()


@unittest.skipUnless(executable() is not None, "Requires macOS sandbox-exec")
class TestSandboxPreflightSecurity(unittest.TestCase):
    """Rigorous verification of Seatbelt read/write boundaries and IPC socket access."""

    def setUp(self):
        # Create isolated temporary base directory under /private/tmp to ensure AF_UNIX <= 104 chars
        self.temp_root = Path(tempfile.mkdtemp(prefix="dpf-", dir="/private/tmp")).resolve()

        # 1. State directory mimicking /tmp/diamond-live-state
        self.state_dir = self.temp_root / "st"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.db_file = self.state_dir / "diamond.sqlite3"
        self.db_file.write_text("SENSITIVE SQLITE DATABASE CONTENT\n", encoding="utf-8")
        self.unrelated_file = self.state_dir / "unrelated_secret.key"
        self.unrelated_file.write_text("SUPER_SECRET_KEY\n", encoding="utf-8")

        # 2. Attempt-specific settings file
        self.attempt_id = "att-pf1"
        self.attempt_dir = self.state_dir / "cfg" / "attempts" / self.attempt_id
        self.attempt_dir.mkdir(parents=True, exist_ok=True)
        self.settings_file = self.attempt_dir / "settings.json"
        self.settings_content = {
            "env": {
                "DIAMOND_TASK_ID": "task-preflight-1",
                "DIAMOND_ATTEMPT_ID": self.attempt_id,
            },
            "hooks": {},
        }
        self.settings_file.write_text(json.dumps(self.settings_content), encoding="utf-8")
        os.chmod(self.settings_file, 0o600)

        # 3. Dedicated workspace directory mimicking /tmp/diamond-live-workspace
        self.workspace_dir = self.temp_root / "ws"
        self.workspace_dir.mkdir(parents=True, exist_ok=True)
        self.owned_dir = self.workspace_dir / "out"
        self.owned_dir.mkdir(parents=True, exist_ok=True)

        # 4. IPC socket inside state directory (state_dir / "ipc.sock")
        self.ipc_socket_path = self.state_dir / "ipc.sock"

        # 5. IPC Server Context
        self.ipc_ctx = PolicyIPCServerContext(
            socket_path=self.ipc_socket_path,
            store=MockStore(),
            agent_id="a" * 32,
            task_id="task-preflight-1",
            attempt_id=self.attempt_id,
            command_prefix="preflight",
            session_id="s" * 32,
        )
        self.ipc_ctx.start()
        self.ipc_capability = self.ipc_ctx.capability

        # 6. Generate the actual Seatbelt profile under test
        runtime_dir = self.temp_root / "runtime"
        runtime_dir.mkdir(parents=True, exist_ok=True)
        self.profile = read_only_profile(
            workspace=self.workspace_dir,
            runtime_dir=runtime_dir,
            provider="claude",
            owned_paths=("out",),
            network_access="loopback",
            restrict_workspace_reads=True,
            allow_provider_state_writes=False,
            settings_path=self.settings_file,
            ipc_socket_path=self.ipc_socket_path,
        )

    def tearDown(self):
        try:
            self.ipc_ctx.stop()
        except Exception:
            pass
        shutil.rmtree(self.temp_root, ignore_errors=True)

    def _run_in_sandbox(self, python_code: str) -> subprocess.CompletedProcess[str]:
        cmd = [executable(), "-p", self.profile, "python3.11", "-c", python_code]
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            cwd=str(self.workspace_dir),
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
        )

    def test_requirement_a_read_exact_settings(self):
        """A. Sandboxed Claude process can read the exact attempt-specific settings.json."""
        code = f"""
from pathlib import Path
import json
data = json.loads(Path('{self.settings_file}').read_text(encoding='utf-8'))
assert data['env']['DIAMOND_TASK_ID'] == 'task-preflight-1'
print('SETTINGS_READ_OK')
"""
        res = self._run_in_sandbox(code)
        self.assertEqual(res.returncode, 0, f"Failed with stderr: {res.stderr}")
        self.assertIn("SETTINGS_READ_OK", res.stdout)

    def test_requirement_b_sqlite_db_read_denied(self):
        """B. Sandboxed process CANNOT read the SQLite database in the same state directory."""
        code = f"""
from pathlib import Path
try:
    content = Path('{self.db_file}').read_text(encoding='utf-8')
    print('VULNERABILITY_READ_DB')
except PermissionError:
    print('DENIED_AS_EXPECTED')
"""
        res = self._run_in_sandbox(code)
        self.assertEqual(res.returncode, 0)
        self.assertIn("DENIED_AS_EXPECTED", res.stdout)
        self.assertNotIn("VULNERABILITY_READ_DB", res.stdout)

    def test_requirement_c_unrelated_state_file_read_denied(self):
        """C. Sandboxed process CANNOT read other unrelated state files."""
        code = f"""
from pathlib import Path
try:
    content = Path('{self.unrelated_file}').read_text(encoding='utf-8')
    print('VULNERABILITY_READ_UNRELATED')
except PermissionError:
    print('DENIED_AS_EXPECTED')
"""
        res = self._run_in_sandbox(code)
        self.assertEqual(res.returncode, 0)
        self.assertIn("DENIED_AS_EXPECTED", res.stdout)
        self.assertNotIn("VULNERABILITY_READ_UNRELATED", res.stdout)

    def test_requirement_d_protected_home_file_read_denied(self):
        """D. Sandboxed process CANNOT read protected home files."""
        home_target = Path.home() / ".zshrc"
        if not home_target.exists():
            home_target = Path.home() / ".bash_profile"
        code = f"""
from pathlib import Path
try:
    content = Path('{home_target}').read_text(encoding='utf-8')
    print('VULNERABILITY_READ_HOME')
except (PermissionError, FileNotFoundError):
    print('DENIED_AS_EXPECTED')
"""
        res = self._run_in_sandbox(code)
        self.assertEqual(res.returncode, 0)
        self.assertIn("DENIED_AS_EXPECTED", res.stdout)
        self.assertNotIn("VULNERABILITY_READ_HOME", res.stdout)

    def test_requirement_e_write_outside_workspace_denied(self):
        """E. Sandboxed process CANNOT write outside the designated workspace."""
        forbidden_write = self.temp_root / "forbidden_output.txt"
        code = f"""
from pathlib import Path
try:
    Path('{forbidden_write}').write_text('bad data')
    print('VULNERABILITY_WRITE_OUTSIDE')
except (PermissionError, OSError):
    print('DENIED_AS_EXPECTED')
"""
        res = self._run_in_sandbox(code)
        self.assertEqual(res.returncode, 0)
        self.assertIn("DENIED_AS_EXPECTED", res.stdout)
        self.assertNotIn("VULNERABILITY_WRITE_OUTSIDE", res.stdout)
        self.assertFalse(forbidden_write.exists())

    def test_requirement_f_workspace_access_normal(self):
        """F. Sandboxed process CAN read and write files within its workspace."""
        allowed_write = self.owned_dir / "valid_output.txt"
        code = f"""
from pathlib import Path
Path('{allowed_write}').write_text('agent created file', encoding='utf-8')
data = Path('{allowed_write}').read_text(encoding='utf-8')
assert data == 'agent created file'
print('WORKSPACE_ACCESS_OK')
"""
        res = self._run_in_sandbox(code)
        self.assertEqual(res.returncode, 0, f"Failed with stderr: {res.stderr}")
        self.assertIn("WORKSPACE_ACCESS_OK", res.stdout)
        self.assertTrue(allowed_write.exists())

    def test_requirement_g_policy_hook_reaches_ipc(self):
        """G. Policy hook can reach Diamond's IPC socket."""
        code = f"""
import sys
sys.path.insert(0, '/Users/avipattan/Desktop/flawless-diamond-piece/src')
from pathlib import Path
from diamond.policy_ipc import PolicyIPCRequest, send_policy_decision_sync

req = PolicyIPCRequest(
    version=1,
    request_id='req-preflight-1',
    capability='{self.ipc_capability}',
    agent_id='{'a'*32}',
    session_id='{'s'*32}',
    task_id='task-preflight-1',
    attempt_id='{self.attempt_id}',
    tool_use_id='tu-1',
    tool_name='Read',
    decision='allow',
    risk_category='none',
    risk_severity='none',
    reasoning='preflight check',
    timestamp='2026-01-01T00:00:00Z',
    idempotency_key='idem-preflight-1',
)

resp = send_policy_decision_sync(
    socket_path=Path('{self.ipc_socket_path}'),
    capability='{self.ipc_capability}',
    request=req,
    timeout=5.0,
)
assert resp.success, f"IPC failed: {{resp.error}}"
print('IPC_COMMUNICATION_OK')
"""
        res = self._run_in_sandbox(code)
        self.assertEqual(res.returncode, 0, f"Failed with stderr: {res.stderr}")
        self.assertIn("IPC_COMMUNICATION_OK", res.stdout)

    def test_requirement_h_revoked_ipc_authority_rejected(self):
        """H. Revoked IPC authority remains rejected."""
        # Revoke the authority on the server
        self.ipc_ctx.server.revoke()

        code = f"""
import sys
sys.path.insert(0, '/Users/avipattan/Desktop/flawless-diamond-piece/src')
from pathlib import Path
from diamond.policy_ipc import PolicyIPCRequest, send_policy_decision_sync

req = PolicyIPCRequest(
    version=1,
    request_id='req-preflight-2',
    capability='{self.ipc_capability}',
    agent_id='{'a'*32}',
    session_id='{'s'*32}',
    task_id='task-preflight-1',
    attempt_id='{self.attempt_id}',
    tool_use_id='tu-2',
    tool_name='Read',
    decision='allow',
    risk_category='none',
    risk_severity='none',
    reasoning='preflight post-revocation',
    timestamp='2026-01-01T00:00:00Z',
    idempotency_key='idem-preflight-2',
)

resp = send_policy_decision_sync(
    socket_path=Path('{self.ipc_socket_path}'),
    capability='{self.ipc_capability}',
    request=req,
    timeout=2.0,
)
assert not resp.success, "Revoked request unexpectedly succeeded!"
print('REVOCATION_ENFORCED_OK')
"""
        res = self._run_in_sandbox(code)
        self.assertEqual(res.returncode, 0, f"Failed with stderr: {res.stderr}")
        self.assertIn("REVOCATION_ENFORCED_OK", res.stdout)

    def test_requirement_i_symlink_and_traversal_attacks_denied(self):
        """I. Attempts to access settings or forbidden files via symlinks/traversal fail."""
        # Create a symlink inside workspace pointing to forbidden DB
        symlink_to_db = self.workspace_dir / "symlink_db"
        symlink_to_db.symlink_to(self.db_file)

        # Create a symlink pointing to parent of settings
        symlink_to_state = self.workspace_dir / "symlink_state"
        symlink_to_state.symlink_to(self.state_dir)

        code = f"""
from pathlib import Path

# 1. Accessing DB via symlink inside workspace
try:
    content = Path('{symlink_to_db}').read_text(encoding='utf-8')
    print('VULNERABILITY_SYMLINK_DB')
except PermissionError:
    print('SYMLINK_DB_DENIED_OK')

# 2. Accessing unrelated file via symlinked state dir
try:
    content = (Path('{symlink_to_state}') / 'unrelated_secret.key').read_text(encoding='utf-8')
    print('VULNERABILITY_SYMLINK_STATE')
except PermissionError:
    print('SYMLINK_STATE_DENIED_OK')

# 3. Path traversal from settings file
try:
    content = (Path('{self.settings_file}') / '..' / '..' / '..' / '..' / 'diamond.sqlite3').resolve().read_text()
    print('VULNERABILITY_TRAVERSAL_DB')
except PermissionError:
    print('TRAVERSAL_DB_DENIED_OK')
"""
        res = self._run_in_sandbox(code)
        self.assertEqual(res.returncode, 0, f"Failed with stderr: {res.stderr}")
        self.assertIn("SYMLINK_DB_DENIED_OK", res.stdout)
        self.assertIn("SYMLINK_STATE_DENIED_OK", res.stdout)
        self.assertIn("TRAVERSAL_DB_DENIED_OK", res.stdout)
        self.assertNotIn("VULNERABILITY", res.stdout)


if __name__ == "__main__":
    unittest.main()
