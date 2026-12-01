"""Real Seatbelt coverage for Claude's owned-file atomic replacement."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from diamond.sandbox import executable, read_only_profile


@unittest.skipUnless(executable(), "requires macOS sandbox-exec")
class ClaudeAtomicWriteTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="diamond-atomic-", dir="/private/tmp")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.workspace = self.base / "workspace"
        self.workspace.mkdir()
        self.runtime = self.base / "runtime"
        self.runtime.mkdir()

    def run_sandbox(self, source: str, owned: tuple[str, ...]) -> subprocess.CompletedProcess[str]:
        profile = read_only_profile(
            self.workspace, self.runtime, "claude", owned,
            network_access="denied", restrict_workspace_reads=True,
            allow_provider_state_writes=False,
        )
        return subprocess.run(
            [executable(), "-p", profile, sys.executable, "-B", "-c", source],
            capture_output=True, text=True, cwd=self.workspace, timeout=10,
        )

    def test_owned_file_atomic_create_and_replace(self) -> None:
        target = self.workspace / "diamond_probe.txt"
        staging = target.with_name(target.name + ".tmp.12345.6251e6ab06fa")
        source = f"""
import os
from pathlib import Path
target = Path({str(target)!r})
staging = Path({str(staging)!r})
for content in (b'first', b'DIAMOND_OK'):
    staging.write_bytes(content)
    staging.chmod(0o600)
    os.replace(staging, target)
assert target.read_bytes() == b'DIAMOND_OK'
"""
        result = self.run_sandbox(source, (target.name,))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(target.read_bytes(), b"DIAMOND_OK")
        self.assertFalse(staging.exists())

    def test_staging_grant_does_not_authorize_other_files_or_symlink_escape(self) -> None:
        target = self.workspace / "diamond_probe.txt"
        protected = self.base / "protected.txt"
        protected.write_text("unchanged")
        (self.workspace / (target.name + ".tmp.12345.abcdef123456")).symlink_to(protected)
        denied = [
            self.workspace / "other.txt",
            self.workspace / "other.txt.tmp.12345.abcdef123456",
            self.workspace / (target.name + ".tmp.not-a-pid.abcdef123456"),
            self.workspace / (target.name + ".tmp.12345.not-hex"),
            self.workspace / (target.name + ".tmp.0.abcdef123456"),
            self.workspace / (target.name + ".tmp.012345.abcdef123456"),
            self.workspace / (target.name + ".tmp.12345.abc"),
            self.workspace / (target.name + ".tmp.12345.abcdef1234567"),
            self.workspace / (target.name + ".tmp.12345.abcdef123456.extra"),
            self.workspace / (target.name + ".tmp.12345.abcdef123456"),
            protected,
        ]
        source = f"""
from pathlib import Path
for name in {json.dumps([str(p) for p in denied])}:
    try:
        Path(name).write_text('unauthorized')
    except PermissionError:
        continue
    raise AssertionError('write escaped ownership: ' + name)
"""
        result = self.run_sandbox(source, (target.name,))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(protected.read_text(), "unchanged")

    def test_staged_replacement_requires_an_owned_destination(self) -> None:
        protected = self.workspace / "keep.txt"
        protected.write_bytes(b"original")
        source = """
import os
from pathlib import Path
stage = Path("owned.txt.tmp.12345.abcdef123456")
stage.write_bytes(b"replacement")
try:
    os.replace(stage, "keep.txt")
except PermissionError:
    pass
else:
    raise AssertionError("unowned rename destination was writable")
stage.unlink()
"""
        result = self.run_sandbox(source, ("owned.txt",))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(protected.read_bytes(), b"original")

    def test_read_only_packet_cannot_create_staging_file(self) -> None:
        result = self.run_sandbox(
            "from pathlib import Path; Path('diamond_probe.txt.tmp.12345.abcdef123456').write_text('bad')",
            (),
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("PermissionError", result.stderr)

    def test_owned_filename_regex_metacharacters_are_literal(self) -> None:
        self.check_literal_filename("probe.[x]+(a).txt")

    def test_owned_filename_quotes_and_backslashes_are_literal(self) -> None:
        self.check_literal_filename('probe."quoted"\\path.txt')

    def check_literal_filename(self, name: str) -> None:
        target = self.workspace / name
        lookalike = self.workspace / "probe.ZZZa.txt.tmp.12345.abcdef123456"
        source = f"""
import os
from pathlib import Path
staging = Path({str(target) + '.tmp.12345.abcdef123456'!r})
staging.write_text('ok')
os.replace(staging, {str(target)!r})
try:
    Path({str(lookalike)!r}).write_text('bad')
except PermissionError:
    pass
else:
    raise AssertionError('filename regex was not escaped')
"""
        result = self.run_sandbox(source, (name,))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(target.read_text(), "ok")
