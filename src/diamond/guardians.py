"""Fractal Guardians — hierarchical scope with monotonic privilege narrowing."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class GuardianScope:
    guardian_id: str
    parent_guardian_id: str | None
    depth: int
    owned_paths: tuple[str, ...]
    network_access: str  # 'denied' < 'loopback' < 'full'
    execution_policy: str  # 'readonly' < 'writable'
    allowed_tools: tuple[str, ...]
    max_memory_bytes: int
    timeout_seconds: float
    token_hmac: str


NETWORK_ORDER = {"denied": 0, "loopback": 1, "full": 2}
POLICY_ORDER = {"readonly": 0, "writable": 1}


def _is_narrower(child: GuardianScope, parent: GuardianScope) -> tuple[bool, str]:
    if child.parent_guardian_id != parent.guardian_id:
        return False, "parent mismatch"
    if child.depth != parent.depth + 1:
        return False, "depth not one higher than parent"
    for path in child.owned_paths:
        if not any(parent_path in path or path.startswith(parent_path) for parent_path in parent.owned_paths):
            return False, f"path outside parent bounds: {path}"
    child_net = NETWORK_ORDER.get(child.network_access, -1)
    parent_net = NETWORK_ORDER.get(parent.network_access, -1)
    if child_net > parent_net:
        return False, "network access wider than parent"
    child_pol = POLICY_ORDER.get(child.execution_policy, -1)
    parent_pol = POLICY_ORDER.get(parent.execution_policy, -1)
    if child_pol > parent_pol:
        return False, "execution policy wider than parent"
    child_tools = set(child.allowed_tools)
    parent_tools = set(parent.allowed_tools)
    if not child_tools.issubset(parent_tools):
        return False, f"tools not subset of parent: {child_tools - parent_tools}"
    if child.max_memory_bytes > parent.max_memory_bytes:
        return False, "memory limit exceeds parent"
    if child.timeout_seconds > parent.timeout_seconds:
        return False, "timeout exceeds parent"
    return True, ""


class RevocationReport:
    def __init__(self, revoked_count: int, failed_cleanups: list[str]) -> None:
        self.revoked_count = revoked_count
        self.failed_cleanups = failed_cleanups


class FractalGuardian(Protocol):
    def delegate_child(self, child_scope: GuardianScope) -> FractalGuardian: ...
    def authorize_tool(self, tool_name: str) -> bool: ...
    def cascade_revocation(self, reason: str) -> RevocationReport: ...


class InMemoryFractalGuardian:
    def __init__(self, scope: GuardianScope) -> None:
        self.scope = scope
        self._children: list[FractalGuardian] = []
        self._revoked = False
        self._reason: str | None = None

    def delegate_child(self, child_scope: GuardianScope) -> FractalGuardian:
        ok, msg = _is_narrower(child_scope, self.scope)
        if not ok:
            raise ValueError(f"privilege expansion denied: {msg}")
        child = InMemoryFractalGuardian(child_scope)
        self._children.append(child)
        return child

    def authorize_tool(self, tool_name: str) -> bool:
        if self._revoked:
            return False
        return tool_name in self.scope.allowed_tools

    def cascade_revocation(self, reason: str) -> RevocationReport:
        self._revoked = True
        self._reason = reason
        count = 1
        failures: list[str] = []
        for child in self._children:
            try:
                report = child.cascade_revocation(reason)
                count += report.revoked_count
                failures.extend(report.failed_cleanups)
            except Exception as exc:
                failures.append(str(exc))
        return RevocationReport(count, failures)
