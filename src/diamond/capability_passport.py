"""Capability Passport — task-scoped authorization token."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class CapabilityPassport:
    """Immutable snapshot of authorized capabilities for one execution attempt."""
    passport_id: str
    attempt_id: str
    agent_id: str
    owner_id: str
    owned_paths: tuple[str, ...]
    allowed_tools: tuple[str, ...]
    network_access: str  # 'denied' | 'loopback' | 'full'
    execution_policy: str  # 'readonly' | 'writable'
    max_memory_bytes: int
    timeout_seconds: float
    expires_at: str | None  # None = no expiry
    created_at: str
    digest_sha256: str

    def is_expired(self, now: str) -> bool:
        if not self.expires_at:
            return False
        return now > self.expires_at

    def intersects_paths(self, requested_paths: tuple[str, ...]) -> tuple[bool, str]:
        for path in requested_paths:
            if any(path.startswith(p) or p.startswith(path) for p in self.owned_paths):
                return True, path
        return False, ""

    def allows_tool(self, tool_name: str) -> bool:
        return tool_name in self.allowed_tools
