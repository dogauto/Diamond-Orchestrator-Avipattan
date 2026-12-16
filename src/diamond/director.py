"""Diamond Director — high-level orchestration coordinator."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol


@dataclass(frozen=True)
class DirectorDirective:
    """High-level strategic directive from the Director to Diamond Controller."""
    directive_id: str
    goal: str
    priority: int  # 0-999, lower = higher priority
    constraints: dict[str, Any]
    target_agents: tuple[str, ...]
    created_at: str


class IDirector(Protocol):
    def propose_directive(self, goal: str, constraints: dict[str, Any],
                          target_agents: tuple[str, ...]) -> DirectorDirective: ...
    def evaluate_outcome(self, directive: DirectorDirective, outcome: str) -> bool: ...


class DeterministicDirector:
    """Fixed-strategy director for bounded coordination."""

    def __init__(self, director_id: str) -> None:
        self.director_id = director_id
        self._directives: list[DirectorDirective] = []

    def propose_directive(self, goal: str, constraints: dict[str, Any],
                          target_agents: tuple[str, ...]) -> DirectorDirective:
        from uuid import uuid4
        from .validation import utc_now
        directive = DirectorDirective(
            directive_id=uuid4().hex[:16],
            goal=goal,
            priority=constraints.get("priority", 500),
            constraints=constraints,
            target_agents=target_agents,
            created_at=utc_now(),
        )
        self._directives.append(directive)
        return directive

    def evaluate_outcome(self, directive: DirectorDirective, outcome: str) -> bool:
        """Text alignment only: normalized exact match of goal vs outcome.

        This reports text alignment and is never verification or authority
        for an outcome; use IndependentVerifier to validate outcomes.
        """
        return directive.goal.strip().casefold() == outcome.strip().casefold()

    def get_directives(self) -> tuple[DirectorDirective, ...]:
        return tuple(self._directives)
