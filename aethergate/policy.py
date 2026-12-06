"""Deny-by-default policy check for a single tool call against a grant."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .grants import Grant


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str | None = None
    detail: str | None = None

    @classmethod
    def allow(cls) -> "Decision":
        return cls(True)

    @classmethod
    def deny(cls, reason: str, detail: str) -> "Decision":
        return cls(False, reason, detail)


DENY_REASONS = (
    "missing_token",
    "invalid_token",
    "revoked",
    "expired",
    "budget_exhausted",
    "tool_not_in_scope",
    "constraint_violation",
)


def evaluate(grant: Grant | None, token_given: bool, tool: str, args: dict[str, Any], now: float) -> Decision:
    if not token_given:
        return Decision.deny("missing_token", "no grant token was presented")
    if grant is None:
        return Decision.deny("invalid_token", "grant token is not recognised")
    if grant.revoked:
        return Decision.deny("revoked", f"grant {grant.id} was revoked")
    if now >= grant.expires_at:
        return Decision.deny("expired", f"grant {grant.id} has expired")

    scope = grant.scopes.get(tool)
    if scope is None:
        return Decision.deny("tool_not_in_scope", f"grant {grant.id} does not cover tool '{tool}'")

    if grant.max_calls is not None and grant.calls_used >= grant.max_calls:
        return Decision.deny("budget_exhausted", f"grant {grant.id} used all {grant.max_calls} calls")
    if scope.max_calls is not None and grant.calls_by_tool.get(tool, 0) >= scope.max_calls:
        return Decision.deny("budget_exhausted", f"grant {grant.id} used all {scope.max_calls} calls to '{tool}'")

    for param, constraint in scope.constraints.items():
        if param not in args:
            return Decision.deny("constraint_violation", f"argument '{param}' is constrained but was not supplied")
        problem = constraint.violation(args[param])
        if problem:
            return Decision.deny("constraint_violation", f"argument '{param}': {problem}")

    return Decision.allow()
