"""Deny-by-default check of one tool call against a grant and its ancestors."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .grants import Grant

# Reasons a call can be denied, in the order they are checked.
DENY_REASONS = (
    "missing_token",
    "invalid_token",
    "revoked",
    "expired",
    "tool_not_in_scope",
    "budget_exhausted",
    "rate_limited",
    "constraint_violation",
)


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str | None = None
    detail: str | None = None
    retry_after: float | None = None

    @classmethod
    def allow(cls) -> Decision:
        return cls(True)

    @classmethod
    def deny(cls, reason: str, detail: str, retry_after: float | None = None) -> Decision:
        return cls(False, reason, detail, retry_after)


def refill(grant: Grant, now: float) -> float:
    """Tokens available in the grant's rate-limit bucket at ``now``."""
    assert grant.rate_limit_per_minute is not None
    capacity = float(grant.rate_limit_per_minute)
    if grant.bucket_tokens is None or grant.bucket_updated_at is None:
        return capacity
    elapsed = max(0.0, now - grant.bucket_updated_at)
    return min(capacity, grant.bucket_tokens + elapsed * capacity / 60.0)


def _label(grant: Grant, leaf: Grant) -> str:
    return f"grant {grant.id}" if grant is leaf else f"parent grant {grant.id}"


def evaluate(chain: list[Grant], tool: str, args: dict[str, Any], now: float) -> Decision:
    """Check a call against ``chain``: the presented grant first, then its ancestors.

    Every grant in the chain must allow the call. Lifecycle checks run for the
    whole chain first so a revoked parent is reported as revoked, not as a
    narrower scope problem.
    """
    leaf = chain[0]
    for g in chain:
        if g.revoked_at is not None:
            return Decision.deny("revoked", f"{_label(g, leaf)} was revoked")
        if now >= g.expires_at:
            return Decision.deny("expired", f"{_label(g, leaf)} has expired")

    for g in chain:
        scope = g.scopes.get(tool)
        if scope is None:
            return Decision.deny("tool_not_in_scope", f"{_label(g, leaf)} does not cover tool '{tool}'")
        if g.max_calls is not None and g.calls_used >= g.max_calls:
            return Decision.deny("budget_exhausted", f"{_label(g, leaf)} has used all {g.max_calls} calls")
        if scope.max_calls is not None and g.calls_by_tool.get(tool, 0) >= scope.max_calls:
            return Decision.deny(
                "budget_exhausted", f"{_label(g, leaf)} has used all {scope.max_calls} calls to '{tool}'"
            )

    for g in chain:
        if g.rate_limit_per_minute is not None:
            tokens = refill(g, now)
            if tokens < 1.0:
                wait = (1.0 - tokens) * 60.0 / g.rate_limit_per_minute
                return Decision.deny(
                    "rate_limited",
                    f"{_label(g, leaf)} allows {g.rate_limit_per_minute} calls per minute",
                    retry_after=wait,
                )

    for g in chain:
        for param, constraint in g.scopes[tool].constraints.items():
            if param not in args:
                return Decision.deny(
                    "constraint_violation",
                    f"argument '{param}' is restricted by {_label(g, leaf)} but was not supplied",
                )
            problem = constraint.violation(args[param])
            if problem:
                return Decision.deny("constraint_violation", f"argument '{param}': {problem}")

    return Decision.allow()


def spend(chain: list[Grant], tool: str, now: float) -> None:
    """Record an allowed call against every grant in the chain."""
    for g in chain:
        g.calls_used += 1
        g.calls_by_tool[tool] = g.calls_by_tool.get(tool, 0) + 1
        if g.rate_limit_per_minute is not None:
            g.bucket_tokens = refill(g, now) - 1.0
            g.bucket_updated_at = now
