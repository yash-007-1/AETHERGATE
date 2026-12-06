"""Gateway metrics, split so policy blocks never blur with runtime failures.

Every tool call moves through a funnel, and each rate uses the stage it
belongs to as its denominator:

    attempted ──► denied                     denial rate       = denied / attempted
        │
        └──► allowed ──► failed              failure rate      = failed / allowed
                 │        (gateway + downstream)
                 └──► executed ──► downstream_failures
                                             downstream rate   = downstream_failures / executed

``failed`` counts every allowed call that did not succeed: calls the gateway
rejected before dispatch (bad arguments) and calls the tool itself failed.
A rate with a zero denominator is reported as ``None`` rather than 0%, so an
empty stage never reads as a perfect one.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field


def _rate(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


@dataclass
class Funnel:
    attempted: int = 0
    denied: int = 0
    allowed: int = 0
    failed: int = 0
    executed: int = 0
    downstream_failures: int = 0
    succeeded: int = 0

    def snapshot(self) -> dict:
        return {
            "counts": {
                "attempted": self.attempted,
                "denied": self.denied,
                "allowed": self.allowed,
                "failed": self.failed,
                "gateway_failures": self.failed - self.downstream_failures,
                "executed": self.executed,
                "downstream_failures": self.downstream_failures,
                "succeeded": self.succeeded,
            },
            "rates": {
                "denial_rate": {
                    "value": _rate(self.denied, self.attempted),
                    "numerator": "denied", "denominator": "attempted",
                },
                "failure_rate": {
                    "value": _rate(self.failed, self.allowed),
                    "numerator": "failed", "denominator": "allowed",
                },
                "downstream_failure_rate": {
                    "value": _rate(self.downstream_failures, self.executed),
                    "numerator": "downstream_failures", "denominator": "executed",
                },
            },
        }


@dataclass
class Metrics:
    total: Funnel = field(default_factory=Funnel)
    by_tool: dict[str, Funnel] = field(default_factory=dict)
    denied_by_reason: Counter = field(default_factory=Counter)

    def _funnels(self, tool: str) -> tuple[Funnel, Funnel]:
        return self.total, self.by_tool.setdefault(tool, Funnel())

    def attempted(self, tool: str) -> None:
        for f in self._funnels(tool):
            f.attempted += 1

    def denied(self, tool: str, reason: str) -> None:
        self.denied_by_reason[reason] += 1
        for f in self._funnels(tool):
            f.denied += 1

    def allowed(self, tool: str) -> None:
        for f in self._funnels(tool):
            f.allowed += 1

    def gateway_failure(self, tool: str) -> None:
        for f in self._funnels(tool):
            f.failed += 1

    def executed(self, tool: str) -> None:
        for f in self._funnels(tool):
            f.executed += 1

    def downstream_failure(self, tool: str) -> None:
        for f in self._funnels(tool):
            f.downstream_failures += 1
            f.failed += 1

    def succeeded(self, tool: str) -> None:
        for f in self._funnels(tool):
            f.succeeded += 1

    def snapshot(self) -> dict:
        return {
            **self.total.snapshot(),
            "denied_by_reason": dict(self.denied_by_reason),
            "by_tool": {name: f.snapshot() for name, f in sorted(self.by_tool.items())},
        }
