"""Gateway metrics, split so policy blocks never blur with runtime failures.

Every tool call moves through a funnel, and each rate uses the stage it
belongs to as its denominator:

    attempted ──► denied                       denial rate     = denied / attempted
        │
        └──► allowed ──► failed                failure rate    = failed / allowed
                 │        (gateway + downstream)
                 └──► executed ──► downstream_failures
                                               downstream rate = downstream_failures / executed

``failed`` counts every allowed call that did not succeed: calls the gateway
rejected before dispatch (for example, arguments that don't match the tool's
schema) and calls the tool itself failed. Calls still running are counted as
``in_flight`` and are in no failure numerator or denominator yet, except
``allowed``.

A rate with a zero denominator is reported as ``None`` rather than 0%, so an
empty stage never reads as a perfect one.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Any


def _rate(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


@dataclass
class Funnel:
    attempted: int = 0
    denied: int = 0
    allowed: int = 0
    gateway_failures: int = 0
    executed: int = 0
    downstream_failures: int = 0
    succeeded: int = 0
    in_flight: int = 0

    @property
    def failed(self) -> int:
        return self.gateway_failures + self.downstream_failures

    def add(self, row: dict[str, Any]) -> None:
        n = row["n"]
        self.attempted += n
        if row["decision"] == "denied":
            self.denied += n
            return
        self.allowed += n
        outcome = row["outcome"]
        if outcome is None:
            self.in_flight += n
        elif outcome == "gateway_failure":
            self.gateway_failures += n
        else:
            self.executed += n
            if outcome == "downstream_failure":
                self.downstream_failures += n
            else:
                self.succeeded += n

    def snapshot(self) -> dict[str, Any]:
        # Rates over finished calls only: an in-flight call is neither a
        # success nor a failure yet.
        finished_allowed = self.allowed - self.in_flight
        return {
            "counts": {
                "attempted": self.attempted,
                "denied": self.denied,
                "allowed": self.allowed,
                "in_flight": self.in_flight,
                "failed": self.failed,
                "gateway_failures": self.gateway_failures,
                "executed": self.executed,
                "downstream_failures": self.downstream_failures,
                "succeeded": self.succeeded,
            },
            "rates": {
                "denial_rate": {
                    "value": _rate(self.denied, self.attempted),
                    "numerator": "denied",
                    "denominator": "attempted",
                },
                "failure_rate": {
                    "value": _rate(self.failed, finished_allowed),
                    "numerator": "failed",
                    "denominator": "allowed (finished)",
                },
                "downstream_failure_rate": {
                    "value": _rate(self.downstream_failures, self.executed),
                    "numerator": "downstream_failures",
                    "denominator": "executed",
                },
            },
        }


def summarise(rows: list[dict[str, Any]]) -> dict[str, Any]:
    total = Funnel()
    by_tool: dict[str, Funnel] = {}
    denied_by_reason: Counter[str] = Counter()
    failed_by_reason: Counter[str] = Counter()
    for row in rows:
        total.add(row)
        by_tool.setdefault(row["tool"], Funnel()).add(row)
        if row["decision"] == "denied":
            denied_by_reason[row["reason"] or "unknown"] += row["n"]
        elif row["outcome"] in ("gateway_failure", "downstream_failure"):
            failed_by_reason[row["reason"] or "unknown"] += row["n"]
    return {
        **total.snapshot(),
        "denied_by_reason": dict(denied_by_reason.most_common()),
        "failed_by_reason": dict(failed_by_reason.most_common()),
        "by_tool": {name: f.snapshot() for name, f in sorted(by_tool.items())},
    }


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def prometheus(rows: list[dict[str, Any]], active_grants: int) -> str:
    """Render all-time counts in the Prometheus text exposition format."""
    by_tool: dict[str, Funnel] = {}
    denied: Counter[tuple[str, str]] = Counter()
    for row in rows:
        by_tool.setdefault(row["tool"], Funnel()).add(row)
        if row["decision"] == "denied":
            denied[(row["tool"], row["reason"] or "unknown")] += row["n"]

    lines: list[str] = []

    def family(name: str, kind: str, help_text: str, samples: list[tuple[dict[str, str], int]]) -> None:
        lines.append(f"# HELP {name} {help_text}")
        lines.append(f"# TYPE {name} {kind}")
        for labels, value in samples:
            rendered = ",".join(f'{k}="{_escape(v)}"' for k, v in labels.items())
            lines.append(f"{name}{{{rendered}}} {value}" if rendered else f"{name} {value}")

    tools = sorted(by_tool.items())
    family(
        "aethergate_calls_attempted_total",
        "counter",
        "Tool calls received.",
        [({"tool": t}, f.attempted) for t, f in tools],
    )
    family(
        "aethergate_calls_denied_total",
        "counter",
        "Tool calls denied by policy.",
        [({"tool": t, "reason": r}, n) for (t, r), n in sorted(denied.items())],
    )
    family(
        "aethergate_calls_allowed_total",
        "counter",
        "Tool calls allowed by policy.",
        [({"tool": t}, f.allowed) for t, f in tools],
    )
    family(
        "aethergate_calls_failed_total",
        "counter",
        "Allowed tool calls that failed, by stage.",
        [({"tool": t, "stage": "gateway"}, f.gateway_failures) for t, f in tools]
        + [({"tool": t, "stage": "downstream"}, f.downstream_failures) for t, f in tools],
    )
    family(
        "aethergate_calls_executed_total",
        "counter",
        "Tool calls dispatched to the tool.",
        [({"tool": t}, f.executed) for t, f in tools],
    )
    family(
        "aethergate_calls_succeeded_total",
        "counter",
        "Tool calls that succeeded.",
        [({"tool": t}, f.succeeded) for t, f in tools],
    )
    family(
        "aethergate_calls_in_flight",
        "gauge",
        "Allowed tool calls not finished yet.",
        [({"tool": t}, f.in_flight) for t, f in tools],
    )
    family("aethergate_active_grants", "gauge", "Grants that are neither revoked nor expired.", [({}, active_grants)])
    return "\n".join(lines) + "\n"
