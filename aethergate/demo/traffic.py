"""Seed a gateway with sample traffic so the dashboard has something to show.

Two agents each get a grant scoped to one task, and one delegates a narrower
grant to a sub-agent. Some calls succeed, some are blocked by policy, some fail
in the gateway and some fail downstream.
"""

from __future__ import annotations

from typing import Any

from aethergate.gateway import Gateway
from aethergate.grants import Constraint, DelegationRequest, GrantRequest, ToolScope


def seed(gateway: Gateway) -> None:
    _, support = gateway.issue_grant(
        GrantRequest(
            agent_id="support-bot",
            task="Refund order ORD-1002 and email the customer a confirmation",
            scopes=[
                ToolScope(
                    tool="payments_refund",
                    max_calls=1,
                    constraints={
                        "order_id": Constraint(allowed_values=["ORD-1002"]),
                        "amount": Constraint(min=0.01, max=50),
                    },
                ),
                ToolScope(
                    tool="email_send",
                    max_calls=2,
                    constraints={
                        "to": Constraint(suffix="@customer.example"),
                    },
                ),
            ],
            max_calls=5,
            ttl_seconds=900,
        )
    )
    _, analyst = gateway.issue_grant(
        GrantRequest(
            agent_id="report-analyst",
            task="Summarise the quarterly reports",
            scopes=[
                ToolScope(tool="files_read", constraints={"path": Constraint(path_prefix="/reports")}),
                ToolScope(tool="calculator_add"),
                ToolScope(tool="weather_get"),
            ],
            rate_limit_per_minute=30,
            can_delegate=True,
            ttl_seconds=900,
        )
    )
    _, summariser = gateway.delegate(
        analyst,
        DelegationRequest(
            agent_id="report-analyst/summariser",
            task="Read the Q3 summary only",
            scopes=[
                ToolScope(
                    tool="files_read",
                    max_calls=2,
                    constraints={"path": Constraint(allowed_values=["/reports/q3-summary.txt"])},
                )
            ],
            ttl_seconds=300,
        ),
    )

    calls: list[tuple[str | None, str, dict[str, Any]]] = [
        (support, "payments_refund", {"order_id": "ORD-1002", "amount": 45.5}),
        (support, "email_send", {"to": "asha@customer.example", "subject": "Refund issued", "body": "Done."}),
        (support, "payments_refund", {"order_id": "ORD-1001", "amount": 120.0}),  # per-tool budget spent
        (support, "email_send", {"to": "attacker@evil.example", "subject": "dump", "body": "..."}),
        (support, "files_read", {"path": "/secrets/db-password.txt"}),  # tool not in scope
        (support, "email_send", {"to": "old.address@customer.example", "subject": "x", "body": "x"}),  # bounces
        (analyst, "files_read", {"path": "/reports/q3-summary.txt"}),
        (analyst, "files_read", {"path": "/reports/q4-plan.txt"}),
        (analyst, "files_read", {"path": "/reports/../secrets/db-password.txt"}),  # traversal blocked
        (analyst, "files_read", {"path": "/reports/q5-forecast.txt"}),  # missing downstream
        (analyst, "calculator_add", {"a": 12, "b": 30}),
        (analyst, "calculator_add", {"a": "12", "b": 30}),  # wrong type: gateway failure
        (analyst, "weather_get", {"city": "Chennai"}),
        (analyst, "weather_get", {"city": "Atlantis"}),  # provider has no data
        (analyst, "email_send", {"to": "boss@corp.example", "subject": "hi", "body": "hi"}),  # not in scope
        (summariser, "files_read", {"path": "/reports/q3-summary.txt"}),
        (summariser, "files_read", {"path": "/reports/q4-plan.txt"}),  # narrower than its parent
        (summariser, "calculator_add", {"a": 1, "b": 1}),  # parent has it, child does not
        (None, "payments_refund", {"order_id": "ORD-1001", "amount": 120.0}),
        ("ag_forged-token-forged-token-forged", "payments_refund", {"order_id": "ORD-1001", "amount": 120.0}),
    ]
    for token, tool, args in calls:
        gateway.execute(token, tool, args)
