"""Gateway behaviour on real storage (SQLite, and PostgreSQL when configured)."""

import pytest
from conftest import issue

from aethergate.config import Settings
from aethergate.gateway import DelegationDenied, Gateway, GrantRequestError
from aethergate.grants import Constraint, DelegationRequest, ToolScope
from aethergate.metrics import summarise
from aethergate.store import AuditFilter, Store, StoreError
from aethergate.tools import build_catalog

ADD = {"a": 1, "b": 2}


def counts(gw):
    return summarise(gw.call_counts())["counts"]


def test_success_and_audit(gateway):
    grant, token = issue(gateway, ToolScope(tool="calculator_add"))
    out = gateway.execute(token, "calculator_add", ADD)
    assert (out.status, out.result, out.grant_id) == ("succeeded", {"result": 3}, grant.id)
    [row] = gateway.store.audit(AuditFilter())
    assert row["decision"] == "allowed" and row["outcome"] == "succeeded" and row["executed"]
    assert row["args"] is None and len(row["args_digest"]) == 64  # default audit mode is "hash"


@pytest.mark.parametrize(
    "token, reason",
    [
        (None, "missing_token"),
        ("", "missing_token"),
        ("ag_" + "x" * 43, "invalid_token"),
        ("not-a-token", "invalid_token"),
    ],
)
def test_bad_tokens(gateway, token, reason):
    issue(gateway, ToolScope(tool="calculator_add"))
    assert gateway.execute(token, "calculator_add", ADD).reason == reason


def test_scope_expiry_revocation(gateway, clock):
    _grant, token = issue(gateway, ToolScope(tool="calculator_add"), ttl_seconds=60)
    assert gateway.execute(token, "files_read", {"path": "/x"}).reason == "tool_not_in_scope"
    assert gateway.execute(token, "shell_exec", {}).reason == "tool_not_in_scope"
    clock.advance(59)
    assert gateway.execute(token, "calculator_add", ADD).status == "succeeded"
    clock.advance(1)
    assert gateway.execute(token, "calculator_add", ADD).reason == "expired"

    grant2, token2 = issue(gateway, ToolScope(tool="calculator_add"))
    assert gateway.revoke(grant2.id) == [grant2.id]
    assert gateway.execute(token2, "calculator_add", ADD).reason == "revoked"
    assert gateway.revoke("grt_missing") is None


def test_budgets_persist_and_denials_are_free(gateway):
    grant, token = issue(
        gateway, ToolScope(tool="calculator_add", max_calls=2), ToolScope(tool="weather_get"), max_calls=3
    )
    gateway.execute(token, "files_read", {"path": "/x"})  # denied: does not spend
    assert gateway.execute(token, "calculator_add", ADD).status == "succeeded"
    assert gateway.execute(token, "calculator_add", {"a": "bad", "b": 1}).reason == "invalid_arguments"
    assert gateway.execute(token, "calculator_add", ADD).reason == "budget_exhausted"
    assert gateway.execute(token, "weather_get", {"city": "London"}).status == "succeeded"
    assert gateway.execute(token, "weather_get", {"city": "London"}).reason == "budget_exhausted"
    stored = gateway.store.get_grant(grant.id)
    assert stored.calls_used == 3
    assert stored.calls_by_tool == {"calculator_add": 2, "weather_get": 1}


def test_rate_limit(gateway, clock):
    _, token = issue(gateway, ToolScope(tool="calculator_add"), rate_limit_per_minute=2)
    assert gateway.execute(token, "calculator_add", ADD).status == "succeeded"
    assert gateway.execute(token, "calculator_add", ADD).status == "succeeded"
    out = gateway.execute(token, "calculator_add", ADD)
    assert out.reason == "rate_limited" and out.retry_after == pytest.approx(30)
    clock.advance(30)
    assert gateway.execute(token, "calculator_add", ADD).status == "succeeded"


def test_constraints(gateway):
    _, token = issue(
        gateway,
        ToolScope(
            tool="payments_refund",
            constraints={
                "order_id": Constraint(allowed_values=["ORD-1002"]),
                "amount": Constraint(max=50),
            },
        ),
    )
    assert gateway.execute(token, "payments_refund", {"order_id": "ORD-1002", "amount": 10}).status == "succeeded"
    for args in (
        {"order_id": "ORD-1001", "amount": 10},
        {"order_id": "ORD-1002", "amount": 51},
        {"order_id": "ORD-1002"},
    ):
        assert gateway.execute(token, "payments_refund", args).reason == "constraint_violation"


def test_downstream_failures(gateway):
    _, token = issue(gateway, ToolScope(tool="weather_get"), ToolScope(tool="payments_refund"))
    out = gateway.execute(token, "weather_get", {"city": "Atlantis"})
    assert (out.status, out.stage, out.reason) == ("failed", "downstream", "no_data")
    out = gateway.execute(token, "payments_refund", {"order_id": "ORD-1003", "amount": 100})
    assert out.reason == "over_refund"
    assert counts(gateway)["downstream_failures"] == 2


def test_issue_validation(gateway):
    with pytest.raises(GrantRequestError) as exc:
        issue(
            gateway,
            ToolScope(tool="shell_exec"),
            ToolScope(tool="files_read", constraints={"nope": Constraint(max=1)}),
            ToolScope(tool="files_read"),
            ttl_seconds=10**6,
        )
    assert exc.value.problems == [
        "unknown tool 'shell_exec'",
        "tool 'files_read' has no argument 'nope'",
        "tool 'files_read' is listed more than once",
        "ttl_seconds may not exceed 3600",
    ]


def test_tokens_are_not_stored(gateway, db_url):
    _grant, token = issue(gateway, ToolScope(tool="calculator_add"))
    with gateway.store.engine.connect() as conn:
        dump = str([tuple(r) for r in conn.exec_driver_sql("SELECT * FROM grants")])
    assert token not in dump and token[3:] not in dump


# -- delegation ---------------------------------------------------------------------


def delegate(gw, token, *scopes, **kw):
    kw.setdefault("agent_id", "sub-agent")
    kw.setdefault("task", "subtask")
    return gw.delegate(token, DelegationRequest(scopes=list(scopes), **kw))


def test_delegation_narrows(gateway):
    parent, ptoken = issue(
        gateway,
        ToolScope(tool="files_read", constraints={"path": Constraint(path_prefix="/reports")}),
        ToolScope(tool="calculator_add"),
        can_delegate=True,
    )
    child, ctoken = delegate(
        gateway,
        ptoken,
        ToolScope(
            tool="files_read",
            constraints={"path": Constraint(allowed_values=["/reports/q3-summary.txt", "/secrets/db-password.txt"])},
        ),
    )
    assert (child.parent_id, child.depth) == (parent.id, 1)
    assert gateway.execute(ctoken, "files_read", {"path": "/reports/q3-summary.txt"}).status == "succeeded"
    # Allowed by the child's own list, but the parent's path_prefix still applies.
    assert gateway.execute(ctoken, "files_read", {"path": "/secrets/db-password.txt"}).reason == "constraint_violation"
    # The parent has calculator_add; the child does not.
    assert gateway.execute(ctoken, "calculator_add", ADD).reason == "tool_not_in_scope"
    assert gateway.store.get_grant(parent.id).calls_used == 1  # the child's call spent the parent's budget


def test_child_cannot_widen(gateway, clock):
    _, ptoken = issue(gateway, ToolScope(tool="calculator_add"), ttl_seconds=100, can_delegate=True)
    with pytest.raises(DelegationDenied) as exc:
        delegate(gateway, ptoken, ToolScope(tool="files_read"))
    assert exc.value.reason == "tool_not_in_scope"
    child, _ = delegate(gateway, ptoken, ToolScope(tool="calculator_add"), ttl_seconds=3600)
    assert child.expires_at == clock() + 100  # clipped to the parent's expiry


def test_delegation_requires_permission_and_depth(gateway, settings):
    _, no_delegate = issue(gateway, ToolScope(tool="calculator_add"))
    with pytest.raises(DelegationDenied) as exc:
        delegate(gateway, no_delegate, ToolScope(tool="calculator_add"))
    assert exc.value.reason == "delegation_not_allowed"

    _, token = issue(gateway, ToolScope(tool="calculator_add"), can_delegate=True)
    for _ in range(settings.max_delegation_depth):
        _, token = delegate(gateway, token, ToolScope(tool="calculator_add"), can_delegate=True)
    with pytest.raises(DelegationDenied) as exc:
        delegate(gateway, token, ToolScope(tool="calculator_add"))
    assert exc.value.reason == "delegation_too_deep"
    assert gateway.execute(token, "calculator_add", ADD).status == "succeeded"

    with pytest.raises(DelegationDenied) as exc:
        delegate(gateway, "ag_" + "y" * 43, ToolScope(tool="calculator_add"))
    assert exc.value.reason == "invalid_token"


def test_parent_budget_shared_by_children(gateway):
    _, ptoken = issue(gateway, ToolScope(tool="calculator_add"), max_calls=2, can_delegate=True)
    _, c1 = delegate(gateway, ptoken, ToolScope(tool="calculator_add"))
    _, c2 = delegate(gateway, ptoken, ToolScope(tool="calculator_add"))
    assert gateway.execute(c1, "calculator_add", ADD).status == "succeeded"
    assert gateway.execute(c2, "calculator_add", ADD).status == "succeeded"
    assert gateway.execute(c1, "calculator_add", ADD).reason == "budget_exhausted"
    assert gateway.execute(ptoken, "calculator_add", ADD).reason == "budget_exhausted"


def test_revoking_parent_cascades(gateway, clock):
    parent, ptoken = issue(gateway, ToolScope(tool="calculator_add"), can_delegate=True)
    child, ctoken = delegate(gateway, ptoken, ToolScope(tool="calculator_add"), can_delegate=True)
    grandchild, gtoken = delegate(gateway, ctoken, ToolScope(tool="calculator_add"))
    assert set(gateway.revoke(parent.id)) == {parent.id, child.id, grandchild.id}
    assert gateway.execute(gtoken, "calculator_add", ADD).reason == "revoked"
    with pytest.raises(DelegationDenied):
        delegate(gateway, ctoken, ToolScope(tool="calculator_add"))


def test_expired_parent_blocks_child(gateway, clock):
    _, ptoken = issue(gateway, ToolScope(tool="calculator_add"), ttl_seconds=10, can_delegate=True)
    _, ctoken = delegate(gateway, ptoken, ToolScope(tool="calculator_add"))
    clock.advance(10)
    assert gateway.execute(ctoken, "calculator_add", ADD).reason == "expired"


# -- configuration-dependent behaviour ---------------------------------------------------


def make_gateway(store, clock, **settings):
    catalog = build_catalog(
        {
            "tools": [
                {
                    "name": "echo",
                    "description": "d",
                    "python": {"callable": "helpers_tools:echo"},
                    "input_schema": {"type": "object"},
                },
                {
                    "name": "big",
                    "description": "d",
                    "python": {"callable": "helpers_tools:big"},
                    "input_schema": {"type": "object"},
                },
                {
                    "name": "not_json",
                    "description": "d",
                    "python": {"callable": "helpers_tools:not_json"},
                    "input_schema": {"type": "object"},
                },
                {
                    "name": "slow",
                    "description": "d",
                    "python": {"callable": "helpers_tools:slow"},
                    "input_schema": {"type": "object"},
                    "timeout_seconds": 0.05,
                },
            ]
        }
    )
    return Gateway(catalog, store, Settings(**settings), clock=clock)


@pytest.mark.parametrize("mode, digest, args", [("none", False, False), ("hash", True, False), ("full", True, True)])
def test_audit_args_modes(store, clock, mode, digest, args):
    gw = make_gateway(store, clock, audit_args=mode)
    _, token = issue(gw, ToolScope(tool="echo"))
    gw.execute(token, "echo", {"secret": "s3cret"})
    [row] = gw.store.audit(AuditFilter())
    assert (row["args_digest"] is not None) is digest
    assert (row["args"] == {"secret": "s3cret"}) is args


def test_result_limits_and_timeouts(store, clock):
    gw = make_gateway(store, clock, max_result_bytes=1024)
    _, token = issue(gw, ToolScope(tool="big"), ToolScope(tool="not_json"), ToolScope(tool="slow"))
    assert gw.execute(token, "big", {"size": 10}).status == "succeeded"
    assert gw.execute(token, "big", {"size": 5000}).reason == "result_too_large"
    assert gw.execute(token, "not_json", {}).reason == "invalid_result"
    out = gw.execute(token, "slow", {"seconds": 1})
    assert (out.stage, out.reason) == ("downstream", "timeout")
    c = counts(gw)
    assert (c["executed"], c["downstream_failures"]) == (4, 3)
    gw.catalog.close()


def test_tool_removed_from_catalog(gateway, store, clock):
    _, token = issue(gateway, ToolScope(tool="calculator_add"))
    gw2 = make_gateway(store, clock)
    out = gw2.execute(token, "calculator_add", ADD)
    assert (out.status, out.stage, out.reason) == ("failed", "gateway", "tool_unavailable")
    gw2.catalog.close()


def test_schema_version_checks(db_url):
    store = Store.from_url(db_url)
    with pytest.raises(StoreError, match="init-db"):
        store.check_schema()
    store.init_schema()
    store.init_schema()  # idempotent
    store.check_schema()
    store.close()


def test_in_memory_sqlite_rejected():
    with pytest.raises(StoreError, match="in-memory"):
        Store.from_url("sqlite://")


def test_prune_audit(gateway, clock):
    _, token = issue(gateway, ToolScope(tool="calculator_add"))
    gateway.execute(token, "calculator_add", ADD)
    clock.advance(100)
    gateway.execute(token, "calculator_add", ADD)
    assert gateway.store.prune_audit(clock() - 50) == 1
    assert len(gateway.store.audit(AuditFilter())) == 1


def test_delegation_count_is_limited(store, clock):
    gw = make_gateway(store, clock, max_delegations_per_grant=2)
    _, ptoken = issue(gw, ToolScope(tool="echo"), can_delegate=True)
    delegate(gw, ptoken, ToolScope(tool="echo"))
    delegate(gw, ptoken, ToolScope(tool="echo"))
    with pytest.raises(DelegationDenied) as exc:
        delegate(gw, ptoken, ToolScope(tool="echo"))
    assert exc.value.reason == "delegation_limit"
    gw.catalog.close()


def test_python_tool_crash_does_not_leak_message(store, clock):
    gw = Gateway(
        build_catalog(
            {
                "tools": [
                    {
                        "name": "crash",
                        "description": "d",
                        "python": {"callable": "helpers_tools:crash"},
                        "input_schema": {"type": "object"},
                    }
                ]
            }
        ),
        store,
        Settings(),
        clock=clock,
    )
    _, token = issue(gw, ToolScope(tool="crash"))
    out = gw.execute(token, "crash", {})
    assert out.reason == "tool_crashed" and "boom" not in out.detail
    gw.catalog.close()
