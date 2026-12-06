"""Pure policy checks, no storage."""

import pytest

from aethergate import policy
from aethergate.grants import Constraint, Grant, ToolScope

NOW = 1000.0


def grant(gid="g", scopes=None, **kw):
    scopes = scopes or [ToolScope(tool="t")]
    kw.setdefault("expires_at", NOW + 60)
    return Grant(id=gid, agent_id="a", task="x", scopes={s.tool: s for s in scopes}, issued_at=NOW, **kw)


def decide(chain, tool="t", args=None, now=NOW):
    return policy.evaluate(chain, tool, args or {}, now)


def test_allows_in_scope_call():
    assert decide([grant()]).allowed


@pytest.mark.parametrize(
    "kw, reason",
    [
        ({"revoked_at": NOW - 1}, "revoked"),
        ({"expires_at": NOW}, "expired"),
        ({"max_calls": 2, "calls_used": 2}, "budget_exhausted"),
    ],
)
def test_denials(kw, reason):
    assert decide([grant(**kw)]).reason == reason


def test_tool_not_in_scope():
    assert decide([grant()], tool="other").reason == "tool_not_in_scope"


def test_per_tool_budget():
    g = grant(scopes=[ToolScope(tool="t", max_calls=1)], calls_by_tool={"t": 1})
    assert decide([g]).reason == "budget_exhausted"


def test_missing_constrained_argument():
    g = grant(scopes=[ToolScope(tool="t", constraints={"x": Constraint(max=1)})])
    assert decide([g], args={}).reason == "constraint_violation"
    assert decide([g], args={"x": 1}).allowed


def test_parent_limits_apply_to_child():
    parent = grant("p", scopes=[ToolScope(tool="t", constraints={"x": Constraint(max=10)})])
    child = grant("c", scopes=[ToolScope(tool="t", constraints={"x": Constraint(min=5)})], parent_id="p")
    assert decide([child, parent], args={"x": 7}).allowed
    assert decide([child, parent], args={"x": 11}).reason == "constraint_violation"
    assert decide([child, parent], args={"x": 4}).reason == "constraint_violation"


def test_parent_lifecycle_is_reported_first():
    parent = grant("p", revoked_at=NOW - 1)
    child = grant("c", scopes=[ToolScope(tool="other")], parent_id="p")
    d = decide([child, parent])
    assert d.reason == "revoked" and "parent grant p" in d.detail


def test_parent_budget_caps_child():
    parent = grant("p", max_calls=1, calls_used=1)
    child = grant("c", parent_id="p")
    assert decide([child, parent]).reason == "budget_exhausted"


def test_spend_updates_whole_chain():
    parent, child = grant("p"), grant("c", parent_id="p")
    policy.spend([child, parent], "t", NOW)
    assert (child.calls_used, parent.calls_used) == (1, 1)
    assert parent.calls_by_tool == {"t": 1}


def test_rate_limit_bucket():
    g = grant(rate_limit_per_minute=2)
    for _ in range(2):
        assert decide([g]).allowed
        policy.spend([g], "t", NOW)
    d = decide([g])
    assert d.reason == "rate_limited"
    assert d.retry_after == pytest.approx(30.0)
    # Half a minute refills one token.
    assert decide([g], now=NOW + 30).allowed
    # The bucket never holds more than its capacity.
    assert policy.refill(g, NOW + 10_000) == 2


def test_clock_going_backwards_does_not_add_tokens():
    g = grant(rate_limit_per_minute=1, bucket_tokens=0.0, bucket_updated_at=NOW)
    assert policy.refill(g, NOW - 100) == 0.0
