"""Budgets and rate limits must hold when many calls race for the same grant."""

from concurrent.futures import ThreadPoolExecutor

from conftest import issue

from aethergate.grants import DelegationRequest, ToolScope
from aethergate.metrics import summarise

ADD = {"a": 1, "b": 2}


def hammer(gw, token, n, tool="calculator_add", args=ADD):
    with ThreadPoolExecutor(max_workers=16) as pool:
        return list(pool.map(lambda _: gw.execute(token, tool, args).status, range(n)))


def test_grant_budget_is_never_overspent(gateway):
    grant, token = issue(gateway, ToolScope(tool="calculator_add"), max_calls=25)
    statuses = hammer(gateway, token, 120)
    assert statuses.count("succeeded") == 25
    assert statuses.count("denied") == 95
    assert gateway.store.get_grant(grant.id).calls_used == 25


def test_per_tool_budget_under_contention(gateway):
    grant, token = issue(gateway, ToolScope(tool="calculator_add", max_calls=7))
    assert hammer(gateway, token, 60).count("succeeded") == 7
    assert gateway.store.get_grant(grant.id).calls_by_tool == {"calculator_add": 7}


def test_shared_parent_budget_across_children(gateway):
    parent, ptoken = issue(gateway, ToolScope(tool="calculator_add"), max_calls=20, can_delegate=True)
    children = [
        gateway.delegate(
            ptoken, DelegationRequest(agent_id=f"c{i}", task="t", scopes=[ToolScope(tool="calculator_add")])
        )[1]
        for i in range(4)
    ]
    with ThreadPoolExecutor(max_workers=16) as pool:
        statuses = list(pool.map(lambda i: gateway.execute(children[i % 4], "calculator_add", ADD).status, range(100)))
    assert statuses.count("succeeded") == 20
    assert gateway.store.get_grant(parent.id).calls_used == 20


def test_rate_limit_under_contention(gateway):
    _, token = issue(gateway, ToolScope(tool="calculator_add"), rate_limit_per_minute=10)
    # The test clock is frozen, so no tokens refill during the burst.
    assert hammer(gateway, token, 50).count("succeeded") == 10


def test_metrics_add_up_after_contention(gateway):
    _, token = issue(gateway, ToolScope(tool="calculator_add"), max_calls=10)
    hammer(gateway, token, 40)
    c = summarise(gateway.call_counts())["counts"]
    assert c["attempted"] == 40 and c["allowed"] == 10 and c["denied"] == 30 and c["succeeded"] == 10
