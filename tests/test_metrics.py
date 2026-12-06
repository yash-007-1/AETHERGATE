from aethergate.demo import seed
from aethergate.demo_tools import default_registry
from aethergate.gateway import Gateway
from aethergate.grants import GrantRequest, ToolScope


def make_gateway():
    gw = Gateway(default_registry())
    _, token = gw.issue_grant(GrantRequest(
        agent_id="a", task="t",
        scopes=[ToolScope(tool="calculator.add"), ToolScope(tool="weather.get")],
    ))
    return gw, token


def test_empty_rates_are_none_not_zero():
    gw, _ = make_gateway()
    rates = gw.metrics_snapshot()["rates"]
    assert all(r["value"] is None for r in rates.values())


def test_all_denied_does_not_read_as_zero_failures():
    gw, _ = make_gateway()
    for _ in range(4):
        gw.execute(None, "calculator.add", {"a": 1, "b": 2})
    m = gw.metrics_snapshot()
    assert m["rates"]["denial_rate"]["value"] == 1.0
    # Nothing was allowed or executed, so there is no failure rate to report.
    assert m["rates"]["failure_rate"]["value"] is None
    assert m["rates"]["downstream_failure_rate"]["value"] is None


def test_each_rate_uses_its_own_denominator():
    gw, token = make_gateway()
    gw.execute(token, "calculator.add", {"a": 1, "b": 2})        # succeeded
    gw.execute(token, "calculator.add", {"a": "1", "b": 2})      # allowed, gateway failure
    gw.execute(token, "weather.get", {"city": "Atlantis"})       # executed, downstream failure
    gw.execute(token, "weather.get", {"city": "London"})         # succeeded
    gw.execute(token, "files.read", {"path": "/reports/x"})      # denied
    m = gw.metrics_snapshot()
    assert m["counts"] == {
        "attempted": 5, "denied": 1, "allowed": 4, "failed": 2, "gateway_failures": 1,
        "executed": 3, "downstream_failures": 1, "succeeded": 2,
    }
    assert m["rates"]["denial_rate"]["value"] == 1 / 5
    assert m["rates"]["failure_rate"]["value"] == 2 / 4
    assert m["rates"]["downstream_failure_rate"]["value"] == 1 / 3
    assert m["denied_by_reason"] == {"tool_not_in_scope": 1}
    assert m["by_tool"]["weather.get"]["counts"]["downstream_failures"] == 1


def test_crashing_tool_counts_as_downstream_failure():
    gw, token = make_gateway()
    gw.registry.get("calculator.add").handler = lambda a, b: 1 / 0
    out = gw.execute(token, "calculator.add", {"a": 1, "b": 2})
    assert (out.status, out.stage, out.reason) == ("failed", "downstream", "tool_crashed")
    assert gw.metrics_snapshot()["counts"]["downstream_failures"] == 1


def test_funnel_invariants_hold_for_demo_traffic():
    gw = Gateway(default_registry())
    seed(gw)
    c = gw.metrics_snapshot()["counts"]
    assert c["attempted"] == c["denied"] + c["allowed"]
    assert c["allowed"] == c["gateway_failures"] + c["executed"]
    assert c["executed"] == c["downstream_failures"] + c["succeeded"]
    assert min(c["denied"], c["gateway_failures"], c["downstream_failures"], c["succeeded"]) > 0
