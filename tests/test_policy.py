import pytest
from pydantic import ValidationError

from aethergate.demo_tools import default_registry
from aethergate.gateway import Gateway, GrantRequestError
from aethergate.grants import Constraint, GrantRequest, ToolScope


class Clock:
    def __init__(self, now: float = 1_000.0):
        self.now = now

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def gw(clock):
    return Gateway(default_registry(), clock=clock)


def issue(gw, *scopes, **kw):
    return gw.issue_grant(GrantRequest(agent_id="agent-1", task="test", scopes=list(scopes), **kw))


def test_in_scope_call_succeeds(gw):
    _, token = issue(gw, ToolScope(tool="calculator.add"))
    out = gw.execute(token, "calculator.add", {"a": 1, "b": 2})
    assert (out.status, out.result) == ("succeeded", {"result": 3})


@pytest.mark.parametrize("token, reason", [(None, "missing_token"), ("ag_nope", "invalid_token")])
def test_bad_credentials_are_denied(gw, token, reason):
    issue(gw, ToolScope(tool="calculator.add"))
    out = gw.execute(token, "calculator.add", {"a": 1, "b": 2})
    assert (out.status, out.reason) == ("denied", reason)


def test_tool_outside_grant_is_denied(gw):
    _, token = issue(gw, ToolScope(tool="calculator.add"))
    out = gw.execute(token, "files.read", {"path": "/reports/q3-summary.txt"})
    assert (out.status, out.reason) == ("denied", "tool_not_in_scope")


def test_unregistered_tool_is_denied_not_failed(gw):
    _, token = issue(gw, ToolScope(tool="calculator.add"))
    out = gw.execute(token, "shell.exec", {"cmd": "rm -rf /"})
    assert (out.status, out.reason) == ("denied", "tool_not_in_scope")


def test_expired_grant_is_denied(gw, clock):
    _, token = issue(gw, ToolScope(tool="calculator.add"), ttl_seconds=60)
    clock.now += 60
    assert gw.execute(token, "calculator.add", {"a": 1, "b": 2}).reason == "expired"


def test_revoked_grant_is_denied(gw):
    grant, token = issue(gw, ToolScope(tool="calculator.add"))
    gw.revoke_grant(grant.id)
    assert gw.execute(token, "calculator.add", {"a": 1, "b": 2}).reason == "revoked"


def test_grant_and_tool_budgets(gw):
    _, token = issue(gw, ToolScope(tool="calculator.add", max_calls=2), ToolScope(tool="weather.get"), max_calls=3)
    args = {"a": 1, "b": 1}
    assert gw.execute(token, "calculator.add", args).status == "succeeded"
    assert gw.execute(token, "calculator.add", args).status == "succeeded"
    assert gw.execute(token, "calculator.add", args).reason == "budget_exhausted"
    assert gw.execute(token, "weather.get", {"city": "London"}).status == "succeeded"
    assert gw.execute(token, "weather.get", {"city": "London"}).reason == "budget_exhausted"


def test_denied_calls_do_not_spend_budget(gw):
    grant, token = issue(gw, ToolScope(tool="calculator.add"), max_calls=1)
    gw.execute(token, "files.read", {"path": "/x"})
    assert grant.calls_used == 0
    assert gw.execute(token, "calculator.add", {"a": 1, "b": 1}).status == "succeeded"


@pytest.mark.parametrize("constraint, value, ok", [
    (Constraint(allowed_values=["ORD-1002"]), "ORD-1002", True),
    (Constraint(allowed_values=["ORD-1002"]), "ORD-1001", False),
    (Constraint(min=0.01, max=50), 50, True),
    (Constraint(min=0.01, max=50), 50.01, False),
    (Constraint(min=0.01, max=50), 0, False),
    (Constraint(max=50), True, False),
    (Constraint(max=50), "10", False),
    (Constraint(suffix="@customer.example"), "a@customer.example", True),
    (Constraint(suffix="@customer.example"), "a@evil.example", False),
    (Constraint(max_length=3), "abcd", False),
    (Constraint(path_prefix="/reports"), "/reports/q3.txt", True),
    (Constraint(path_prefix="/reports"), "/reports", True),
    (Constraint(path_prefix="/reports"), "/reports/../secrets/key", False),
    (Constraint(path_prefix="/reports"), "/reports-old/q3.txt", False),
    (Constraint(path_prefix="/reports"), "/reports//q3.txt", False),
    (Constraint(path_prefix="/reports"), "reports/q3.txt", False),
])
def test_constraints(constraint, value, ok):
    assert (constraint.violation(value) is None) is ok


def test_constrained_argument_must_be_present(gw):
    _, token = issue(gw, ToolScope(tool="payments.refund", constraints={"amount": Constraint(max=10)}))
    out = gw.execute(token, "payments.refund", {"order_id": "ORD-1003"})
    assert (out.status, out.reason) == ("denied", "constraint_violation")


def test_constraint_violation_is_denied(gw):
    _, token = issue(gw, ToolScope(tool="payments.refund", constraints={"amount": Constraint(max=10)}))
    out = gw.execute(token, "payments.refund", {"order_id": "ORD-1001", "amount": 100})
    assert (out.status, out.reason) == ("denied", "constraint_violation")


def test_grant_request_is_checked_against_registry(gw):
    with pytest.raises(GrantRequestError) as exc:
        issue(gw, ToolScope(tool="shell.exec"), ToolScope(tool="files.read", constraints={"nope": Constraint(max=1)}))
    assert exc.value.problems == ["unknown tool 'shell.exec'", "tool 'files.read' has no argument 'nope'"]


def test_grant_request_limits():
    with pytest.raises(ValidationError):
        GrantRequest(agent_id="a", task="t", scopes=[])
    with pytest.raises(ValidationError):
        GrantRequest(agent_id="a", task="t", scopes=[ToolScope(tool="calculator.add")], ttl_seconds=86_400)
    with pytest.raises(ValidationError):
        Constraint()


def test_tokens_are_not_stored(gw):
    grant, token = issue(gw, ToolScope(tool="calculator.add"))
    assert token not in str(grant.__dict__)
