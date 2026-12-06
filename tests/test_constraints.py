import pytest
from pydantic import ValidationError

from aethergate.grants import Constraint, GrantRequest, ToolScope, looks_like_token, new_token


@pytest.mark.parametrize(
    "constraint, value, ok",
    [
        (Constraint(allowed_values=["ORD-1002"]), "ORD-1002", True),
        (Constraint(allowed_values=["ORD-1002"]), "ORD-1001", False),
        (Constraint(allowed_values=[1]), 1.0, True),
        (Constraint(allowed_values=[1]), True, False),
        (Constraint(allowed_values=[1]), "1", False),
        (Constraint(allowed_values=[True]), 1, False),
        (Constraint(allowed_values=["a"]), ["a"], False),
        (Constraint(min=0.01, max=50), 50, True),
        (Constraint(min=0.01, max=50), 50.01, False),
        (Constraint(min=0.01, max=50), 0, False),
        (Constraint(max=50), True, False),
        (Constraint(max=50), "10", False),
        (Constraint(max=50), float("nan"), False),
        (Constraint(max=50), float("-inf"), True),
        (Constraint(min=0), float("-inf"), False),
        (Constraint(prefix="SKU-"), "SKU-1", True),
        (Constraint(prefix="SKU-"), "sku-1", False),
        (Constraint(suffix="@customer.example"), "a@customer.example", True),
        (Constraint(suffix="@customer.example"), "a@evil.example", False),
        (Constraint(suffix="@customer.example"), 5, False),
        (Constraint(max_length=3), "abc", True),
        (Constraint(max_length=3), "abcd", False),
        (Constraint(path_prefix="/reports"), "/reports/q3.txt", True),
        (Constraint(path_prefix="/reports/"), "/reports/q3.txt", True),
        (Constraint(path_prefix="/reports"), "/reports", True),
        (Constraint(path_prefix="/reports"), "/reports/../secrets/key", False),
        (Constraint(path_prefix="/reports"), "/reports/./q3.txt", False),
        (Constraint(path_prefix="/reports"), "/reports-old/q3.txt", False),
        (Constraint(path_prefix="/reports"), "/reports//q3.txt", False),
        (Constraint(path_prefix="/reports"), "//reports/q3.txt", False),
        (Constraint(path_prefix="/reports"), "reports/q3.txt", False),
        (Constraint(path_prefix="/reports"), "/reports/q3.txt/", False),
        (Constraint(path_prefix="/reports"), "/reports/q3\x00.txt", False),
        (Constraint(path_prefix="/"), "/anything", True),
    ],
)
def test_constraint(constraint, value, ok):
    assert (constraint.violation(value) is None) is ok


def test_all_limits_must_hold():
    c = Constraint(prefix="a", suffix="z", max_length=4)
    assert c.violation("abz") is None
    assert c.violation("abcdz") is not None


@pytest.mark.parametrize("kwargs", [{}, {"min": 5, "max": 1}, {"path_prefix": "relative"}, {"unknown": 1}])
def test_invalid_constraints(kwargs):
    with pytest.raises(ValidationError):
        Constraint(**kwargs)


@pytest.mark.parametrize(
    "field, value",
    [
        ("scopes", []),
        ("agent_id", ""),
        ("agent_id", "has space"),
        ("ttl_seconds", 0),
        ("max_calls", 0),
        ("rate_limit_per_minute", 0),
    ],
)
def test_grant_request_limits(field, value):
    body = {"agent_id": "a", "task": "t", "scopes": [ToolScope(tool="calculator_add")], field: value}
    with pytest.raises(ValidationError):
        GrantRequest(**body)


def test_tool_names_are_validated():
    with pytest.raises(ValidationError):
        ToolScope(tool="../etc")


def test_tokens():
    token = new_token()
    assert looks_like_token(token)
    assert not looks_like_token("ag_short")
    assert not looks_like_token("Bearer " + token)
    assert new_token() != token
