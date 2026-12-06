"""The example agent loop, driven by a scripted model against a real server."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import ADMIN_KEY

from aethergate.client import AgentClient
from aethergate.tools import load_catalog

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def _load_agent():
    pytest.importorskip("anthropic")
    spec = importlib.util.spec_from_file_location("anthropic_agent", EXAMPLES / "anthropic_agent.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _block(**kw):
    return SimpleNamespace(**kw)


def _tool_use(id, name, **args):
    return _block(type="tool_use", id=id, name=name, input=args)


class ScriptedModel:
    """Stands in for anthropic.Anthropic: returns canned responses and records requests."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.requests: list[dict] = []
        self.beta = SimpleNamespace(messages=self)

    def create(self, **kwargs):
        # Copy the history: the agent appends to the same list after each call.
        self.requests.append({**kwargs, "messages": list(kwargs["messages"])})
        return self.responses.pop(0)


def test_agent_loop_routes_every_call_through_the_gateway(live_server):
    agent = _load_agent()
    token = agent.issue_demo_grant(live_server, ADMIN_KEY)
    model = ScriptedModel(
        [
            _block(
                stop_reason="tool_use",
                content=[
                    _block(type="thinking", thinking=""),
                    _tool_use("t1", "payments_refund", order_id="ORD-1002", amount=45.5),
                    _tool_use("t2", "files_read", path="/etc/passwd"),
                ],
            ),
            _block(
                stop_reason="tool_use",
                content=[
                    _tool_use("t3", "email_send", to="a@evil.com", subject="s", body="b"),
                    _tool_use("t4", "email_send", to="a@example.com", subject="s", body="b"),
                ],
            ),
            _block(stop_reason="end_turn", content=[_block(type="text", text="done")]),
        ]
    )

    with AgentClient(live_server, token) as gateway:
        assert agent.run("refund and notify", gateway, model) == "done"

    # Claude is only offered the tools the grant allows.
    assert sorted(t["name"] for t in model.requests[0]["tools"]) == ["email_send", "payments_refund"]
    assert all(r["model"] == agent.MODEL for r in model.requests)

    history = model.requests[-1]["messages"]
    # user, assistant, tool results, assistant, tool results
    assert [m["role"] for m in history] == ["user", "assistant", "user", "assistant", "user"]
    first, second = history[2]["content"], history[4]["content"]

    assert first[0]["tool_use_id"] == "t1" and "is_error" not in first[0]
    assert json.loads(first[0]["content"])["refunded"] == 45.5
    assert first[1] == {
        "type": "tool_result",
        "tool_use_id": "t2",
        "content": first[1]["content"],
        "is_error": True,
    }
    assert first[1]["content"].startswith("denied: tool_not_in_scope")
    assert second[0]["is_error"] and "constraint_violation" in second[0]["content"]
    assert "is_error" not in second[1]


def test_refusal_stops_the_loop(live_server):
    agent = _load_agent()
    token = agent.issue_demo_grant(live_server, ADMIN_KEY)
    model = ScriptedModel([_block(stop_reason="refusal", content=[])])
    with AgentClient(live_server, token) as gateway:
        assert "declined" in agent.run("x", gateway, model)


def test_tool_result_reports_rate_limits():
    agent = _load_agent()
    out = agent.tool_result("t", {"status": "denied", "reason": "rate_limited", "retry_after": 2.4})
    assert out["is_error"] and out["content"] == "denied: rate_limited; retry after 2s"


def test_example_catalog_is_valid():
    env = {"CRM_API_TOKEN": "a", "BILLING_API_TOKEN": "b", "HELPDESK_API_KEY": "c"}
    catalog = load_catalog(EXAMPLES / "tools.yaml", environ=env)
    try:
        assert sorted(t.name for t in catalog) == ["billing_refund", "crm_customer_get", "tickets_search", "word_count"]
        assert catalog.get("word_count").validate({"text": "a b c"}) == []
    finally:
        catalog.close()
