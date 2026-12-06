import pytest
from conftest import ADMIN, ADMIN_KEY
from fastapi.testclient import TestClient

from aethergate.app import create_app
from aethergate.client import AdminClient, AgentClient, CallDenied, CallFailed, GatewayHTTPError
from aethergate.demo.traffic import seed

REFUND_GRANT = {
    "agent_id": "support-bot",
    "task": "refund one order",
    "scopes": [
        {
            "tool": "payments_refund",
            "max_calls": 3,
            "constraints": {
                "order_id": {"allowed_values": ["ORD-1002"]},
                "amount": {"max": 50},
            },
        }
    ],
}


def grant(client, body=None, **overrides):
    return client.post("/v1/grants", json={**(body or REFUND_GRANT), **overrides}, headers=ADMIN)


def run(client, token, tool, args):
    return client.post("/v1/execute", json={"tool": tool, "args": args}, headers={"Authorization": f"Bearer {token}"})


# -- admin auth ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "method, path",
    [
        ("post", "/v1/grants"),
        ("get", "/v1/grants"),
        ("get", "/v1/grants/x"),
        ("delete", "/v1/grants/x"),
        ("get", "/v1/tools"),
        ("get", "/v1/audit"),
        ("get", "/v1/metrics"),
        ("get", "/v1/metrics/prometheus"),
    ],
)
@pytest.mark.parametrize(
    "headers", [{}, {"X-Admin-Key": "wrong"}, {"Authorization": "Bearer wrong"}, {"Authorization": ADMIN_KEY}]
)
def test_admin_endpoints_require_key(client, method, path, headers):
    assert getattr(client, method)(path, headers=headers).status_code == 401


def test_admin_key_as_bearer(client):
    assert client.get("/v1/tools", headers={"Authorization": f"Bearer {ADMIN_KEY}"}).status_code == 200


def test_grant_token_is_not_an_admin_key(client):
    token = grant(client).json()["token"]
    assert client.get("/v1/grants", headers={"Authorization": f"Bearer {token}"}).status_code == 401


# -- grants ------------------------------------------------------------------------------


def test_issue_and_fetch_grant(client):
    res = grant(client, metadata={"ticket": "SUP-1"})
    assert res.status_code == 201
    body = res.json()
    assert body["token"].startswith("ag_") and body["active"]
    fetched = client.get(f"/v1/grants/{body['grant_id']}", headers=ADMIN).json()
    assert "token" not in fetched and fetched["metadata"] == {"ticket": "SUP-1"}
    assert client.get("/v1/grants/grt_missing", headers=ADMIN).status_code == 404


def test_grant_validation(client):
    res = grant(client, scopes=[{"tool": "shell_exec"}])
    assert res.status_code == 400 and res.json()["detail"]["problems"] == ["unknown tool 'shell_exec'"]
    assert grant(client, scopes=[{"tool": "files_read", "constraints": {"path": {"glob": "*"}}}]).status_code == 422
    assert grant(client, scopes=[{"tool": "files_read", "wildcard": True}]).status_code == 422
    assert grant(client, scopes=[]).status_code == 422


def test_list_and_revoke(client, clock):
    a = grant(client, agent_id="agent-a").json()
    grant(client, agent_id="agent-b")
    assert len(client.get("/v1/grants", headers=ADMIN).json()) == 2
    assert [g["agent_id"] for g in client.get("/v1/grants?agent_id=agent-a", headers=ADMIN).json()] == ["agent-a"]
    res = client.delete(f"/v1/grants/{a['grant_id']}", headers=ADMIN)
    assert res.json() == {"grant_id": a["grant_id"], "revoked": [a["grant_id"]]}
    assert [g["agent_id"] for g in client.get("/v1/grants?active=true", headers=ADMIN).json()] == ["agent-b"]
    assert [g["agent_id"] for g in client.get("/v1/grants?active=false", headers=ADMIN).json()] == ["agent-a"]
    assert run(client, a["token"], "payments_refund", {"order_id": "ORD-1002", "amount": 1}).status_code == 403
    assert client.delete("/v1/grants/grt_missing", headers=ADMIN).status_code == 404


# -- execute --------------------------------------------------------------------------------


def test_execute_status_codes(client):
    token = grant(client).json()["token"]
    ok = run(client, token, "payments_refund", {"order_id": "ORD-1002", "amount": 10})
    assert ok.status_code == 200 and ok.json()["result"]["status"] == "processed"
    assert ok.headers["x-request-id"] == ok.json()["request_id"]

    denied = run(client, token, "payments_refund", {"order_id": "ORD-1001", "amount": 10})
    assert denied.status_code == 403 and denied.json()["reason"] == "constraint_violation"

    bad = run(client, token, "payments_refund", {"order_id": "ORD-1002", "amount": 10, "note": "x"})
    assert bad.status_code == 422 and bad.json()["stage"] == "gateway"

    downstream = run(client, token, "payments_refund", {"order_id": "ORD-1002", "amount": 46})
    assert downstream.status_code == 502 and downstream.json()["reason"] == "over_refund"

    assert (
        run(client, token, "payments_refund", {"order_id": "ORD-1002", "amount": 1}).json()["reason"]
        == "budget_exhausted"
    )


@pytest.mark.parametrize(
    "headers, reason",
    [
        ({}, "missing_token"),
        ({"Authorization": "Bearer"}, "missing_token"),
        ({"Authorization": "Basic abc"}, "missing_token"),
        ({"Authorization": "Bearer ag_" + "z" * 43}, "invalid_token"),
    ],
)
def test_execute_auth_errors(client, headers, reason):
    res = client.post("/v1/execute", json={"tool": "payments_refund", "args": {}}, headers=headers)
    assert res.status_code == 401 and res.json()["reason"] == reason


def test_rate_limited_has_retry_after(client):
    token = grant(client, rate_limit_per_minute=1).json()["token"]
    run(client, token, "payments_refund", {"order_id": "ORD-1002", "amount": 1})
    res = run(client, token, "payments_refund", {"order_id": "ORD-1002", "amount": 1})
    assert res.status_code == 429 and res.headers["retry-after"] == "60"


def test_execute_rejects_malformed_bodies(client):
    token = grant(client).json()["token"]
    h = {"Authorization": f"Bearer {token}"}
    assert client.post("/v1/execute", json={"args": {}}, headers=h).status_code == 422
    assert client.post("/v1/execute", json={"tool": "x", "args": [1]}, headers=h).status_code == 422
    assert (
        client.post("/v1/execute", content=b"{", headers={**h, "content-type": "application/json"}).status_code == 422
    )


def test_body_limit(client, settings):
    big = "x" * (settings.max_body_bytes + 1)
    res = client.post("/v1/execute", json={"tool": "t", "args": {"x": big}})
    assert res.status_code == 413


def test_body_limit_without_content_length(client, settings):
    def chunks():
        yield b'{"tool": "t", "args": {"x": "'
        yield b"x" * (settings.max_body_bytes + 10)
        yield b'"}}'

    res = client.post("/v1/execute", content=chunks(), headers={"content-type": "application/json"})
    assert res.status_code == 413


# -- agent self-service ---------------------------------------------------------------------


def test_agent_sees_only_its_tools(client):
    body = {**REFUND_GRANT, "scopes": [{"tool": "payments_refund"}, {"tool": "files_read"}], "can_delegate": True}
    token = grant(client, body).json()["token"]
    h = {"Authorization": f"Bearer {token}"}
    me = client.get("/v1/grant", headers=h).json()
    assert me["usable_tools"] == ["files_read", "payments_refund"] and me["active"]
    anthropic = client.get("/v1/grant/tools", headers=h).json()
    assert [t["name"] for t in anthropic] == ["files_read", "payments_refund"]
    assert set(anthropic[0]) == {"name", "description", "input_schema"}
    openai = client.get("/v1/grant/tools?format=openai", headers=h).json()
    assert openai[0]["type"] == "function" and "parameters" in openai[0]["function"]
    mcp = client.get("/v1/grant/tools?format=mcp", headers=h).json()
    assert "inputSchema" in mcp[0]
    assert client.get("/v1/grant/tools?format=xml", headers=h).status_code == 422

    child = client.post(
        "/v1/grant/delegate", headers=h, json={"agent_id": "sub", "task": "read", "scopes": [{"tool": "files_read"}]}
    ).json()
    ch = {"Authorization": f"Bearer {child['token']}"}
    assert [t["name"] for t in client.get("/v1/grant/tools", headers=ch).json()] == ["files_read"]

    assert client.get("/v1/grant").status_code == 401
    assert client.get("/v1/grant", headers=ADMIN).status_code == 401


def test_delegate_errors(client):
    token = grant(client).json()["token"]
    h = {"Authorization": f"Bearer {token}"}
    req = {"agent_id": "sub", "task": "t", "scopes": [{"tool": "payments_refund"}]}
    res = client.post("/v1/grant/delegate", headers=h, json=req)
    assert res.status_code == 403 and res.json()["detail"]["reason"] == "delegation_not_allowed"
    res = client.post("/v1/grant/delegate", headers={"Authorization": "Bearer ag_" + "q" * 43}, json=req)
    assert res.status_code == 401


# -- metrics, audit, dashboard -----------------------------------------------------------------


def test_metrics_and_audit(client, clock):
    token = grant(client).json()["token"]
    run(client, token, "payments_refund", {"order_id": "ORD-1002", "amount": 10})
    clock.advance(600)
    run(client, token, "email_send", {"to": "a@b.example", "subject": "x", "body": "x"})

    m = client.get("/v1/metrics?window=5m", headers=ADMIN).json()
    assert m["counts"]["attempted"] == 1 and m["rates"]["denial_rate"]["value"] == 1.0
    assert m["rates"]["failure_rate"]["value"] is None
    m = client.get("/v1/metrics?window=all", headers=ADMIN).json()
    assert m["counts"]["attempted"] == 2 and m["active_grants"] == 1
    assert client.get("/v1/metrics?window=forever", headers=ADMIN).status_code == 422

    audit = client.get("/v1/audit", headers=ADMIN).json()
    assert [e["tool"] for e in audit] == ["email_send", "payments_refund"]
    assert [e["tool"] for e in client.get("/v1/audit?decision=allowed", headers=ADMIN).json()] == ["payments_refund"]
    page2 = client.get(f"/v1/audit?before_id={audit[0]['id']}", headers=ADMIN).json()
    assert [e["tool"] for e in page2] == ["payments_refund"]
    assert len(client.get("/v1/audit?window=5m", headers=ADMIN).json()) == 1


def test_prometheus(client, gateway):
    seed(gateway)
    text = client.get("/v1/metrics/prometheus", headers=ADMIN).text
    assert 'aethergate_calls_denied_total{tool="files_read",reason="constraint_violation"} 2' in text
    assert 'aethergate_calls_failed_total{tool="weather_get",stage="downstream"} 1' in text
    assert "aethergate_active_grants 3" in text


def test_health_and_dashboard(client):
    assert client.get("/healthz").json()["status"] == "ok"
    assert client.get("/readyz").json() == {"status": "ready"}
    page = client.get("/")
    assert page.status_code == 200 and "AetherGate" in page.text
    assert "script-src 'self'" in page.headers["content-security-policy"]
    assert page.headers["x-frame-options"] == "DENY"
    assert client.get("/static/app.js").status_code == 200
    api = client.get("/healthz")
    assert api.headers["cache-control"] == "no-store" and "content-security-policy" not in api.headers
    assert client.get("/docs").status_code == 200


def test_readyz_reports_database_failure(client, gateway, monkeypatch):
    def broken():
        raise RuntimeError("db down")

    monkeypatch.setattr(gateway.store, "ping", broken)
    assert client.get("/readyz").status_code == 503


def test_unexpected_errors_do_not_leak(client, gateway, monkeypatch):
    def broken(*a, **k):
        raise RuntimeError("secret internals")

    monkeypatch.setattr(gateway.store, "list_grants", broken)
    quiet = TestClient(client.app, raise_server_exceptions=False)
    res = quiet.get("/v1/grants", headers=ADMIN)
    assert res.status_code == 500 and res.json() == {"detail": "internal error"}


# -- Python SDK against a real server ------------------------------------------------------------


def test_sdk(live_server):
    admin = AdminClient(live_server, ADMIN_KEY)
    issued = admin.issue_grant(**{**REFUND_GRANT, "can_delegate": True})
    agent = AgentClient(live_server, issued["token"])

    assert agent.call("payments_refund", order_id="ORD-1002", amount=5)["status"] == "processed"
    with pytest.raises(CallDenied) as denied:
        agent.call("payments_refund", order_id="ORD-1001", amount=5)
    assert denied.value.reason == "constraint_violation"
    with pytest.raises(CallFailed) as failed:
        agent.call("payments_refund", order_id="ORD-1002", amount=46)
    assert failed.value.stage == "downstream"

    assert [t["name"] for t in agent.tools()] == ["payments_refund"]
    sub = agent.delegate(agent_id="sub", task="t", scopes=[{"tool": "payments_refund", "max_calls": 1}])
    assert sub["parent_id"] == issued["grant_id"]
    assert admin.metrics("all")["counts"]["attempted"] == 3
    assert len(admin.audit(limit=2)) == 2
    assert admin.revoke(issued["grant_id"])["revoked"] == [issued["grant_id"], sub["grant_id"]]
    with pytest.raises(GatewayHTTPError) as err:
        AdminClient(live_server, "wrong").grants()
    assert err.value.status == 401


# -- hardening regressions ------------------------------------------------------------------------


def test_nan_and_infinity_args_are_rejected_before_policy(client, gateway):
    token = grant(client).json()["token"]
    h = {"Authorization": f"Bearer {token}", "content-type": "application/json"}
    for raw in (b'{"order_id": "ORD-1002", "amount": NaN}', b'{"order_id": "ORD-1002", "amount": Infinity}'):
        res = client.post("/v1/execute", headers=h, content=b'{"tool": "payments_refund", "args": ' + raw + b"}")
        assert res.status_code == 422
        assert "input" not in res.json()["detail"][0]
    assert gateway.store.get_grant(grant(client).json()["grant_id"]).calls_used == 0


def test_deeply_nested_args_are_rejected(client):
    token = grant(client).json()["token"]
    nested: dict = {}
    cur = nested
    for _ in range(40):
        cur["x"] = {}
        cur = cur["x"]
    res = run(client, token, "payments_refund", {"order_id": "ORD-1002", "amount": 1, "extra": nested})
    assert res.status_code == 422


def test_non_finite_results_fail_cleanly(client):
    body = {"agent_id": "a", "task": "t", "scopes": [{"tool": "calculator_add"}]}
    token = grant(client, body).json()["token"]
    res = run(client, token, "calculator_add", {"a": 1e308, "b": 1e308})
    assert res.status_code == 502 and res.json()["reason"] == "invalid_result"


def test_unknown_tool_names_share_one_metrics_label(client):
    for i in range(5):
        client.post("/v1/execute", json={"tool": f"made_up_{i}", "args": {}})
    by_tool = client.get("/v1/metrics?window=all", headers=ADMIN).json()["by_tool"]
    assert list(by_tool) == ["(unknown)"] and by_tool["(unknown)"]["counts"]["attempted"] == 5


def test_docs_are_off_by_default_in_production(gateway, settings):
    from dataclasses import replace

    prod = replace(settings, env="production", tools_file="x.yaml")
    with TestClient(create_app(prod, gateway)) as c:
        assert c.get("/docs").status_code == 404
        assert c.get("/openapi.json").status_code == 404
