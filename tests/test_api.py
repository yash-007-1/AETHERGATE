import pytest
from fastapi.testclient import TestClient

from aethergate.app import create_app

ADMIN = {"X-Admin-Key": "test-key"}


@pytest.fixture
def client():
    return TestClient(create_app(admin_key="test-key"))


def grant(client, **overrides):
    body = {
        "agent_id": "support-bot",
        "task": "refund one order",
        "scopes": [{"tool": "payments.refund", "constraints": {
            "order_id": {"allowed_values": ["ORD-1002"]},
            "amount": {"max": 50},
        }}],
        **overrides,
    }
    return client.post("/grants", json=body, headers=ADMIN)


def run(client, token, tool, args):
    return client.post("/execute", json={"tool": tool, "args": args}, headers={"Authorization": f"Bearer {token}"})


def test_admin_key_required(client):
    assert grant(client).status_code == 201
    assert client.post("/grants", json={}, headers={"X-Admin-Key": "wrong"}).status_code == 401
    assert client.get("/audit").status_code == 401


def test_issue_grant_returns_token_once(client):
    res = grant(client)
    body = res.json()
    assert body["token"].startswith("ag_")
    fetched = client.get(f"/grants/{body['grant_id']}", headers=ADMIN).json()
    assert "token" not in fetched and fetched["agent_id"] == "support-bot"


def test_bad_grant_request(client):
    res = grant(client, scopes=[{"tool": "shell.exec"}])
    assert res.status_code == 400
    assert res.json()["detail"]["problems"] == ["unknown tool 'shell.exec'"]
    assert grant(client, scopes=[{"tool": "files.read", "constraints": {"path": {"glob": "*"}}}]).status_code == 422


def test_execute_status_codes(client):
    token = grant(client).json()["token"]
    ok = run(client, token, "payments.refund", {"order_id": "ORD-1002", "amount": 10})
    assert ok.status_code == 200 and ok.json()["result"]["status"] == "processed"

    denied = run(client, token, "payments.refund", {"order_id": "ORD-1001", "amount": 10})
    assert denied.status_code == 403 and denied.json()["reason"] == "constraint_violation"

    bad_args = run(client, token, "payments.refund", {"order_id": "ORD-1002", "amount": 10, "note": "x"})
    assert bad_args.status_code == 422 and bad_args.json()["stage"] == "gateway"

    downstream = run(client, token, "payments.refund", {"order_id": "ORD-1002", "amount": 46})
    assert downstream.status_code == 502 and downstream.json()["stage"] == "downstream"

    assert client.post("/execute", json={"tool": "payments.refund"}).json()["reason"] == "missing_token"


def test_revoke(client):
    body = grant(client).json()
    assert client.delete(f"/grants/{body['grant_id']}", headers=ADMIN).status_code == 200
    res = run(client, body["token"], "payments.refund", {"order_id": "ORD-1002", "amount": 10})
    assert res.json()["reason"] == "revoked"
    assert client.delete("/grants/grt_missing", headers=ADMIN).status_code == 404


def test_metrics_audit_and_dashboard(client):
    token = grant(client).json()["token"]
    run(client, token, "payments.refund", {"order_id": "ORD-1002", "amount": 10})
    run(client, token, "email.send", {"to": "x", "subject": "x", "body": "x"})
    m = client.get("/metrics").json()
    assert m["counts"]["attempted"] == 2 and m["rates"]["denial_rate"]["value"] == 0.5
    audit = client.get("/audit", headers=ADMIN).json()
    assert [e["tool"] for e in audit] == ["email.send", "payments.refund"]
    assert all(e["result"] is None for e in audit)  # tool output is not kept in the audit log
    assert "AetherGate" in client.get("/").text
    assert {t["name"] for t in client.get("/tools").json()} >= {"payments.refund", "files.read"}


def test_demo_seed():
    c = TestClient(create_app(admin_key="k", seed_demo=True))
    assert c.get("/metrics").json()["counts"]["attempted"] > 0
