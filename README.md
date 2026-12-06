# AetherGate

A least-privilege gateway between AI agents and the tools they call.

An agent never gets standing permissions. For each task it is issued a **grant**
that names exactly which tools it may call, what argument values are allowed,
how many calls it may make and when the grant expires. Every tool call goes
through the gateway, which checks it against the grant (deny by default), runs
it, and records the outcome.

## Run it in VS Code

1. Open this folder in VS Code and install the recommended **Python** extension when prompted.
2. Create the virtual environment: **Terminal → Run Task… → Create venv and install dependencies**.
   (Or in a terminal: `python -m venv .venv`, then `.venv/bin/pip install -r requirements-dev.txt`,
   or `.venv\Scripts\pip install -r requirements-dev.txt` on Windows.)
3. **Ctrl+Shift+P → Python: Select Interpreter** and pick `.venv`.
4. Open **Run and Debug** (Ctrl+Shift+D), choose **AetherGate: run with demo traffic** and press **F5**.
5. Open <http://127.0.0.1:8000/> for the dashboard and <http://127.0.0.1:8000/docs> for the interactive API.

Run the tests from the **Testing** panel, the **AetherGate: tests** launch configuration, or `python -m pytest`.

From a plain terminal: `python -m aethergate --demo` (`--port`, `--host` are also available).

## Task-scoped grants

Grants are issued by an operator with the admin key (`X-Admin-Key` header, set with the
`AETHERGATE_ADMIN_KEY` environment variable; it falls back to `dev-admin-key` for local use).

```bash
curl -s -X POST http://127.0.0.1:8000/grants \
  -H 'X-Admin-Key: dev-admin-key' -H 'Content-Type: application/json' -d '{
    "agent_id": "support-bot",
    "task": "Refund order ORD-1002 and email the customer",
    "ttl_seconds": 600,
    "max_calls": 3,
    "scopes": [
      {"tool": "payments.refund", "max_calls": 1, "constraints": {
        "order_id": {"allowed_values": ["ORD-1002"]},
        "amount":   {"min": 0.01, "max": 50}
      }},
      {"tool": "email.send", "constraints": {"to": {"suffix": "@customer.example"}}}
    ]
  }'
```

The response contains a `token` (shown once; only its hash is stored). The agent calls tools with it:

```bash
curl -s -X POST http://127.0.0.1:8000/execute \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"tool": "payments.refund", "args": {"order_id": "ORD-1002", "amount": 45.5}}'
```

What the policy enforces:

| Check | Denial reason |
|---|---|
| A token was presented and is known | `missing_token`, `invalid_token` |
| The grant is not revoked or expired (TTL capped at 1 hour) | `revoked`, `expired` |
| The tool is listed in the grant. No wildcards. | `tool_not_in_scope` |
| Grant-wide and per-tool call budgets | `budget_exhausted` |
| Every constrained argument is present and within its limits | `constraint_violation` |

Constraints: `allowed_values`, `min`, `max`, `prefix`, `suffix`, `max_length`, and `path_prefix`.
Use `path_prefix` for paths: it rejects `..`, `.` and `//`, so `/reports/../secrets` cannot slip past it.
A grant can only name registered tools and real argument names; anything else is refused when it is issued.
Denied calls do not spend budget.

Other endpoints: `GET /grants/{id}` and `DELETE /grants/{id}` (revoke), `GET /audit` (admin),
`GET /tools`, `GET /metrics`, `GET /health`.

## Metrics that don't blur

A single error rate hides policy blocks: if every call is denied, nothing fails, and the
error rate reads 0%. AetherGate tracks the full funnel and gives each rate its own denominator:

```
attempted ─► denied                         denied / attempted
    └─► allowed ─► gateway failures         failed / allowed      (failed = gateway + downstream)
            └─► executed ─► downstream failures
                                            downstream failures / executed
```

* **Gateway failures**: allowed calls the gateway could not dispatch (for example, arguments of the wrong type).
* **Downstream failures**: the tool ran and failed, or crashed.
* A rate whose denominator is zero is reported as `null` (`n/a` on the dashboard), never as 0%.

`GET /metrics` returns the counts, the three rates, denials by reason, and the same breakdown per tool.

## Status codes from `/execute`

| Outcome | Status |
|---|---|
| Succeeded | 200 |
| Denied by policy | 403 |
| Allowed, rejected by the gateway | 422 |
| Allowed, failed downstream | 502 |

## Layout

```
aethergate/
  grants.py      grants, scopes and argument constraints
  policy.py      deny-by-default check of one call against a grant
  gateway.py     policy → validate → execute pipeline, budgets, audit log
  metrics.py     funnel counters and rates
  tools.py       tool registry and argument schemas
  demo_tools.py  mock tools (files, email, weather, payments, calculator)
  demo.py        sample agent traffic for --demo
  app.py         FastAPI app
  static/dashboard.html
tests/
```

State is in memory, so it resets when the server restarts.
