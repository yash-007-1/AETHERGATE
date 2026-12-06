# AetherGate

**A least-privilege gateway between AI agents and the tools they call.**

An agent never holds standing permissions. For each task it gets a **grant**: a
short-lived token that names exactly which tools it may call, which argument
values are allowed, how many calls it may make and when it expires. Every tool
call goes through the gateway, which checks it against the grant (deny by
default), runs it, and records what happened.

```
agent ──(grant token)──▶ AetherGate ──(service credentials)──▶ your tools / APIs
                            │
                            ├─ scope, constraints, budgets, rate limit, expiry
                            ├─ audit log (one row per call, written atomically with the decision)
                            └─ metrics that keep "blocked by policy" apart from "broke at runtime"
```

- **Task-scoped grants.** Tools are listed explicitly, never by wildcard. Each tool can have
  argument constraints (`allowed_values`, `min`/`max`, `prefix`/`suffix`, `path_prefix`,
  `max_length`) and its own call budget, on top of a grant-wide budget, a rate limit and a TTL.
- **Safe delegation.** An agent can hand a sub-agent a narrower grant. The child is checked
  against itself *and every ancestor*, spends every ancestor's budget, can never outlive its
  parent, and is revoked with it.
- **Budgets that hold under concurrency.** Decisions take a row lock on the grant chain
  (`SELECT … FOR UPDATE` on PostgreSQL, `BEGIN IMMEDIATE` on SQLite). Load tests with many
  workers spend each budget exactly, never more.
- **Honest metrics.** One funnel, three separate rates, so a "0% error rate" can't hide
  policy blocks or runtime failures:

  | rate | numerator | denominator |
  |---|---|---|
  | `denial_rate` | denied by policy | attempted |
  | `failure_rate` | failed after being allowed | allowed (finished) |
  | `downstream_failure_rate` | failed inside the tool | executed |

  A rate is `null`, not `0`, when its denominator is zero.
- **Agents only see their own tools.** `GET /v1/grant/tools` returns the definitions for the
  grant's tools in Anthropic, OpenAI or MCP format, ready to pass to a model.
- **Real backends.** Tools are HTTP endpoints (credentials injected from the gateway's
  environment, never shown to agents) or Python functions. Arguments are validated with JSON
  Schema before anything runs.
- **Production basics.** PostgreSQL or SQLite, multi-worker, JSON logs, Prometheus metrics,
  health and readiness probes, request size limits, strict security headers, a non-root
  read-only Docker image, and a dashboard.

## Quick start

```bash
pip install -e ".[dev]"
python -m aethergate serve --demo
```

Open <http://127.0.0.1:8000/> and enter the development admin key `dev-admin-key`. The demo
uses a throwaway database, mock tools and some sample traffic, including denials and failures,
so every panel has data. The interactive API docs are at <http://127.0.0.1:8000/docs>.

### In VS Code

1. Open the folder and accept the recommended extensions.
2. **Terminal → Run Task… → Create venv and install**, then **Python: Select Interpreter → .venv**.
3. **Run and Debug → AetherGate: demo (dashboard + sample traffic) → F5**.

Tests run from the **Testing** panel or with `pytest`.

## How it works

**1. An operator issues a grant** (admin key in `X-Admin-Key` or `Authorization: Bearer`):

```bash
curl -s localhost:8000/v1/grants -H "X-Admin-Key: dev-admin-key" -H "Content-Type: application/json" -d '{
  "agent_id": "support-bot",
  "task": "refund order ORD-1002 and notify the customer",
  "scopes": [
    {"tool": "payments_refund", "max_calls": 1, "constraints": {"amount": {"max": 100}}},
    {"tool": "email_send", "constraints": {"to": {"suffix": "@example.com"}}}
  ],
  "max_calls": 5,
  "ttl_seconds": 600
}'
```

The response includes the token (`ag_…`) once. Only its SHA-256 hash is stored.

**2. The agent calls tools with its token:**

```bash
curl -s localhost:8000/v1/execute -H "Authorization: Bearer ag_…" -H "Content-Type: application/json" \
  -d '{"tool": "payments_refund", "args": {"order_id": "ORD-1002", "amount": 200}}'
```

```json
{"status": "denied", "stage": "policy", "reason": "constraint_violation",
 "detail": "argument 'amount': value 200 exceeds the maximum 100", "request_id": "req_…", ...}
```

Every response has the same shape. The HTTP status tells you where it ended:

| status | meaning | `status` / `stage` |
|---|---|---|
| 200 | tool ran and succeeded | `succeeded` / `complete` |
| 401 | missing or unknown token | `denied` / `policy` |
| 403 | the grant does not allow this call | `denied` / `policy` |
| 429 | rate limited (`Retry-After` is set) | `denied` / `policy` |
| 422 | allowed, but the gateway could not run it (bad arguments, tool unavailable, bad result) | `failed` / `gateway` |
| 502 | the tool itself failed | `failed` / `downstream` |
| 504 | the tool timed out | `failed` / `downstream` |

Denial reasons: `missing_token`, `invalid_token`, `expired`, `revoked`, `tool_not_in_scope`,
`budget_exhausted`, `rate_limited`, `constraint_violation`.

**3. Watch it:** the dashboard, `GET /v1/metrics?window=1h`, `GET /v1/audit`, or
`GET /v1/metrics/prometheus` for your scraper.

### With Claude (or any model)

[`examples/anthropic_agent.py`](examples/anthropic_agent.py) is a complete agent loop. It
fetches the grant's tools in Anthropic format, sends each `tool_use` block to `/v1/execute`, and
returns denials and failures to Claude as `tool_result` blocks with `is_error: true` so the model
can adapt.

```bash
python -m aethergate serve --demo
ant auth login        # or set ANTHROPIC_API_KEY
python examples/anthropic_agent.py "Refund ORD-1002 for 45.50 and email ana@example.com"
```

The Python client ships with the package:

```python
from aethergate.client import AgentClient, CallDenied

agent = AgentClient("https://gateway.internal", token)
tools = agent.tools("openai")  # or "anthropic", "mcp"
try:
    agent.call("payments_refund", order_id="ORD-1002", amount=45.5)
except CallDenied as e:
    print(e.reason, e.detail)
```

### Delegation

A grant issued with `"can_delegate": true` can create a narrower grant for a sub-agent:

```bash
curl -s localhost:8000/v1/grant/delegate -H "Authorization: Bearer ag_parent…" -H "Content-Type: application/json" \
  -d '{"agent_id": "summariser", "task": "summarise Q3", "scopes": [{"tool": "files_read",
       "constraints": {"path": {"path_prefix": "/reports/q3/"}}}], "max_calls": 5, "ttl_seconds": 300}'
```

The child may only name tools the parent has. A call by the child must pass the child's checks
and every ancestor's, and spends every ancestor's budget. Its expiry is clipped to the parent's.
Depth and the number of children per grant are capped. Revoking a grant revokes its descendants.

## Tool catalog

Tools are defined in YAML or JSON (`AETHERGATE_TOOLS_FILE`). See
[`examples/tools.yaml`](examples/tools.yaml).

```yaml
tools:
  - name: billing_refund
    description: Refund part or all of an order.
    timeout_seconds: 15
    http:
      method: POST
      url: "https://billing.internal/v1/orders/{order_id}/refunds"
      headers: {Authorization: "Bearer ${BILLING_API_TOKEN}"}
    input_schema:
      type: object
      properties:
        order_id: {type: string, pattern: "^ORD-[0-9]+$"}
        amount: {type: number, exclusiveMinimum: 0}
      required: [order_id, amount]
      additionalProperties: false
```

Check a catalog and your settings with `aethergate check-config`.

## Deploying

```bash
cp .env.example .env     # set POSTGRES_PASSWORD and AETHERGATE_ADMIN_KEYS (aethergate gen-admin-key)
docker compose up --build
```

Or run the image directly with `AETHERGATE_ENV=production` (the image default),
`AETHERGATE_DATABASE_URL`, `AETHERGATE_ADMIN_KEYS` and `AETHERGATE_TOOLS_FILE`. Use PostgreSQL
for more than one worker. Put TLS and request rate limiting in front, at your proxy or load
balancer. Production mode refuses to start with weak or missing admin keys or no tool catalog,
and turns off the API docs.

Every setting is listed in [docs/configuration.md](docs/configuration.md). How the design
handles threats, and its known limits, is in [docs/security.md](docs/security.md).

### Commands

| command | |
|---|---|
| `aethergate serve [--workers N] [--demo]` | run the server |
| `aethergate init-db` | create the schema (`serve` also does this) |
| `aethergate check-config` | validate settings and the tool catalog |
| `aethergate prune-audit --older-than-days N` | delete old audit rows |
| `aethergate gen-admin-key` | print a random admin key |

## API

| endpoint | auth | |
|---|---|---|
| `POST /v1/execute` | grant | run a tool call |
| `GET /v1/grant` | grant | the caller's own grant |
| `GET /v1/grant/tools?format=anthropic\|openai\|mcp\|raw` | grant | tool definitions the grant allows |
| `POST /v1/grant/delegate` | grant | create a narrower child grant |
| `POST /v1/grants` | admin | issue a grant |
| `GET /v1/grants`, `GET /v1/grants/{id}` | admin | list or inspect grants |
| `DELETE /v1/grants/{id}` | admin | revoke a grant and its descendants |
| `GET /v1/tools` | admin | the tool catalog |
| `GET /v1/audit` | admin | audit log, newest first; filter by grant, agent, tool, decision, outcome, window |
| `GET /v1/metrics?window=15m\|1h\|24h\|7d` | admin | funnel and rates |
| `GET /v1/metrics/prometheus` | admin | Prometheus text format |
| `GET /healthz`, `GET /readyz` | none | liveness, readiness (checks the database) |

## Performance

Measured in a shared 4-vCPU container that ran the gateway, PostgreSQL and the load generator
together, so treat these as a floor rather than a ceiling:

- Single client, sequential: p50 **5.8 ms** per call end to end over HTTP (PostgreSQL).
- 4 workers, 48 client threads over 50 grants: about **610 calls/s**, p50 70 ms.
- 4 workers, every call on **one** grant (worst-case lock contention): about **390 calls/s**.
- In every run, each budget was spent exactly: never over, never under.

Reproduce with `scripts/loadtest.py`.

## Development

```bash
pip install -e ".[dev]"
pytest                                   # SQLite
AETHERGATE_TEST_POSTGRES_URL=postgresql+psycopg://user:pw@localhost/test pytest   # + PostgreSQL
ruff check . && ruff format --check . && mypy aethergate
```

The suite runs every storage test against both databases, including concurrency tests that fire
parallel calls at a shared budget.
