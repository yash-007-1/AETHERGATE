# Changelog

## 1.0.0

First production release, rebuilt from the 0.1 prototype.

- Persistent storage on PostgreSQL or SQLite, with budgets enforced under row locks so they hold
  across concurrent requests and multiple workers.
- Task-scoped grants with per-argument constraints, per-tool and grant-wide budgets, rate limits
  and capped TTLs. Tokens are stored as hashes only.
- Delegation to sub-agents, checked against every ancestor, with cascading revocation.
- Tool catalog in YAML or JSON with HTTP and Python backends and JSON Schema validation.
- Metrics split into denial rate, failure rate and downstream failure rate, each with its own
  denominator, plus breakdowns by reason and tool, time windows and a Prometheus export.
- Tool definitions filtered by grant, in Anthropic, OpenAI and MCP formats.
- `/v1` API, Python client, dashboard, CLI (`serve`, `init-db`, `check-config`, `prune-audit`,
  `gen-admin-key`), JSON logs, health and readiness probes.
- Docker image (non-root, read-only), docker compose with PostgreSQL, GitHub Actions CI.
- Example Claude agent that runs every tool call through the gateway.
