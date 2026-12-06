# Configuration

All settings come from environment variables. Run `aethergate check-config` to validate them.

| variable | default | |
|---|---|---|
| `AETHERGATE_ENV` | `development` | `production` enforces the checks below and turns the API docs off |
| `AETHERGATE_DATABASE_URL` | `sqlite:///aethergate.db` | `postgresql+psycopg://user:pass@host/db` (needs the `postgres` extra) or `sqlite:///path.db`. In-memory SQLite is rejected |
| `AETHERGATE_TOOLS_FILE` | demo catalog in development | YAML or JSON tool catalog. **Required in production** |
| `AETHERGATE_ADMIN_KEYS` | `dev-admin-key` in development | Comma-separated. **Required in production**, each at least 32 characters. Several keys allow rotation |
| `AETHERGATE_MAX_GRANT_TTL_SECONDS` | `3600` | Upper limit on any grant's lifetime |
| `AETHERGATE_MAX_DELEGATION_DEPTH` | `3` | How deep delegation chains may go (0 disables delegation) |
| `AETHERGATE_MAX_DELEGATIONS_PER_GRANT` | `100` | Children one grant may create |
| `AETHERGATE_AUDIT_ARGS` | `hash` | What the audit log keeps of call arguments: `none`, `hash` (SHA-256 of canonical JSON) or `full` |
| `AETHERGATE_MAX_BODY_BYTES` | `1048576` | Request bodies above this get 413, chunked bodies included |
| `AETHERGATE_MAX_RESULT_BYTES` | `1048576` | Tool results above this fail with `result_too_large` |
| `AETHERGATE_TOOL_TIMEOUT_SECONDS` | `30` | Default per-call timeout; a tool's `timeout_seconds` overrides it |
| `AETHERGATE_TOOL_WORKERS` | `32` | Threads for running tools, per process |
| `AETHERGATE_DB_POOL_SIZE` | `10` | Database connections per process |
| `AETHERGATE_LOG_FORMAT` | `text` | `json` for one object per line (the Docker image default) |
| `AETHERGATE_LOG_LEVEL` | `INFO` | |
| `AETHERGATE_DOCS_ENABLED` | on in development, off in production | Serve `/docs` and `/openapi.json` |

`serve` options: `--host`, `--port`, `--workers`, `--proxy-headers` with `--forwarded-allow-ips`
(trust `X-Forwarded-*` only from your proxy), and `--demo`.

## Tool catalog

```yaml
tools:
  - name: tool_name            # [a-zA-Z0-9_-]{1,64}
    description: What it does, shown to the model.
    timeout_seconds: 10        # optional
    input_schema: {...}        # JSON Schema 2020-12, "type": "object"
    # exactly one of:
    http:
      method: POST             # GET and DELETE send args as a query string, others as JSON
      url: "https://svc/items/{item_id}"   # {arg} placeholders are filled and URL-encoded
      headers: {Authorization: "Bearer ${SVC_TOKEN}"}  # ${VAR} read from the environment
      max_response_bytes: 1048576
    python:
      callable: "package.module:function"  # called with validated args as keywords
```

HTTP tools do not follow redirects. Any status of 300 or above is a downstream failure.
A missing `${VAR}` stops startup.

## Grant fields

| field | |
|---|---|
| `agent_id`, `task` | who and what for; shown in the audit log |
| `scopes` | list of `{tool, constraints?, max_calls?}` |
| `max_calls` | budget across all tools |
| `ttl_seconds` | lifetime, capped by `AETHERGATE_MAX_GRANT_TTL_SECONDS` |
| `rate_limit_per_minute` | token bucket |
| `can_delegate` | may create child grants |
| `metadata` | up to 20 string pairs (operator grants only) |

Constraints apply to top-level arguments: `allowed_values` (list), `min`, `max`, `prefix`,
`suffix`, `path_prefix` (rejects `..`, `//` and other unnormalised paths), `max_length`.
A constrained argument that is missing from the call is a violation.
