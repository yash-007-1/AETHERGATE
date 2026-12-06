# Security design

## What AetherGate protects against

| threat | defence |
|---|---|
| An agent (or a prompt injection inside it) calls tools it shouldn't | Deny by default. Tools are listed per grant; arguments are checked against constraints and JSON Schema before any backend runs |
| An agent loops or is hijacked into many calls | Per-grant and per-tool budgets, a token-bucket rate limit, and short TTLs |
| Concurrent calls race past a budget | The decision and the budget update happen in one transaction holding a row lock on the whole grant chain |
| A sub-agent gets more than its parent | Children must name a subset of the parent's tools, are checked against every ancestor, spend every ancestor's budget and cannot outlive the parent |
| A leaked token | Tokens are random 256-bit values, stored only as SHA-256 hashes, short-lived and revocable (revocation cascades to children) |
| Agents learn service credentials | Credentials live in the gateway's environment and are injected into HTTP calls; agents only ever see their grant token |
| Tool crash details leak to the agent | Agents get the error type only; the trace goes to the server log |
| Large or malformed requests | Body size limit (chunked included), argument depth limit, NaN/Infinity rejected, result size limit, non-JSON results rejected |
| Untrusted tool names flood logs or metrics | Calls to unknown tools are recorded under `(unknown)` |
| Admin key guessing | Constant-time comparison; production requires keys of at least 32 characters |
| Browser attacks on the dashboard | Strict CSP with no inline script or style, no `innerHTML`, `X-Frame-Options: DENY`, `nosniff`, `no-store` on API responses; the admin key stays in `sessionStorage` |

Every call, allowed or not, writes an audit row in the same transaction as the decision, so a
decision cannot happen without a record. Argument values are stored as a hash by default.

## Known limits

- **Constraints cover top-level arguments.** Nested values are still checked by the tool's JSON
  Schema, but grant constraints cannot reach into them.
- **Python tools cannot be killed on timeout.** The call fails with `timeout` and the agent moves
  on, but the thread runs to completion. Prefer HTTP tools for untrusted or slow work.
- **Calls in flight when a process dies stay `in_flight`** in the audit log; their budget is spent.
- **Unauthenticated requests are audited too.** Put request rate limiting in front of the gateway
  so junk traffic cannot grow the audit table.
- **Metrics read the audit table.** Prune it on a schedule (`aethergate prune-audit`).
- **TLS is not built in.** Terminate it at a proxy or load balancer.
- **Admin keys are all-powerful.** There are no per-operator roles yet.
