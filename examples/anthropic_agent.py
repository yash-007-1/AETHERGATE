"""A Claude agent whose every tool call goes through AetherGate.

The agent never sees tool credentials or backends. It gets a grant token, asks
the gateway which tools that grant allows (already in Anthropic tool format),
and sends each ``tool_use`` block to ``/v1/execute``. Denied and failed calls go
back to Claude as ``tool_result`` blocks with ``is_error`` so it can adapt.

Run against the demo server:

    python -m aethergate serve --demo            # terminal 1
    pip install anthropic
    ant auth login                               # or set ANTHROPIC_API_KEY
    python examples/anthropic_agent.py \
        "Refund order ORD-1002 for 45.50 and email the customer at ana@example.com"

With no ``--token`` it uses the development admin key to issue a short-lived
grant scoped to exactly the tools this task needs.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

import anthropic

from aethergate.client import AdminClient, AgentClient

MODEL = "claude-opus-5-5"
MAX_TURNS = 20

SYSTEM = (
    "You are a customer support agent. Use the tools you are given to complete the task. "
    "Tool calls pass through an authorization gateway: if a call is denied, do not retry it "
    "with the same arguments. Explain what you could not do instead."
)


def issue_demo_grant(url: str, admin_key: str) -> str:
    """Issue a grant that allows only what this task needs, for 10 minutes."""
    with AdminClient(url, admin_key) as admin:
        grant = admin.issue_grant(
            agent_id="example-support-agent",
            task="refund one order and notify the customer",
            scopes=[
                {"tool": "payments_refund", "max_calls": 1, "constraints": {"amount": {"max": 100}}},
                {"tool": "email_send", "max_calls": 2, "constraints": {"to": {"suffix": "@example.com"}}},
            ],
            max_calls=5,
            ttl_seconds=600,
        )
    print(f"issued grant {grant['grant_id']}", file=sys.stderr)
    return grant["token"]


def tool_result(block_id: str, outcome: dict[str, Any]) -> dict[str, Any]:
    """Turn a gateway outcome into a tool_result content block."""
    if outcome.get("status") == "succeeded":
        return {
            "type": "tool_result",
            "tool_use_id": block_id,
            "content": json.dumps(outcome.get("result")),
        }
    # Denied or failed: tell Claude why, without exposing anything the agent shouldn't see.
    message = f"{outcome.get('status', 'error')}: {outcome.get('reason')}"
    if outcome.get("detail"):
        message += f" ({outcome['detail']})"
    if outcome.get("retry_after"):
        message += f"; retry after {outcome['retry_after']:.0f}s"
    return {"type": "tool_result", "tool_use_id": block_id, "content": message, "is_error": True}


def run(task: str, gateway: AgentClient, client: anthropic.Anthropic) -> str:
    tools = gateway.tools("anthropic")
    if not tools:
        raise SystemExit("this grant allows no tools")
    print(f"tools allowed by the grant: {', '.join(t['name'] for t in tools)}", file=sys.stderr)

    messages: list[Any] = [{"role": "user", "content": task}]
    for _ in range(MAX_TURNS):
        response = client.beta.messages.create(
            model=MODEL,
            max_tokens=16000,
            system=SYSTEM,
            tools=tools,
            messages=messages,
            output_config={"effort": "medium"},
            # On a safety decline, the API retries on a fallback model in the same call.
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
        )
        # Append the full content (including thinking blocks) so the history stays intact.
        messages.append({"role": "assistant", "content": response.content})

        if response.stop_reason == "refusal":
            return "[the model declined this request]"
        if response.stop_reason != "tool_use":
            return "".join(b.text for b in response.content if b.type == "text")

        results = []
        for block in response.content:
            if block.type != "tool_use":
                continue
            outcome = gateway.execute(block.name, block.input)
            print(f"  {block.name}({json.dumps(block.input)}) -> {outcome.get('status')}", file=sys.stderr)
            results.append(tool_result(block.id, outcome))
        # All results for one turn go back in a single user message.
        messages.append({"role": "user", "content": results})

    return f"[stopped after {MAX_TURNS} turns]"


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("task")
    p.add_argument("--url", default="http://127.0.0.1:8000")
    p.add_argument("--token", help="grant token; omit to issue one with --admin-key")
    p.add_argument("--admin-key", default="dev-admin-key")
    a = p.parse_args()

    token = a.token or issue_demo_grant(a.url, a.admin_key)
    with AgentClient(a.url, token) as gateway:
        print(run(a.task, gateway, anthropic.Anthropic()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
