"""Tool definitions in the formats LLM APIs expect, limited to what a grant allows.

An agent should only be shown the tools it may call. These helpers turn the
catalog entries covered by a grant into tool definitions for the Anthropic
Messages API, the OpenAI Chat Completions API, or MCP ``tools/list``.
"""

from __future__ import annotations

from typing import Any, Literal

from .grants import Grant
from .tools import ToolCatalog, ToolSpec

Format = Literal["anthropic", "openai", "mcp", "raw"]


def tools_for_grant(catalog: ToolCatalog, chain: list[Grant]) -> list[ToolSpec]:
    """Catalog tools that every grant in the chain covers."""
    return [t for t in catalog if all(t.name in g.scopes for g in chain)]


def to_anthropic(tools: list[ToolSpec]) -> list[dict[str, Any]]:
    return [{"name": t.name, "description": t.description, "input_schema": t.input_schema} for t in tools]


def to_openai(tools: list[ToolSpec]) -> list[dict[str, Any]]:
    return [
        {"type": "function", "function": {"name": t.name, "description": t.description, "parameters": t.input_schema}}
        for t in tools
    ]


def to_mcp(tools: list[ToolSpec]) -> list[dict[str, Any]]:
    return [{"name": t.name, "description": t.description, "inputSchema": t.input_schema} for t in tools]


def render(tools: list[ToolSpec], fmt: Format) -> list[dict[str, Any]]:
    if fmt == "anthropic":
        return to_anthropic(tools)
    if fmt == "openai":
        return to_openai(tools)
    if fmt == "mcp":
        return to_mcp(tools)
    return [t.describe() for t in tools]
