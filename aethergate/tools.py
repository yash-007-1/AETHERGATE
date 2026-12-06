"""Tool registry: the downstream actions an agent can ask the gateway to run."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable


class ToolError(Exception):
    """Raised by a tool handler when the downstream call fails."""


_TYPE_NAMES = {str: "string", int: "integer", float: "number", bool: "boolean"}


@dataclass(frozen=True)
class Param:
    type: type
    required: bool = True
    description: str = ""

    def accepts(self, value: Any) -> bool:
        # bool is a subclass of int; never let True pass as a number.
        if isinstance(value, bool):
            return self.type is bool
        if self.type is float:
            return isinstance(value, (int, float))
        return isinstance(value, self.type)


@dataclass
class Tool:
    name: str
    description: str
    params: dict[str, Param]
    handler: Callable[..., Any]

    def validate(self, args: dict[str, Any]) -> list[str]:
        """Return a list of schema errors for ``args`` (empty when valid)."""
        errors = []
        for name, param in self.params.items():
            if name not in args:
                if param.required:
                    errors.append(f"missing required argument '{name}'")
                continue
            if not param.accepts(args[name]):
                errors.append(f"argument '{name}' must be {_TYPE_NAMES[param.type]}")
        for name in args:
            if name not in self.params:
                errors.append(f"unknown argument '{name}'")
        return errors

    def describe(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "params": {
                name: {
                    "type": _TYPE_NAMES[p.type],
                    "required": p.required,
                    "description": p.description,
                }
                for name, p in self.params.items()
            },
        }


@dataclass
class ToolRegistry:
    _tools: dict[str, Tool] = field(default_factory=dict)

    def register(self, tool: Tool) -> None:
        if tool.name in self._tools:
            raise ValueError(f"tool '{tool.name}' is already registered")
        self._tools[tool.name] = tool

    def get(self, name: str) -> Tool | None:
        return self._tools.get(name)

    def __contains__(self, name: str) -> bool:
        return name in self._tools

    def describe(self) -> list[dict[str, Any]]:
        return [t.describe() for t in sorted(self._tools.values(), key=lambda t: t.name)]
