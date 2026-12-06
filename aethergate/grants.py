"""Task-scoped grants: least-privilege credentials issued to an agent for one task.

A grant names exactly which tools an agent may call, optional limits on the
arguments of each tool, a call budget and an expiry. Nothing outside the grant
is allowed: there are no wildcards and no role-wide permissions.
"""

from __future__ import annotations

import hashlib
import posixpath
import secrets
import uuid
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .tools import ToolRegistry

MAX_TTL_SECONDS = 3600
DEFAULT_TTL_SECONDS = 900

Scalar = str | int | float | bool


class Constraint(BaseModel):
    """Limits on a single argument. Every field that is set must hold."""

    model_config = ConfigDict(extra="forbid")

    allowed_values: list[Scalar] | None = Field(None, min_length=1)
    min: float | None = None
    max: float | None = None
    prefix: str | None = None
    path_prefix: str | None = None
    suffix: str | None = None
    max_length: int | None = Field(None, ge=0)

    @model_validator(mode="after")
    def _not_empty(self) -> "Constraint":
        if all(v is None for v in self.model_dump().values()):
            raise ValueError("constraint must set at least one limit")
        if self.min is not None and self.max is not None and self.min > self.max:
            raise ValueError("min must not exceed max")
        return self

    def violation(self, value: Any) -> str | None:
        """Return why ``value`` breaks this constraint, or None if it satisfies it."""
        if self.allowed_values is not None and value not in self.allowed_values:
            return f"value {value!r} is not in the allowed set"
        if self.min is not None or self.max is not None:
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                return "value must be a number"
            if self.min is not None and value < self.min:
                return f"value {value} is below the minimum {self.min:g}"
            if self.max is not None and value > self.max:
                return f"value {value} exceeds the maximum {self.max:g}"
        if self.path_prefix is not None:
            # A plain string prefix is bypassable with "/reports/../secrets".
            # Require a normalised absolute path inside the directory.
            if not isinstance(value, str):
                return "value must be a string"
            if not value.startswith("/") or posixpath.normpath(value) != value:
                return "path must be absolute and normalised (no '..', '.' or '//')"
            root = self.path_prefix.rstrip("/")
            if value != root and not value.startswith(root + "/"):
                return f"path must be inside {root}/"
        if self.prefix is not None or self.suffix is not None or self.max_length is not None:
            if not isinstance(value, str):
                return "value must be a string"
            if self.prefix is not None and not value.startswith(self.prefix):
                return f"value must start with {self.prefix!r}"
            if self.suffix is not None and not value.endswith(self.suffix):
                return f"value must end with {self.suffix!r}"
            if self.max_length is not None and len(value) > self.max_length:
                return f"value is longer than {self.max_length} characters"
        return None


class ToolScope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool: str
    constraints: dict[str, Constraint] = Field(default_factory=dict)
    max_calls: int | None = Field(None, ge=1)


class GrantRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(min_length=1, max_length=128)
    task: str = Field(min_length=1, max_length=500)
    scopes: list[ToolScope] = Field(min_length=1)
    ttl_seconds: int = Field(DEFAULT_TTL_SECONDS, ge=1, le=MAX_TTL_SECONDS)
    max_calls: int | None = Field(None, ge=1)

    def problems(self, registry: ToolRegistry) -> list[str]:
        """Check the request against the tool registry."""
        errors = []
        seen = set()
        for scope in self.scopes:
            if scope.tool in seen:
                errors.append(f"tool '{scope.tool}' is listed more than once")
            seen.add(scope.tool)
            tool = registry.get(scope.tool)
            if tool is None:
                errors.append(f"unknown tool '{scope.tool}'")
                continue
            for param in scope.constraints:
                if param not in tool.params:
                    errors.append(f"tool '{scope.tool}' has no argument '{param}'")
        return errors


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass
class Grant:
    id: str
    token_hash: str
    agent_id: str
    task: str
    scopes: dict[str, ToolScope]
    issued_at: float
    expires_at: float
    max_calls: int | None
    calls_used: int = 0
    calls_by_tool: dict[str, int] = field(default_factory=dict)
    revoked: bool = False

    @classmethod
    def issue(cls, request: GrantRequest, now: float) -> tuple["Grant", str]:
        """Create a grant. Returns it with the bearer token, which is shown once."""
        token = "ag_" + secrets.token_urlsafe(32)
        grant = cls(
            id="grt_" + uuid.uuid4().hex[:16],
            token_hash=hash_token(token),
            agent_id=request.agent_id,
            task=request.task,
            scopes={s.tool: s for s in request.scopes},
            issued_at=now,
            expires_at=now + request.ttl_seconds,
            max_calls=request.max_calls,
        )
        return grant, token

    def record_call(self, tool: str) -> None:
        self.calls_used += 1
        self.calls_by_tool[tool] = self.calls_by_tool.get(tool, 0) + 1

    def to_dict(self, now: float) -> dict[str, Any]:
        return {
            "grant_id": self.id,
            "agent_id": self.agent_id,
            "task": self.task,
            "scopes": [s.model_dump(exclude_none=True) for s in self.scopes.values()],
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "expired": now >= self.expires_at,
            "revoked": self.revoked,
            "max_calls": self.max_calls,
            "calls_used": self.calls_used,
            "calls_by_tool": dict(self.calls_by_tool),
        }
