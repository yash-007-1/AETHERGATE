"""Task-scoped grants: least-privilege credentials issued to an agent for one task.

A grant names exactly which tools an agent may call, optional limits on each
tool's arguments, call budgets, a rate limit and an expiry. Nothing outside the
grant is allowed: there are no wildcards and no role-wide permissions.

A grant may be *delegated* to a sub-agent. The child grant can only narrow what
its parent allows: every call is checked against the child and every ancestor,
and spends the budget of each.
"""

from __future__ import annotations

import hashlib
import posixpath
import re
import secrets
import uuid
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .tools import TOOL_NAME, ToolCatalog

Scalar = str | int | float | bool

TOKEN_PREFIX = "ag_"  # noqa: S105 - a prefix, not a secret


class Constraint(BaseModel):
    """Limits on one top-level argument. Every limit that is set must hold."""

    model_config = ConfigDict(extra="forbid")

    allowed_values: list[Scalar] | None = Field(None, min_length=1, max_length=1000)
    min: float | None = None
    max: float | None = None
    prefix: str | None = None
    suffix: str | None = None
    path_prefix: str | None = Field(None, pattern=r"^/")
    max_length: int | None = Field(None, ge=0)

    @model_validator(mode="after")
    def _check(self) -> Constraint:
        if all(v is None for v in self.model_dump().values()):
            raise ValueError("constraint must set at least one limit")
        if self.min is not None and self.max is not None and self.min > self.max:
            raise ValueError("min must not exceed max")
        return self

    def violation(self, value: Any) -> str | None:
        """Why ``value`` breaks this constraint, or None if it satisfies it."""
        if self.allowed_values is not None and not any(_equal(value, a) for a in self.allowed_values):
            return f"value {value!r} is not in the allowed set"
        if self.min is not None or self.max is not None:
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                return "value must be a number"
            if value != value:  # NaN compares false with everything
                return "value must be a number"
            if self.min is not None and value < self.min:
                return f"value {value} is below the minimum {self.min:g}"
            if self.max is not None and value > self.max:
                return f"value {value} exceeds the maximum {self.max:g}"
        if any(v is not None for v in (self.prefix, self.suffix, self.max_length, self.path_prefix)):
            if not isinstance(value, str):
                return "value must be a string"
            if self.prefix is not None and not value.startswith(self.prefix):
                return f"value must start with {self.prefix!r}"
            if self.suffix is not None and not value.endswith(self.suffix):
                return f"value must end with {self.suffix!r}"
            if self.max_length is not None and len(value) > self.max_length:
                return f"value is longer than {self.max_length} characters"
            if self.path_prefix is not None:
                # A plain string prefix is bypassable with "/reports/../secrets".
                # Require a normalised absolute path inside the directory.
                if "\x00" in value or not value.startswith("/") or posixpath.normpath(value) != value:
                    return "path must be absolute and normalised (no '..', '.' or '//')"
                root = self.path_prefix.rstrip("/")
                if value != root and not value.startswith(root + "/"):
                    return f"path must be inside {root or '/'}"
        return None


def _equal(a: Any, b: Any) -> bool:
    """Strict equality: 1 equals 1.0, but True is not 1 and "1" is not 1."""

    def is_num(x: Any) -> bool:
        return isinstance(x, (int, float)) and not isinstance(x, bool)

    if is_num(a) and is_num(b):
        return bool(a == b)
    return type(a) is type(b) and a == b


class ToolScope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool: str = Field(pattern=TOOL_NAME.pattern)
    constraints: dict[str, Constraint] = Field(default_factory=dict)
    max_calls: int | None = Field(None, ge=1)


class _GrantBase(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(min_length=1, max_length=128, pattern=r"^[\w.@:/-]+$")
    task: str = Field(min_length=1, max_length=1000)
    scopes: list[ToolScope] = Field(min_length=1, max_length=100)
    ttl_seconds: int = Field(900, ge=1)
    max_calls: int | None = Field(None, ge=1)
    rate_limit_per_minute: int | None = Field(None, ge=1, le=100_000)
    can_delegate: bool = False

    def problems(self, catalog: ToolCatalog) -> list[str]:
        """Check the request against the tool catalog."""
        errors = []
        seen: set[str] = set()
        for scope in self.scopes:
            if scope.tool in seen:
                errors.append(f"tool '{scope.tool}' is listed more than once")
            seen.add(scope.tool)
            spec = catalog.get(scope.tool)
            if spec is None:
                errors.append(f"unknown tool '{scope.tool}'")
                continue
            for param in scope.constraints:
                if param not in spec.param_names:
                    errors.append(f"tool '{scope.tool}' has no argument '{param}'")
        return errors


class GrantRequest(_GrantBase):
    """Issued by an operator."""

    metadata: dict[str, str] = Field(default_factory=dict, max_length=20)


class DelegationRequest(_GrantBase):
    """Issued by an agent holding a grant with ``can_delegate``, for a sub-agent."""


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_token() -> str:
    return TOKEN_PREFIX + secrets.token_urlsafe(32)


def new_grant_id() -> str:
    return "grt_" + uuid.uuid4().hex


_TOKEN_SHAPE = re.compile(r"^ag_[A-Za-z0-9_-]{20,100}$")


def looks_like_token(token: str) -> bool:
    return bool(_TOKEN_SHAPE.match(token))


@dataclass
class Grant:
    id: str
    agent_id: str
    task: str
    scopes: dict[str, ToolScope]
    issued_at: float
    expires_at: float
    parent_id: str | None = None
    depth: int = 0
    max_calls: int | None = None
    calls_used: int = 0
    calls_by_tool: dict[str, int] = field(default_factory=dict)
    rate_limit_per_minute: int | None = None
    bucket_tokens: float | None = None
    bucket_updated_at: float | None = None
    can_delegate: bool = False
    revoked_at: float | None = None
    created_by: str = "admin"
    metadata: dict[str, str] = field(default_factory=dict)

    def is_active(self, now: float) -> bool:
        return self.revoked_at is None and now < self.expires_at

    def to_dict(self, now: float) -> dict[str, Any]:
        return {
            "grant_id": self.id,
            "parent_id": self.parent_id,
            "depth": self.depth,
            "agent_id": self.agent_id,
            "task": self.task,
            "scopes": [s.model_dump(exclude_none=True) for s in self.scopes.values()],
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "active": self.is_active(now),
            "revoked_at": self.revoked_at,
            "max_calls": self.max_calls,
            "calls_used": self.calls_used,
            "calls_by_tool": dict(self.calls_by_tool),
            "rate_limit_per_minute": self.rate_limit_per_minute,
            "can_delegate": self.can_delegate,
            "created_by": self.created_by,
            "metadata": dict(self.metadata),
        }
