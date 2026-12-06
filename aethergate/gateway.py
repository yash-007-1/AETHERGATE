"""The gateway: checks every agent tool call against its grant, then runs it."""

from __future__ import annotations

import threading
import time
import uuid
from collections import deque
from dataclasses import asdict, dataclass
from typing import Any, Callable

from . import policy
from .grants import Grant, GrantRequest, hash_token
from .metrics import Metrics
from .tools import ToolError, ToolRegistry


class GrantRequestError(ValueError):
    def __init__(self, problems: list[str]):
        super().__init__("; ".join(problems))
        self.problems = problems


@dataclass
class Outcome:
    request_id: str
    tool: str
    status: str  # "denied" | "failed" | "succeeded"
    stage: str  # "policy" | "gateway" | "downstream" | "complete"
    reason: str | None = None
    detail: str | None = None
    result: Any = None
    grant_id: str | None = None
    agent_id: str | None = None
    duration_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class Gateway:
    def __init__(
        self,
        registry: ToolRegistry,
        clock: Callable[[], float] = time.time,
        audit_size: int = 1000,
    ):
        self.registry = registry
        self.clock = clock
        self.metrics = Metrics()
        self.audit: deque[dict[str, Any]] = deque(maxlen=audit_size)
        self._grants: dict[str, Grant] = {}
        self._by_token: dict[str, str] = {}
        self._lock = threading.Lock()

    # -- grants ---------------------------------------------------------------

    def issue_grant(self, request: GrantRequest) -> tuple[Grant, str]:
        problems = request.problems(self.registry)
        if problems:
            raise GrantRequestError(problems)
        grant, token = Grant.issue(request, self.clock())
        with self._lock:
            self._grants[grant.id] = grant
            self._by_token[grant.token_hash] = grant.id
        return grant, token

    def get_grant(self, grant_id: str) -> Grant | None:
        return self._grants.get(grant_id)

    def revoke_grant(self, grant_id: str) -> bool:
        with self._lock:
            grant = self._grants.get(grant_id)
            if grant is None:
                return False
            grant.revoked = True
            return True

    def metrics_snapshot(self) -> dict[str, Any]:
        with self._lock:
            return self.metrics.snapshot()

    # -- execution ------------------------------------------------------------

    def execute(self, token: str | None, tool_name: str, args: dict[str, Any]) -> Outcome:
        started = time.perf_counter()
        outcome = self._execute(token, tool_name, args)
        outcome.duration_ms = round((time.perf_counter() - started) * 1000, 3)
        self.audit.append({"ts": self.clock(), **outcome.to_dict(), "result": None})
        return outcome

    def _execute(self, token: str | None, tool_name: str, args: dict[str, Any]) -> Outcome:
        rid = "req_" + uuid.uuid4().hex[:12]

        # Policy check and budget use happen under one lock so concurrent
        # calls cannot both spend the last unit of a grant's budget.
        with self._lock:
            self.metrics.attempted(tool_name)
            grant = self._grants.get(self._by_token.get(hash_token(token), "")) if token else None
            decision = policy.evaluate(grant, bool(token), tool_name, args, self.clock())
            if not decision.allowed:
                self.metrics.denied(tool_name, decision.reason)
                return Outcome(
                    rid, tool_name, "denied", "policy", decision.reason, decision.detail,
                    grant_id=grant.id if grant else None,
                    agent_id=grant.agent_id if grant else None,
                )
            grant.record_call(tool_name)
            self.metrics.allowed(tool_name)

        base = {"grant_id": grant.id, "agent_id": grant.agent_id}
        tool = self.registry.get(tool_name)
        errors = tool.validate(args) if tool else [f"tool '{tool_name}' is not registered"]
        if errors:
            with self._lock:
                self.metrics.gateway_failure(tool_name)
            return Outcome(rid, tool_name, "failed", "gateway", "invalid_arguments", "; ".join(errors), **base)

        with self._lock:
            self.metrics.executed(tool_name)
        try:
            result = tool.handler(**args)
        except ToolError as exc:
            reason, detail = "tool_error", str(exc)
        except Exception as exc:  # a crashing tool is still a downstream failure
            reason, detail = "tool_crashed", f"{type(exc).__name__}: {exc}"
        else:
            with self._lock:
                self.metrics.succeeded(tool_name)
            return Outcome(rid, tool_name, "succeeded", "complete", result=result, **base)

        with self._lock:
            self.metrics.downstream_failure(tool_name)
        return Outcome(rid, tool_name, "failed", "downstream", reason, detail, **base)
