"""The gateway: checks every agent tool call against its grant chain, then runs it."""

from __future__ import annotations

import hashlib
import json
import logging
import time
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass
from typing import Any

from . import policy
from .config import Settings
from .grants import DelegationRequest, Grant, GrantRequest, hash_token, looks_like_token, new_grant_id, new_token
from .store import Store, canonical_json
from .tools import ToolCatalog, ToolError

log = logging.getLogger("aethergate.gateway")

UNKNOWN_TOOL = "(unknown)"


class GrantRequestError(ValueError):
    def __init__(self, problems: list[str]):
        super().__init__("; ".join(problems))
        self.problems = problems


class DelegationDenied(Exception):
    def __init__(self, reason: str, detail: str):
        super().__init__(detail)
        self.reason = reason
        self.detail = detail


@dataclass
class Outcome:
    request_id: str
    tool: str
    status: str  # denied | failed | succeeded
    stage: str  # policy | gateway | downstream | complete
    reason: str | None = None
    detail: str | None = None
    result: Any = None
    grant_id: str | None = None
    agent_id: str | None = None
    duration_ms: float = 0.0
    retry_after: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class Gateway:
    def __init__(
        self,
        catalog: ToolCatalog,
        store: Store,
        settings: Settings | None = None,
        clock: Callable[[], float] = time.time,
    ):
        self.catalog = catalog
        self.store = store
        self.settings = settings or Settings()
        self.clock = clock

    def close(self) -> None:
        self.catalog.close()
        self.store.close()

    # -- grants -------------------------------------------------------------------

    def _check_request(self, request: GrantRequest | DelegationRequest) -> None:
        problems = request.problems(self.catalog)
        if request.ttl_seconds > self.settings.max_grant_ttl_seconds:
            problems.append(f"ttl_seconds may not exceed {self.settings.max_grant_ttl_seconds}")
        if problems:
            raise GrantRequestError(problems)

    def issue_grant(self, request: GrantRequest, created_by: str = "admin") -> tuple[Grant, str]:
        self._check_request(request)
        now = self.clock()
        grant = Grant(
            id=new_grant_id(),
            agent_id=request.agent_id,
            task=request.task,
            scopes={s.tool: s for s in request.scopes},
            issued_at=now,
            expires_at=now + request.ttl_seconds,
            max_calls=request.max_calls,
            rate_limit_per_minute=request.rate_limit_per_minute,
            can_delegate=request.can_delegate,
            created_by=created_by,
            metadata=dict(request.metadata),
        )
        token = new_token()
        self.store.insert_grant(grant, hash_token(token))
        log.info("grant issued", extra={"grant_id": grant.id, "agent_id": grant.agent_id})
        return grant, token

    def resolve(self, token: str | None) -> list[Grant]:
        if not token or not looks_like_token(token):
            return []
        return self.store.resolve(hash_token(token))

    def delegate(self, token: str | None, request: DelegationRequest) -> tuple[Grant, str]:
        """Issue a child grant that can do no more than the presented grant."""
        chain = self.resolve(token)
        if not chain:
            raise DelegationDenied("invalid_token", "grant token is not recognised")
        parent, now = chain[0], self.clock()
        for g in chain:
            if g.revoked_at is not None:
                raise DelegationDenied("revoked", f"grant {g.id} was revoked")
            if now >= g.expires_at:
                raise DelegationDenied("expired", f"grant {g.id} has expired")
        if not parent.can_delegate:
            raise DelegationDenied("delegation_not_allowed", f"grant {parent.id} may not delegate")
        if parent.depth + 1 > self.settings.max_delegation_depth:
            raise DelegationDenied(
                "delegation_too_deep", f"delegation is limited to {self.settings.max_delegation_depth} levels"
            )
        if self.store.count_children(parent.id) >= self.settings.max_delegations_per_grant:
            raise DelegationDenied(
                "delegation_limit",
                f"grant {parent.id} has reached {self.settings.max_delegations_per_grant} delegations",
            )
        outside = [s.tool for s in request.scopes if s.tool not in parent.scopes]
        if outside:
            raise DelegationDenied("tool_not_in_scope", f"grant {parent.id} does not cover {outside}")
        self._check_request(request)

        child = Grant(
            id=new_grant_id(),
            parent_id=parent.id,
            depth=parent.depth + 1,
            agent_id=request.agent_id,
            task=request.task,
            scopes={s.tool: s for s in request.scopes},
            issued_at=now,
            # A child never outlives its parent.
            expires_at=min(now + request.ttl_seconds, parent.expires_at),
            max_calls=request.max_calls,
            rate_limit_per_minute=request.rate_limit_per_minute,
            can_delegate=request.can_delegate,
            created_by=f"grant:{parent.id}",
        )
        child_token = new_token()
        self.store.insert_grant(child, hash_token(child_token))
        log.info("grant delegated", extra={"grant_id": child.id, "parent_id": parent.id, "agent_id": child.agent_id})
        return child, child_token

    def revoke(self, grant_id: str) -> list[str] | None:
        revoked = self.store.revoke(grant_id, self.clock())
        if revoked:
            log.info("grant revoked", extra={"grant_id": grant_id, "cascade": len(revoked) - 1})
        return revoked

    # -- execution ------------------------------------------------------------------

    def _audit_args(self, args: dict[str, Any]) -> tuple[str | None, Any]:
        mode = self.settings.audit_args
        if mode == "none":
            return None, None
        digest = hashlib.sha256(canonical_json(args).encode()).hexdigest()
        return digest, (args if mode == "full" else None)

    def execute(self, token: str | None, tool_name: str, args: dict[str, Any]) -> Outcome:
        started = time.perf_counter()
        rid = "req_" + uuid.uuid4().hex
        now = self.clock()
        token_hash = hash_token(token) if token and looks_like_token(token) else None

        # Record unknown names under one label: callers choose the name, and
        # each distinct value would otherwise become its own metrics series.
        audit_tool = tool_name if tool_name in self.catalog else UNKNOWN_TOOL
        decision, chain = self.store.authorize(
            request_id=rid,
            token_hash=token_hash,
            tool=tool_name,
            audit_tool=audit_tool,
            args=args,
            now=now,
            decide=lambda c: policy.evaluate(c, tool_name, args, now),
            spend=lambda c: policy.spend(c, tool_name, now),
            audit_args=self._audit_args(args),
            missing_token=not token,
        )
        leaf = chain[0] if chain else None
        ids = {"grant_id": leaf.id if leaf else None, "agent_id": leaf.agent_id if leaf else None}

        def elapsed() -> float:
            return round((time.perf_counter() - started) * 1000, 3)

        if not decision.allowed:
            outcome = Outcome(
                rid,
                tool_name,
                "denied",
                "policy",
                decision.reason,
                decision.detail,
                duration_ms=elapsed(),
                retry_after=decision.retry_after,
                **ids,
            )
            self._log(outcome)
            return outcome

        outcome = self._run(rid, tool_name, args, ids)
        outcome.duration_ms = elapsed()
        executed = outcome.stage in ("downstream", "complete")
        db_outcome = {"complete": "succeeded", "gateway": "gateway_failure", "downstream": "downstream_failure"}
        try:
            self.store.finish(
                rid, db_outcome[outcome.stage], executed, outcome.reason, outcome.detail, outcome.duration_ms
            )
        except Exception:
            # The call already happened; report it even if the audit update failed.
            log.exception("could not record call outcome", extra={"request_id": rid})
        self._log(outcome)
        return outcome

    def _run(self, rid: str, tool_name: str, args: dict[str, Any], ids: dict[str, Any]) -> Outcome:
        spec = self.catalog.get(tool_name)
        if spec is None:
            # The grant names a tool that has since been removed from the catalog.
            return Outcome(
                rid,
                tool_name,
                "failed",
                "gateway",
                "tool_unavailable",
                f"tool '{tool_name}' is not in the catalog",
                **ids,
            )
        errors = spec.validate(args)
        if errors:
            return Outcome(rid, tool_name, "failed", "gateway", "invalid_arguments", "; ".join(errors[:10]), **ids)

        timeout = spec.timeout_seconds or self.settings.tool_timeout_seconds
        try:
            result = spec.backend.call(args, timeout)
            size = len(json.dumps(result, allow_nan=False).encode())
        except ToolError as exc:
            return Outcome(rid, tool_name, "failed", "downstream", exc.reason, exc.detail, **ids)
        except (TypeError, ValueError) as exc:
            return Outcome(
                rid,
                tool_name,
                "failed",
                "downstream",
                "invalid_result",
                f"tool returned a result that is not JSON: {exc}",
                **ids,
            )
        except Exception as exc:  # a crashing backend is still a downstream failure
            log.exception("tool backend crashed", extra={"tool": tool_name, "request_id": rid})
            return Outcome(rid, tool_name, "failed", "downstream", "tool_crashed", type(exc).__name__, **ids)
        if size > self.settings.max_result_bytes:
            return Outcome(
                rid,
                tool_name,
                "failed",
                "downstream",
                "result_too_large",
                f"result is {size} bytes; the limit is {self.settings.max_result_bytes}",
                **ids,
            )
        return Outcome(rid, tool_name, "succeeded", "complete", result=result, **ids)

    def _log(self, o: Outcome) -> None:
        log.info(
            "tool call %s",
            o.status,
            extra={k: v for k, v in o.to_dict().items() if k not in ("result", "detail")},
        )

    # -- metrics --------------------------------------------------------------------

    def call_counts(self, window_seconds: float | None = None) -> list[dict[str, Any]]:
        since = self.clock() - window_seconds if window_seconds else None
        return self.store.call_counts(since)
