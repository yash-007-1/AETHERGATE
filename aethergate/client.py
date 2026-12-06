"""Python client for AetherGate.

Agents use :class:`AgentClient` with their grant token::

    agent = AgentClient("https://gateway.internal", token)
    tools = agent.tools("anthropic")          # only the tools this grant allows
    result = agent.call("payments_refund", order_id="ORD-1002", amount=45.5)

Operators use :class:`AdminClient` with an admin key to issue and revoke grants.
"""

from __future__ import annotations

from typing import Any

import httpx

__all__ = [
    "AdminClient",
    "AetherGateError",
    "AgentClient",
    "CallDenied",
    "CallFailed",
    "GatewayHTTPError",
]


class AetherGateError(Exception):
    """Base class for errors raised by the client."""


class GatewayHTTPError(AetherGateError):
    def __init__(self, status: int, body: Any):
        super().__init__(f"HTTP {status}: {body}")
        self.status = status
        self.body = body


class _CallError(AetherGateError):
    def __init__(self, outcome: dict[str, Any]):
        super().__init__(f"{outcome.get('tool')}: {outcome.get('reason')}: {outcome.get('detail')}")
        self.outcome = outcome
        self.reason: str | None = outcome.get("reason")
        self.detail: str | None = outcome.get("detail")
        self.request_id: str | None = outcome.get("request_id")


class CallDenied(_CallError):
    """The grant does not allow this call. ``retry_after`` is set when rate limited."""

    @property
    def retry_after(self) -> float | None:
        return self.outcome.get("retry_after")


class CallFailed(_CallError):
    """The call was allowed but failed, in the gateway or in the tool (see ``stage``)."""

    @property
    def stage(self) -> str | None:
        return self.outcome.get("stage")


class _Base:
    def __init__(self, base_url: str, headers: dict[str, str], timeout: float, transport: Any):
        self._http = httpx.Client(base_url=base_url.rstrip("/"), headers=headers, timeout=timeout, transport=transport)

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> Any:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _json(self, method: str, path: str, **kwargs: Any) -> Any:
        res = self._http.request(method, path, **kwargs)
        try:
            body = res.json()
        except ValueError:
            body = res.text
        if res.status_code >= 400:
            raise GatewayHTTPError(res.status_code, body)
        return body


class AgentClient(_Base):
    def __init__(self, base_url: str, token: str, timeout: float = 60.0, transport: Any = None):
        super().__init__(base_url, {"Authorization": f"Bearer {token}"}, timeout, transport)

    def execute(self, tool: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        """Run a call and return the full outcome, whatever happened."""
        res = self._http.post("/v1/execute", json={"tool": tool, "args": args or {}})
        try:
            return res.json()
        except ValueError:
            raise GatewayHTTPError(res.status_code, res.text) from None

    def call(self, tool: str, **args: Any) -> Any:
        """Run a call and return its result. Raises CallDenied or CallFailed otherwise."""
        outcome = self.execute(tool, args)
        status = outcome.get("status")
        if status == "succeeded":
            return outcome.get("result")
        if status == "denied":
            raise CallDenied(outcome)
        if status == "failed":
            raise CallFailed(outcome)
        raise GatewayHTTPError(0, outcome)

    def grant(self) -> dict[str, Any]:
        return self._json("GET", "/v1/grant")

    def tools(self, format: str = "anthropic") -> list[dict[str, Any]]:
        """Tool definitions for only the tools this grant may call."""
        return self._json("GET", "/v1/grant/tools", params={"format": format})

    def delegate(self, **request: Any) -> dict[str, Any]:
        """Create a narrower grant for a sub-agent. The response includes its ``token``."""
        return self._json("POST", "/v1/grant/delegate", json=request)


class AdminClient(_Base):
    def __init__(self, base_url: str, admin_key: str, timeout: float = 30.0, transport: Any = None):
        super().__init__(base_url, {"Authorization": f"Bearer {admin_key}"}, timeout, transport)

    def issue_grant(self, **request: Any) -> dict[str, Any]:
        """Issue a grant. The response includes the one-time ``token``."""
        return self._json("POST", "/v1/grants", json=request)

    def revoke(self, grant_id: str) -> dict[str, Any]:
        return self._json("DELETE", f"/v1/grants/{grant_id}")

    def grant(self, grant_id: str) -> dict[str, Any]:
        return self._json("GET", f"/v1/grants/{grant_id}")

    def grants(self, **params: Any) -> list[dict[str, Any]]:
        return self._json("GET", "/v1/grants", params=params)

    def tools(self, format: str = "raw") -> list[dict[str, Any]]:
        return self._json("GET", "/v1/tools", params={"format": format})

    def metrics(self, window: str = "24h") -> dict[str, Any]:
        return self._json("GET", "/v1/metrics", params={"window": window})

    def audit(self, **params: Any) -> list[dict[str, Any]]:
        return self._json("GET", "/v1/audit", params=params)
