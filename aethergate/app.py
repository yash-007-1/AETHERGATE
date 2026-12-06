"""HTTP API for AetherGate."""

from __future__ import annotations

import hmac
import logging
import math
import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from importlib import resources
from typing import Any, Literal

import anyio
import anyio.to_thread
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from . import __version__, integrations, metrics
from .config import Settings
from .gateway import DelegationDenied, Gateway, GrantRequestError
from .grants import DelegationRequest, GrantRequest
from .store import AuditFilter, Store
from .tools import load_catalog

log = logging.getLogger("aethergate.api")

WINDOWS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
_WINDOW = re.compile(r"^(\d{1,6})([smhd])$")

DASHBOARD_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)


def parse_window(value: str) -> float | None:
    if value == "all":
        return None
    m = _WINDOW.match(value)
    if not m:
        raise HTTPException(422, "window must look like 15m, 1h, 24h, 7d or 'all'")
    return int(m.group(1)) * WINDOWS[m.group(2)]


MAX_ARGS_DEPTH = 32


def _check_json(value: Any, depth: int = 0) -> None:
    """Reject values JSON cannot round-trip (NaN, Infinity) and absurd nesting."""
    if depth > MAX_ARGS_DEPTH:
        raise ValueError(f"args are nested more than {MAX_ARGS_DEPTH} levels deep")
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("args may not contain NaN or Infinity")
    if isinstance(value, dict):
        for v in value.values():
            _check_json(v, depth + 1)
    elif isinstance(value, list):
        for v in value:
            _check_json(v, depth + 1)


class ExecuteRequest(BaseModel):
    tool: str = Field(min_length=1, max_length=64)
    args: dict[str, Any] = Field(default_factory=dict)

    @field_validator("args")
    @classmethod
    def _valid_json(cls, v: dict[str, Any]) -> dict[str, Any]:
        _check_json(v)
        return v


# -- middleware -------------------------------------------------------------------


class BodyLimitMiddleware:
    """Reject request bodies over ``max_bytes`` before they are parsed."""

    def __init__(self, app: ASGIApp, max_bytes: int):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        for name, value in scope.get("headers", []):
            if name == b"content-length":
                try:
                    too_big = int(value) > self.max_bytes
                except ValueError:
                    too_big = True
                if too_big:
                    await self._reject(send)
                    return
        received = 0
        responded = False

        async def limited_receive() -> Message:
            nonlocal received, responded
            if responded:
                return {"type": "http.disconnect"}
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    # Answer now and tell the app the client went away.
                    responded = True
                    await self._reject(send)
                    return {"type": "http.disconnect"}
            return message

        async def guarded_send(message: Message) -> None:
            if not responded:
                await send(message)

        try:
            await self.app(scope, limited_receive, guarded_send)
        except Exception:
            if not responded:
                raise
            # The app failed reading a body we cut off; the 413 is already sent.

    @staticmethod
    async def _reject(send: Send) -> None:
        body = b'{"detail":"request body too large"}'
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


class SecurityHeadersMiddleware:
    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path: str = scope["path"]
        is_ui = path == "/" or path.startswith("/static/")

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                headers += [
                    (b"x-content-type-options", b"nosniff"),
                    (b"referrer-policy", b"no-referrer"),
                    (b"x-frame-options", b"DENY"),
                ]
                if is_ui:
                    headers.append((b"content-security-policy", DASHBOARD_CSP.encode()))
                elif not path.startswith(("/docs", "/redoc", "/openapi.json")):
                    headers.append((b"cache-control", b"no-store"))
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_with_headers)


# -- app --------------------------------------------------------------------------


def build_gateway(settings: Settings) -> Gateway:
    store = Store.from_url(settings.database_url, settings.db_pool_size)
    if settings.production:
        store.check_schema()
    else:
        store.init_schema()
    tools_file = settings.effective_tools_file
    assert tools_file is not None
    catalog = load_catalog(tools_file, max_workers=settings.tool_workers)
    return Gateway(catalog, store, settings)


def create_app(settings: Settings | None = None, gateway: Gateway | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    gw = gateway or build_gateway(settings)
    admin_keys = [k.encode() for k in settings.effective_admin_keys]
    if not settings.admin_keys:
        log.warning("Using the development admin key 'dev-admin-key'. Never do this outside local development.")

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        # Sync endpoints run in a thread pool; size it so slow tools don't
        # starve health checks and admin calls.
        limiter = anyio.to_thread.current_default_thread_limiter()
        limiter.total_tokens = max(limiter.total_tokens, settings.tool_workers + 16)
        yield
        gw.close()

    app = FastAPI(
        title="AetherGate",
        version=__version__,
        description="Least-privilege gateway between AI agents and the tools they call.",
        lifespan=lifespan,
        docs_url="/docs" if settings.effective_docs_enabled else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.effective_docs_enabled else None,
    )
    app.state.gateway = gw
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(BodyLimitMiddleware, max_bytes=settings.max_body_bytes)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(_request: Request, exc: RequestValidationError) -> JSONResponse:
        # Leave out the offending input: it may be large, sensitive, or not
        # representable as JSON at all (NaN).
        errors = [{"loc": list(e.get("loc", ())), "msg": e.get("msg"), "type": e.get("type")} for e in exc.errors()]
        return JSONResponse({"detail": errors}, status_code=422)

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception) -> JSONResponse:
        log.exception("unhandled error", extra={"path": request.url.path})
        return JSONResponse({"detail": "internal error"}, status_code=500)

    def bearer(authorization: str | None) -> str | None:
        if authorization and authorization[:7].lower() == "bearer ":
            return authorization[7:].strip() or None
        return None

    def require_admin(authorization: str | None = Header(None), x_admin_key: str | None = Header(None)) -> None:
        presented = x_admin_key or bearer(authorization)
        if presented:
            given = presented.encode()
            # Compare against every key so timing does not reveal which matched.
            if sum(hmac.compare_digest(given, k) for k in admin_keys):
                return
        raise HTTPException(401, "missing or invalid admin key", headers={"WWW-Authenticate": "Bearer"})

    admin = [Depends(require_admin)]

    # -- public ---------------------------------------------------------------------

    static_dir = resources.files("aethergate").joinpath("static")
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def dashboard() -> str:
        return static_dir.joinpath("index.html").read_text()

    @app.get("/healthz", tags=["health"])
    def healthz() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.get("/readyz", tags=["health"])
    def readyz() -> JSONResponse:
        try:
            gw.store.ping()
        except Exception:
            log.exception("readiness check failed")
            return JSONResponse({"status": "unavailable"}, status_code=503)
        return JSONResponse({"status": "ready"})

    # -- agent API ------------------------------------------------------------------

    def status_for(stage: str, reason: str | None) -> int:
        if stage == "complete":
            return 200
        if stage == "policy":
            return {"missing_token": 401, "invalid_token": 401, "rate_limited": 429}.get(reason or "", 403)
        if stage == "gateway":
            return 422
        return 504 if reason == "timeout" else 502

    @app.post("/v1/execute", tags=["agent"])
    def execute(body: ExecuteRequest, authorization: str | None = Header(None)) -> JSONResponse:
        """Run a tool call with the grant token in ``Authorization: Bearer``."""
        outcome = gw.execute(bearer(authorization), body.tool, body.args)
        headers = {"X-Request-ID": outcome.request_id}
        if outcome.retry_after is not None:
            headers["Retry-After"] = str(max(1, int(outcome.retry_after + 0.999)))
        return JSONResponse(outcome.to_dict(), status_code=status_for(outcome.stage, outcome.reason), headers=headers)

    def agent_chain(authorization: str | None) -> list[Any]:
        chain = gw.resolve(bearer(authorization))
        if not chain:
            raise HTTPException(401, "missing or invalid grant token", headers={"WWW-Authenticate": "Bearer"})
        return chain

    @app.get("/v1/grant", tags=["agent"])
    def my_grant(authorization: str | None = Header(None)) -> dict[str, Any]:
        """The presented grant, and the tools it can actually use after its ancestors' limits."""
        chain = agent_chain(authorization)
        now = gw.clock()
        return {
            **chain[0].to_dict(now),
            "active": all(g.is_active(now) for g in chain),
            "usable_tools": [t.name for t in integrations.tools_for_grant(gw.catalog, chain)],
        }

    @app.get("/v1/grant/tools", tags=["agent"])
    def my_tools(
        format: Literal["anthropic", "openai", "mcp", "raw"] = "anthropic",
        authorization: str | None = Header(None),
    ) -> list[dict[str, Any]]:
        """Tool definitions for only the tools this grant may call, ready to pass to an LLM."""
        chain = agent_chain(authorization)
        return integrations.render(integrations.tools_for_grant(gw.catalog, chain), format)

    @app.post("/v1/grant/delegate", status_code=201, tags=["agent"])
    def delegate(request: DelegationRequest, authorization: str | None = Header(None)) -> dict[str, Any]:
        """Issue a narrower grant for a sub-agent. Requires ``can_delegate`` on the presented grant."""
        try:
            child, token = gw.delegate(bearer(authorization), request)
        except DelegationDenied as exc:
            code = 401 if exc.reason == "invalid_token" else 403
            raise HTTPException(code, {"reason": exc.reason, "detail": exc.detail}) from None
        except GrantRequestError as exc:
            raise HTTPException(400, {"problems": exc.problems}) from None
        return {**child.to_dict(gw.clock()), "token": token}

    # -- admin API ------------------------------------------------------------------

    @app.post("/v1/grants", status_code=201, dependencies=admin, tags=["admin"])
    def issue_grant(request: GrantRequest) -> dict[str, Any]:
        """Issue a grant. The token is returned once and only its hash is stored."""
        try:
            grant, token = gw.issue_grant(request)
        except GrantRequestError as exc:
            raise HTTPException(400, {"problems": exc.problems}) from None
        return {**grant.to_dict(gw.clock()), "token": token}

    @app.get("/v1/grants", dependencies=admin, tags=["admin"])
    def list_grants(
        agent_id: str | None = None,
        active: bool | None = None,
        limit: int = Query(50, ge=1, le=500),
        offset: int = Query(0, ge=0),
    ) -> list[dict[str, Any]]:
        now = gw.clock()
        return [g.to_dict(now) for g in gw.store.list_grants(now, agent_id, active, limit, offset)]

    @app.get("/v1/grants/{grant_id}", dependencies=admin, tags=["admin"])
    def get_grant(grant_id: str) -> dict[str, Any]:
        grant = gw.store.get_grant(grant_id)
        if grant is None:
            raise HTTPException(404, "grant not found")
        return grant.to_dict(gw.clock())

    @app.delete("/v1/grants/{grant_id}", dependencies=admin, tags=["admin"])
    def revoke_grant(grant_id: str) -> dict[str, Any]:
        """Revoke a grant and every grant delegated from it."""
        revoked = gw.revoke(grant_id)
        if revoked is None:
            raise HTTPException(404, "grant not found")
        return {"grant_id": grant_id, "revoked": revoked}

    @app.get("/v1/tools", dependencies=admin, tags=["admin"])
    def list_tools(format: Literal["anthropic", "openai", "mcp", "raw"] = "raw") -> list[dict[str, Any]]:
        return integrations.render(list(gw.catalog), format)

    @app.get("/v1/audit", dependencies=admin, tags=["admin"])
    def audit(
        grant_id: str | None = None,
        agent_id: str | None = None,
        tool: str | None = None,
        decision: Literal["allowed", "denied"] | None = None,
        outcome: Literal["succeeded", "gateway_failure", "downstream_failure"] | None = None,
        window: str = "all",
        before_id: int | None = None,
        limit: int = Query(100, ge=1, le=1000),
    ) -> list[dict[str, Any]]:
        """Audit log, newest first. Page with ``before_id`` set to the last ``id`` you received."""
        seconds = parse_window(window)
        since = gw.clock() - seconds if seconds else None
        f = AuditFilter(grant_id, agent_id, tool, decision, outcome, since, before_id)
        return gw.store.audit(f, limit)

    @app.get("/v1/metrics", dependencies=admin, tags=["admin"])
    def get_metrics(window: str = "24h") -> dict[str, Any]:
        """Call funnel and rates. Each rate uses its own denominator; empty ones are null."""
        seconds = parse_window(window)
        now = gw.clock()
        return {
            "window": window,
            "since": now - seconds if seconds else None,
            "active_grants": gw.store.count_active_grants(now),
            **metrics.summarise(gw.call_counts(seconds)),
        }

    @app.get("/v1/metrics/prometheus", dependencies=admin, tags=["admin"], response_class=PlainTextResponse)
    def prometheus() -> PlainTextResponse:
        text = metrics.prometheus(gw.call_counts(None), gw.store.count_active_grants(gw.clock()))
        return PlainTextResponse(text, media_type="text/plain; version=0.0.4")

    return app


def app_from_env() -> FastAPI:
    """Factory for ``uvicorn --factory aethergate.app:app_from_env``."""
    from .logging_setup import configure

    settings = Settings.from_env()
    configure(settings.log_format, settings.log_level)
    return create_app(settings)
