"""HTTP API for AetherGate."""

from __future__ import annotations

import hmac
import logging
import os
from importlib import resources
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from .demo_tools import default_registry
from .gateway import Gateway, GrantRequestError
from .grants import GrantRequest

log = logging.getLogger("aethergate")

DEV_ADMIN_KEY = "dev-admin-key"

# HTTP status for each outcome, keyed by the stage where the call ended.
STATUS_CODES = {"complete": 200, "policy": 403, "gateway": 422, "downstream": 502}


class ExecuteRequest(BaseModel):
    tool: str = Field(min_length=1)
    args: dict[str, Any] = Field(default_factory=dict)


def create_app(gateway: Gateway | None = None, admin_key: str | None = None, seed_demo: bool = False) -> FastAPI:
    gateway = gateway or Gateway(default_registry())
    admin_key = admin_key or os.environ.get("AETHERGATE_ADMIN_KEY") or DEV_ADMIN_KEY
    if admin_key == DEV_ADMIN_KEY:
        log.warning("Using the development admin key; set AETHERGATE_ADMIN_KEY outside local development.")

    app = FastAPI(title="AetherGate", version="0.1.0", description="Least-privilege gateway for AI agent tool calls.")
    app.state.gateway = gateway

    def require_admin(x_admin_key: str | None = Header(None)) -> None:
        if not x_admin_key or not hmac.compare_digest(x_admin_key, admin_key):
            raise HTTPException(401, "missing or invalid X-Admin-Key")

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def dashboard() -> str:
        return resources.files("aethergate").joinpath("static/dashboard.html").read_text()

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok"}

    @app.get("/tools")
    def tools() -> list[dict]:
        return gateway.registry.describe()

    @app.get("/metrics")
    def metrics() -> dict:
        return gateway.metrics_snapshot()

    @app.post("/grants", status_code=201, dependencies=[Depends(require_admin)])
    def issue_grant(request: GrantRequest) -> dict:
        try:
            grant, token = gateway.issue_grant(request)
        except GrantRequestError as exc:
            raise HTTPException(400, {"problems": exc.problems})
        return {**grant.to_dict(gateway.clock()), "token": token}

    @app.get("/grants/{grant_id}", dependencies=[Depends(require_admin)])
    def get_grant(grant_id: str) -> dict:
        grant = gateway.get_grant(grant_id)
        if grant is None:
            raise HTTPException(404, "grant not found")
        return grant.to_dict(gateway.clock())

    @app.delete("/grants/{grant_id}", dependencies=[Depends(require_admin)])
    def revoke_grant(grant_id: str) -> dict:
        if not gateway.revoke_grant(grant_id):
            raise HTTPException(404, "grant not found")
        return {"grant_id": grant_id, "revoked": True}

    @app.get("/audit", dependencies=[Depends(require_admin)])
    def audit(limit: int = Query(100, ge=1, le=1000)) -> list[dict]:
        return list(gateway.audit)[-limit:][::-1]

    @app.post("/execute")
    def execute(body: ExecuteRequest, authorization: str | None = Header(None)) -> JSONResponse:
        token = None
        if authorization and authorization.lower().startswith("bearer "):
            token = authorization[7:].strip() or None
        outcome = gateway.execute(token, body.tool, body.args)
        return JSONResponse(outcome.to_dict(), status_code=STATUS_CODES[outcome.stage])

    if seed_demo:
        from .demo import seed

        seed(gateway)

    return app
