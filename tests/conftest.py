"""Shared fixtures.

Storage-backed tests run on SQLite, and also on PostgreSQL when
``AETHERGATE_TEST_POSTGRES_URL`` is set (CI sets it).
"""

from __future__ import annotations

import os
import threading
import time

import pytest
import uvicorn
from fastapi.testclient import TestClient

from aethergate.app import create_app
from aethergate.config import Settings, demo_catalog_path
from aethergate.gateway import Gateway
from aethergate.grants import GrantRequest, ToolScope
from aethergate.store import Store, metadata
from aethergate.tools import load_catalog

POSTGRES_URL = os.environ.get("AETHERGATE_TEST_POSTGRES_URL")
BACKENDS = ["sqlite"] + (["postgres"] if POSTGRES_URL else [])

ADMIN_KEY = "test-admin-key-0123456789abcdefghijklmnop"
ADMIN = {"X-Admin-Key": ADMIN_KEY}


class Clock:
    def __init__(self, now: float = 1_700_000_000.0):
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture(params=BACKENDS)
def db_url(request, tmp_path):
    if request.param == "sqlite":
        yield f"sqlite:///{tmp_path / 'test.db'}"
        return
    store = Store.from_url(POSTGRES_URL)
    metadata.drop_all(store.engine)
    store.close()
    yield POSTGRES_URL
    store = Store.from_url(POSTGRES_URL)
    metadata.drop_all(store.engine)
    store.close()


@pytest.fixture
def store(db_url):
    s = Store.from_url(db_url)
    s.init_schema()
    yield s
    s.close()


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def settings(db_url):
    return Settings(database_url=db_url, admin_keys=(ADMIN_KEY,))


@pytest.fixture
def gateway(store, settings, clock):
    gw = Gateway(load_catalog(demo_catalog_path()), store, settings, clock=clock)
    yield gw
    gw.catalog.close()


@pytest.fixture
def client(gateway, settings):
    with TestClient(create_app(settings, gateway)) as c:
        yield c


@pytest.fixture
def live_server(gateway, settings):
    """The app served by uvicorn on a free local port, for end-to-end HTTP tests."""
    config = uvicorn.Config(create_app(settings, gateway), host="127.0.0.1", port=0, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started:
        if time.monotonic() > deadline:
            raise RuntimeError("server did not start")
        time.sleep(0.01)
    port = server.servers[0].sockets[0].getsockname()[1]
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(timeout=10)


def issue(gw: Gateway, *scopes: ToolScope, **kw):
    kw.setdefault("agent_id", "agent-1")
    kw.setdefault("task", "test task")
    return gw.issue_grant(GrantRequest(scopes=list(scopes), **kw))
