"""Persistent storage for grants, per-tool usage and the audit log.

Works with SQLite (single node) and PostgreSQL (one or more nodes). Budget and
rate-limit checks for a call run in one transaction that locks the grant and
its ancestors, so concurrent calls, even from different worker processes,
cannot overspend a grant.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    Float,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    String,
    Table,
    Text,
    and_,
    create_engine,
    delete,
    event,
    func,
    insert,
    inspect,
    or_,
    select,
    update,
)
from sqlalchemy.engine import Connection, Engine, make_url
from sqlalchemy.exc import DBAPIError

from .grants import Grant, ToolScope
from .policy import Decision

SCHEMA_VERSION = "1"

metadata = MetaData()

meta_table = Table(
    "aethergate_meta",
    metadata,
    Column("key", String(64), primary_key=True),
    Column("value", String(256), nullable=False),
)

grants_table = Table(
    "grants",
    metadata,
    Column("id", String(40), primary_key=True),
    Column("token_hash", String(64), nullable=False, unique=True),
    Column("parent_id", String(40), ForeignKey("grants.id"), nullable=True, index=True),
    Column("depth", Integer, nullable=False, default=0),
    Column("agent_id", String(128), nullable=False, index=True),
    Column("task", Text, nullable=False),
    Column("scopes", JSON, nullable=False),
    Column("meta", JSON, nullable=False),
    Column("issued_at", Float, nullable=False),
    Column("expires_at", Float, nullable=False, index=True),
    Column("max_calls", Integer, nullable=True),
    Column("calls_used", Integer, nullable=False, default=0),
    Column("rate_limit_per_minute", Integer, nullable=True),
    Column("bucket_tokens", Float, nullable=True),
    Column("bucket_updated_at", Float, nullable=True),
    Column("can_delegate", Boolean, nullable=False, default=False),
    Column("revoked_at", Float, nullable=True),
    Column("created_by", String(64), nullable=False),
)

usage_table = Table(
    "grant_tool_usage",
    metadata,
    Column("grant_id", String(40), ForeignKey("grants.id"), primary_key=True),
    Column("tool", String(64), primary_key=True),
    Column("calls", Integer, nullable=False),
)

audit_table = Table(
    "audit_log",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("request_id", String(40), nullable=False, unique=True),
    Column("ts", Float, nullable=False),
    Column("grant_id", String(40), nullable=True),
    Column("agent_id", String(128), nullable=True),
    Column("tool", String(64), nullable=False),
    Column("decision", String(16), nullable=False),  # allowed | denied
    Column("reason", String(64), nullable=True),
    Column("detail", Text, nullable=True),
    Column("outcome", String(32), nullable=True),  # succeeded | gateway_failure | downstream_failure
    Column("executed", Boolean, nullable=False, default=False),
    Column("duration_ms", Float, nullable=True),
    Column("args_digest", String(64), nullable=True),
    Column("args", JSON, nullable=True),
    Index("ix_audit_ts", "ts"),
    Index("ix_audit_grant_ts", "grant_id", "ts"),
    Index("ix_audit_agent_ts", "agent_id", "ts"),
    Index("ix_audit_tool_ts", "tool", "ts"),
)


class StoreError(Exception):
    pass


def normalise_url(url: str) -> str:
    """Use the psycopg 3 driver for plain postgres URLs."""
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://") :]
    if url.startswith("postgresql://"):
        url = "postgresql+psycopg://" + url[len("postgresql://") :]
    return url


def make_engine(url: str, pool_size: int = 10) -> Engine:
    url = normalise_url(url)
    parsed = make_url(url)
    if parsed.get_backend_name() == "sqlite":
        if parsed.database in (None, "", ":memory:") or "mode=memory" in str(parsed):
            raise StoreError("in-memory SQLite is not supported; use a file, e.g. sqlite:///aethergate.db")
        engine = create_engine(url, connect_args={"check_same_thread": False, "timeout": 30})

        @event.listens_for(engine, "connect")
        def _sqlite_connect(dbapi_conn: Any, _record: Any) -> None:
            # Let SQLAlchemy issue BEGIN itself so we can make it IMMEDIATE.
            dbapi_conn.isolation_level = None
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA busy_timeout=30000")
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA synchronous=NORMAL")
            cur.close()

        @event.listens_for(engine, "begin")
        def _sqlite_begin(conn: Connection) -> None:
            # Take the write lock up front: read-then-write transactions must
            # not interleave, or two calls could both spend a grant's last unit.
            conn.exec_driver_sql("BEGIN IMMEDIATE")

        return engine
    if parsed.get_backend_name() == "postgresql":
        return create_engine(url, pool_size=pool_size, max_overflow=pool_size, pool_pre_ping=True)
    raise StoreError(f"unsupported database '{parsed.get_backend_name()}'; use sqlite or postgresql")


@dataclass
class AuditFilter:
    grant_id: str | None = None
    agent_id: str | None = None
    tool: str | None = None
    decision: str | None = None
    outcome: str | None = None
    since: float | None = None
    before_id: int | None = None


class Store:
    def __init__(self, engine: Engine):
        self.engine = engine
        self.is_postgres = engine.dialect.name == "postgresql"

    @classmethod
    def from_url(cls, url: str, pool_size: int = 10) -> Store:
        return cls(make_engine(url, pool_size))

    def close(self) -> None:
        self.engine.dispose()

    @contextmanager
    def tx(self) -> Iterator[Connection]:
        with self.engine.begin() as conn:
            yield conn

    # -- schema -------------------------------------------------------------------

    def init_schema(self) -> None:
        """Create tables if missing and stamp the schema version. Idempotent."""
        metadata.create_all(self.engine)
        with self.tx() as conn:
            row = conn.execute(select(meta_table.c.value).where(meta_table.c.key == "schema_version")).first()
            if row is None:
                conn.execute(insert(meta_table).values(key="schema_version", value=SCHEMA_VERSION))
            elif row[0] != SCHEMA_VERSION:
                raise StoreError(f"database schema version {row[0]} does not match this release ({SCHEMA_VERSION})")

    def check_schema(self) -> None:
        try:
            with self.engine.connect() as conn:
                if not inspect(conn).has_table(meta_table.name):
                    raise StoreError("database is not initialised; run 'aethergate init-db'")
                row = conn.execute(select(meta_table.c.value).where(meta_table.c.key == "schema_version")).first()
        except DBAPIError as exc:
            raise StoreError(f"cannot reach the database: {exc.orig}") from None
        if row is None or row[0] != SCHEMA_VERSION:
            raise StoreError("database schema is missing or out of date; run 'aethergate init-db'")

    def ping(self) -> None:
        with self.engine.connect() as conn:
            conn.execute(select(1))

    # -- grants -------------------------------------------------------------------

    @staticmethod
    def _row_to_grant(row: Any, usage: dict[str, int]) -> Grant:
        return Grant(
            id=row.id,
            agent_id=row.agent_id,
            task=row.task,
            scopes={s["tool"]: ToolScope.model_validate(s) for s in row.scopes},
            issued_at=row.issued_at,
            expires_at=row.expires_at,
            parent_id=row.parent_id,
            depth=row.depth,
            max_calls=row.max_calls,
            calls_used=row.calls_used,
            calls_by_tool=usage,
            rate_limit_per_minute=row.rate_limit_per_minute,
            bucket_tokens=row.bucket_tokens,
            bucket_updated_at=row.bucket_updated_at,
            can_delegate=row.can_delegate,
            revoked_at=row.revoked_at,
            created_by=row.created_by,
            metadata=dict(row.meta),
        )

    def _usage(self, conn: Connection, grant_ids: list[str]) -> dict[str, dict[str, int]]:
        out: dict[str, dict[str, int]] = {gid: {} for gid in grant_ids}
        if grant_ids:
            rows = conn.execute(select(usage_table).where(usage_table.c.grant_id.in_(grant_ids)))
            for r in rows:
                out[r.grant_id][r.tool] = r.calls
        return out

    def _load(self, conn: Connection, rows: list[Any]) -> list[Grant]:
        usage = self._usage(conn, [r.id for r in rows])
        return [self._row_to_grant(r, usage[r.id]) for r in rows]

    def insert_grant(self, grant: Grant, token_hash: str) -> None:
        with self.tx() as conn:
            conn.execute(
                insert(grants_table).values(
                    id=grant.id,
                    token_hash=token_hash,
                    parent_id=grant.parent_id,
                    depth=grant.depth,
                    agent_id=grant.agent_id,
                    task=grant.task,
                    scopes=[s.model_dump(exclude_none=True) for s in grant.scopes.values()],
                    meta=grant.metadata,
                    issued_at=grant.issued_at,
                    expires_at=grant.expires_at,
                    max_calls=grant.max_calls,
                    calls_used=0,
                    rate_limit_per_minute=grant.rate_limit_per_minute,
                    can_delegate=grant.can_delegate,
                    created_by=grant.created_by,
                )
            )

    def get_grant(self, grant_id: str) -> Grant | None:
        with self.engine.connect() as conn:
            rows = list(conn.execute(select(grants_table).where(grants_table.c.id == grant_id)))
            return self._load(conn, rows)[0] if rows else None

    def _chain(self, conn: Connection, leaf_row: Any, lock: bool) -> list[Any]:
        rows = [leaf_row]
        while rows[-1].parent_id is not None and len(rows) < 16:
            parent = conn.execute(select(grants_table).where(grants_table.c.id == rows[-1].parent_id)).first()
            if parent is None:
                break
            rows.append(parent)
        if lock and self.is_postgres:
            # Lock in a fixed order (by id) so concurrent calls cannot deadlock,
            # then re-read: the locked rows are the current versions.
            ids = [r.id for r in rows]
            locked = {
                r.id: r
                for r in conn.execute(
                    select(grants_table).where(grants_table.c.id.in_(ids)).order_by(grants_table.c.id).with_for_update()
                )
            }
            rows = [locked[i] for i in ids]
        return rows

    def resolve(self, token_hash: str) -> list[Grant]:
        """The grant chain (presented grant first) for a token, or [] if unknown."""
        with self.engine.connect() as conn:
            leaf = conn.execute(select(grants_table).where(grants_table.c.token_hash == token_hash)).first()
            if leaf is None:
                return []
            return self._load(conn, self._chain(conn, leaf, lock=False))

    def list_grants(
        self, now: float, agent_id: str | None = None, active: bool | None = None, limit: int = 50, offset: int = 0
    ) -> list[Grant]:
        q = select(grants_table)
        if agent_id:
            q = q.where(grants_table.c.agent_id == agent_id)
        if active is True:
            q = q.where(grants_table.c.revoked_at.is_(None), grants_table.c.expires_at > now)
        elif active is False:
            q = q.where(or_(grants_table.c.revoked_at.is_not(None), grants_table.c.expires_at <= now))
        q = q.order_by(grants_table.c.issued_at.desc(), grants_table.c.id).limit(limit).offset(offset)
        with self.engine.connect() as conn:
            return self._load(conn, list(conn.execute(q)))

    def count_children(self, grant_id: str) -> int:
        with self.engine.connect() as conn:
            return conn.execute(
                select(func.count()).select_from(grants_table).where(grants_table.c.parent_id == grant_id)
            ).scalar_one()

    def count_active_grants(self, now: float) -> int:
        with self.engine.connect() as conn:
            return conn.execute(
                select(func.count())
                .select_from(grants_table)
                .where(grants_table.c.revoked_at.is_(None), grants_table.c.expires_at > now)
            ).scalar_one()

    def revoke(self, grant_id: str, now: float) -> list[str] | None:
        """Revoke a grant and everything delegated from it. Returns the ids revoked."""
        with self.tx() as conn:
            if conn.execute(select(grants_table.c.id).where(grants_table.c.id == grant_id)).first() is None:
                return None
            ids, frontier = [grant_id], [grant_id]
            while frontier:
                frontier = [
                    r.id for r in conn.execute(select(grants_table.c.id).where(grants_table.c.parent_id.in_(frontier)))
                ]
                ids.extend(frontier)
            conn.execute(
                update(grants_table)
                .where(grants_table.c.id.in_(ids), grants_table.c.revoked_at.is_(None))
                .values(revoked_at=now)
            )
            return ids

    # -- calls --------------------------------------------------------------------

    def authorize(
        self,
        *,
        request_id: str,
        token_hash: str | None,
        tool: str,
        audit_tool: str,
        args: dict[str, Any],
        now: float,
        decide: Callable[[list[Grant]], Decision],
        spend: Callable[[list[Grant]], None],
        audit_args: tuple[str | None, Any],
        missing_token: bool,
    ) -> tuple[Decision, list[Grant]]:
        """Decide a call and, if allowed, spend its budget. Writes the audit row.

        Runs as one transaction holding locks on the grant chain.
        """
        digest, stored_args = audit_args
        with self.tx() as conn:
            chain: list[Grant] = []
            if token_hash is not None:
                leaf = conn.execute(select(grants_table).where(grants_table.c.token_hash == token_hash)).first()
                if leaf is not None:
                    chain = self._load(conn, self._chain(conn, leaf, lock=True))

            if missing_token:
                decision = Decision.deny("missing_token", "no grant token was presented")
            elif not chain:
                decision = Decision.deny("invalid_token", "grant token is not recognised")
            else:
                decision = decide(chain)

            if decision.allowed:
                spend(chain)
                for g in chain:
                    conn.execute(
                        update(grants_table)
                        .where(grants_table.c.id == g.id)
                        .values(
                            calls_used=g.calls_used,
                            bucket_tokens=g.bucket_tokens,
                            bucket_updated_at=g.bucket_updated_at,
                        )
                    )
                    calls = g.calls_by_tool[tool]
                    updated = conn.execute(
                        update(usage_table)
                        .where(and_(usage_table.c.grant_id == g.id, usage_table.c.tool == tool))
                        .values(calls=calls)
                    )
                    if updated.rowcount == 0:
                        conn.execute(insert(usage_table).values(grant_id=g.id, tool=tool, calls=calls))

            leaf_grant = chain[0] if chain else None
            conn.execute(
                insert(audit_table).values(
                    request_id=request_id,
                    ts=now,
                    grant_id=leaf_grant.id if leaf_grant else None,
                    agent_id=leaf_grant.agent_id if leaf_grant else None,
                    tool=audit_tool[:64],
                    decision="allowed" if decision.allowed else "denied",
                    reason=decision.reason,
                    detail=decision.detail,
                    executed=False,
                    args_digest=digest,
                    args=stored_args,
                )
            )
        return decision, chain

    def finish(
        self, request_id: str, outcome: str, executed: bool, reason: str | None, detail: str | None, duration_ms: float
    ) -> None:
        with self.tx() as conn:
            conn.execute(
                update(audit_table)
                .where(audit_table.c.request_id == request_id)
                .values(outcome=outcome, executed=executed, reason=reason, detail=detail, duration_ms=duration_ms)
            )

    # -- audit and metrics -------------------------------------------------------------

    def audit(self, f: AuditFilter, limit: int = 100) -> list[dict[str, Any]]:
        q = select(audit_table)
        for col, value in (
            (audit_table.c.grant_id, f.grant_id),
            (audit_table.c.agent_id, f.agent_id),
            (audit_table.c.tool, f.tool),
            (audit_table.c.decision, f.decision),
            (audit_table.c.outcome, f.outcome),
        ):
            if value is not None:
                q = q.where(col == value)
        if f.since is not None:
            q = q.where(audit_table.c.ts >= f.since)
        if f.before_id is not None:
            q = q.where(audit_table.c.id < f.before_id)
        q = q.order_by(audit_table.c.id.desc()).limit(limit)
        with self.engine.connect() as conn:
            return [dict(r._mapping) for r in conn.execute(q)]

    def call_counts(self, since: float | None = None) -> list[dict[str, Any]]:
        """Audit rows grouped by tool, decision, reason (denials only), outcome and executed."""
        reason = audit_table.c.reason
        q = select(
            audit_table.c.tool,
            audit_table.c.decision,
            audit_table.c.outcome,
            audit_table.c.executed,
            reason,
            func.count().label("n"),
        )
        if since is not None:
            q = q.where(audit_table.c.ts >= since)
        q = q.group_by(
            audit_table.c.tool, audit_table.c.decision, audit_table.c.outcome, audit_table.c.executed, reason
        )
        with self.engine.connect() as conn:
            return [dict(r._mapping) for r in conn.execute(q)]

    def prune_audit(self, before: float) -> int:
        with self.tx() as conn:
            return conn.execute(delete(audit_table).where(audit_table.c.ts < before)).rowcount


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
