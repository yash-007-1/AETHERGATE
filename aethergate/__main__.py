"""Command line: ``aethergate serve | init-db | check-config | prune-audit | gen-admin-key``."""

from __future__ import annotations

import argparse
import os
import secrets
import sys
import tempfile
import time

from .tools import ConfigError


def _settings():
    from .config import Settings

    return Settings.from_env()


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from .app import build_gateway
    from .config import Settings
    from .logging_setup import configure
    from .store import Store

    if args.demo:
        if os.environ.get("AETHERGATE_ENV") == "production":
            print("--demo cannot be used with AETHERGATE_ENV=production", file=sys.stderr)
            return 2
        db = os.path.join(tempfile.mkdtemp(prefix="aethergate-demo-"), "demo.db")
        os.environ["AETHERGATE_DATABASE_URL"] = "sqlite:///" + db
        os.environ.pop("AETHERGATE_TOOLS_FILE", None)

    settings = Settings.from_env()
    configure(settings.log_format, settings.log_level)
    if settings.database_url.startswith("sqlite") and args.workers > 1:
        print("note: SQLite serialises writes; use PostgreSQL for multi-worker deployments", file=sys.stderr)

    # Create or check the schema once, before any worker starts.
    store = Store.from_url(settings.database_url)
    store.init_schema()
    store.close()

    if args.demo:
        from .demo.traffic import seed

        gw = build_gateway(settings)
        seed(gw)
        gw.close()

    docs = "  (API docs: /docs)" if settings.effective_docs_enabled else ""
    print(f"AetherGate on http://{args.host}:{args.port}/{docs}", file=sys.stderr)
    uvicorn.run(
        "aethergate.app:app_from_env",
        factory=True,
        host=args.host,
        port=args.port,
        workers=args.workers,
        log_config=None,
        proxy_headers=args.proxy_headers,
        forwarded_allow_ips=args.forwarded_allow_ips,
        server_header=False,
    )
    return 0


def cmd_init_db(_args: argparse.Namespace) -> int:
    from .store import Store

    settings = _settings()
    store = Store.from_url(settings.database_url)
    store.init_schema()
    store.close()
    print("database ready")
    return 0


def cmd_check_config(_args: argparse.Namespace) -> int:
    from .tools import load_catalog

    settings = _settings()
    path = settings.effective_tools_file
    catalog = load_catalog(path) if path else None
    print(f"environment: {settings.env}")
    print(f"database:    {settings.database_url.split('@')[-1]}")
    print(f"admin keys:  {len(settings.admin_keys) or 'development default'}")
    if catalog is not None:
        print(f"tools:       {len(catalog)} from {path}")
        for t in catalog:
            print(f"  - {t.name}")
        catalog.close()
    print("configuration OK")
    return 0


def cmd_prune_audit(args: argparse.Namespace) -> int:
    from .store import Store

    settings = _settings()
    store = Store.from_url(settings.database_url)
    store.check_schema()
    removed = store.prune_audit(time.time() - args.older_than_days * 86400)
    store.close()
    print(f"removed {removed} audit rows older than {args.older_than_days} days")
    return 0


def cmd_gen_admin_key(_args: argparse.Namespace) -> int:
    print(secrets.token_urlsafe(32))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="aethergate", description="Least-privilege gateway for AI agent tool calls.")
    sub = parser.add_subparsers(dest="command")

    serve = sub.add_parser("serve", help="run the server")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    serve.add_argument("--workers", type=int, default=1)
    serve.add_argument("--demo", action="store_true", help="demo tools, a throwaway database and sample traffic")
    serve.add_argument("--proxy-headers", action="store_true", help="trust X-Forwarded-* from --forwarded-allow-ips")
    serve.add_argument("--forwarded-allow-ips", default="127.0.0.1")
    serve.set_defaults(func=cmd_serve)

    sub.add_parser("init-db", help="create or check the database schema").set_defaults(func=cmd_init_db)
    sub.add_parser("check-config", help="validate settings and the tool catalog").set_defaults(func=cmd_check_config)
    prune = sub.add_parser("prune-audit", help="delete old audit rows")
    prune.add_argument("--older-than-days", type=float, required=True)
    prune.set_defaults(func=cmd_prune_audit)
    sub.add_parser("gen-admin-key", help="print a new random admin key").set_defaults(func=cmd_gen_admin_key)

    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        # Bare "python -m aethergate" runs the demo, which is what VS Code's F5 does.
        args = parser.parse_args(["serve", "--demo", *(argv or [])])
    try:
        return args.func(args)
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        from .store import StoreError

        if isinstance(exc, StoreError):
            print(f"database error: {exc}", file=sys.stderr)
            return 2
        raise


if __name__ == "__main__":
    sys.exit(main())
