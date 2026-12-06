"""Settings, read from ``AETHERGATE_*`` environment variables."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from importlib import resources
from typing import Literal

from .tools import ConfigError

DEV_ADMIN_KEY = "dev-admin-key"
MIN_ADMIN_KEY_LENGTH = 32


def demo_catalog_path() -> str:
    return str(resources.files("aethergate").joinpath("demo/catalog.yaml"))


def _bool(value: str, name: str) -> bool:
    v = value.strip().lower()
    if v in ("1", "true", "yes", "on"):
        return True
    if v in ("0", "false", "no", "off"):
        return False
    raise ConfigError(f"{name} must be true or false, not {value!r}")


def _number(value: str, name: str, kind: type, low: float, high: float) -> int | float:
    try:
        n = kind(value)
    except ValueError:
        raise ConfigError(f"{name} must be a number, not {value!r}") from None
    if not low <= n <= high:
        raise ConfigError(f"{name} must be between {low:g} and {high:g}")
    return n


@dataclass(frozen=True)
class Settings:
    env: Literal["development", "production"] = "development"
    database_url: str = "sqlite:///aethergate.db"
    tools_file: str | None = None
    admin_keys: tuple[str, ...] = field(default=(), repr=False)
    max_grant_ttl_seconds: int = 3600
    max_delegation_depth: int = 3
    max_delegations_per_grant: int = 100
    audit_args: Literal["none", "hash", "full"] = "hash"
    max_body_bytes: int = 1_048_576
    max_result_bytes: int = 1_048_576
    tool_timeout_seconds: float = 30.0
    tool_workers: int = 32
    db_pool_size: int = 10
    log_format: Literal["json", "text"] = "text"
    log_level: str = "INFO"
    docs_enabled: bool | None = None  # default: on in development, off in production

    @property
    def production(self) -> bool:
        return self.env == "production"

    @property
    def effective_docs_enabled(self) -> bool:
        return (not self.production) if self.docs_enabled is None else self.docs_enabled

    @property
    def effective_admin_keys(self) -> tuple[str, ...]:
        if self.admin_keys:
            return self.admin_keys
        return () if self.production else (DEV_ADMIN_KEY,)

    @property
    def effective_tools_file(self) -> str | None:
        if self.tools_file:
            return self.tools_file
        return None if self.production else demo_catalog_path()

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> Settings:
        env = os.environ if environ is None else environ

        def get(name: str) -> str | None:
            value = env.get("AETHERGATE_" + name)
            return value if value not in (None, "") else None

        kwargs: dict[str, object] = {}
        if (v := get("ENV")) is not None:
            if v not in ("development", "production"):
                raise ConfigError("AETHERGATE_ENV must be 'development' or 'production'")
            kwargs["env"] = v
        if (v := get("DATABASE_URL")) is not None:
            kwargs["database_url"] = v
        if (v := get("TOOLS_FILE")) is not None:
            kwargs["tools_file"] = v
        if (v := get("ADMIN_KEYS")) is not None:
            kwargs["admin_keys"] = tuple(k.strip() for k in v.split(",") if k.strip())
        numbers = {
            "MAX_GRANT_TTL_SECONDS": ("max_grant_ttl_seconds", int, 1, 30 * 86400),
            "MAX_DELEGATION_DEPTH": ("max_delegation_depth", int, 0, 10),
            "MAX_DELEGATIONS_PER_GRANT": ("max_delegations_per_grant", int, 0, 100_000),
            "MAX_BODY_BYTES": ("max_body_bytes", int, 1024, 100 * 1_048_576),
            "MAX_RESULT_BYTES": ("max_result_bytes", int, 1024, 100 * 1_048_576),
            "TOOL_TIMEOUT_SECONDS": ("tool_timeout_seconds", float, 0.1, 600),
            "TOOL_WORKERS": ("tool_workers", int, 1, 1024),
            "DB_POOL_SIZE": ("db_pool_size", int, 1, 200),
        }
        for var, (attr, kind, low, high) in numbers.items():
            if (v := get(var)) is not None:
                kwargs[attr] = _number(v, "AETHERGATE_" + var, kind, low, high)
        if (v := get("AUDIT_ARGS")) is not None:
            if v not in ("none", "hash", "full"):
                raise ConfigError("AETHERGATE_AUDIT_ARGS must be none, hash or full")
            kwargs["audit_args"] = v
        if (v := get("LOG_FORMAT")) is not None:
            if v not in ("json", "text"):
                raise ConfigError("AETHERGATE_LOG_FORMAT must be json or text")
            kwargs["log_format"] = v
        if (v := get("LOG_LEVEL")) is not None:
            kwargs["log_level"] = v.upper()
        if (v := get("DOCS_ENABLED")) is not None:
            kwargs["docs_enabled"] = _bool(v, "AETHERGATE_DOCS_ENABLED")
        settings = cls(**kwargs)  # type: ignore[arg-type]
        settings.validate()
        return settings

    def validate(self) -> None:
        problems = []
        if self.production:
            if not self.admin_keys:
                problems.append("AETHERGATE_ADMIN_KEYS is required in production")
            if not self.tools_file:
                problems.append("AETHERGATE_TOOLS_FILE is required in production")
        for key in self.admin_keys:
            if key == DEV_ADMIN_KEY or (self.production and len(key) < MIN_ADMIN_KEY_LENGTH):
                problems.append(
                    f"admin keys must be at least {MIN_ADMIN_KEY_LENGTH} random characters "
                    "(generate one with 'aethergate gen-admin-key')"
                )
                break
        if problems:
            raise ConfigError("; ".join(problems))
