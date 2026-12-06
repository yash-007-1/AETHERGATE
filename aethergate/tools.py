"""Tool catalog: the downstream actions agents can reach through the gateway.

Tools are declared in a YAML or JSON file. Each has a JSON Schema for its
arguments and a backend that runs it:

* ``http``: forwards the arguments to an upstream HTTP service.
* ``python``: calls a Python function (``module.path:function``).
"""

from __future__ import annotations

import importlib
import json
import logging
import os
import re
import string
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Protocol
from urllib.parse import quote

import httpx
import yaml
from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

# Names must be valid tool names for the Anthropic and OpenAI APIs.
TOOL_NAME = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
log = logging.getLogger("aethergate.tools")
_ENV_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


class ConfigError(Exception):
    """The tool catalog or settings are invalid."""


class ToolError(Exception):
    """A tool call failed downstream. ``reason`` is a short machine-readable code."""

    def __init__(self, reason: str, detail: str):
        super().__init__(detail)
        self.reason = reason
        self.detail = detail


class Backend(Protocol):
    def call(self, args: dict[str, Any], timeout: float) -> Any: ...


# -- backends -------------------------------------------------------------------


class PythonBackend:
    def __init__(self, fn: Callable[..., Any], executor: ThreadPoolExecutor):
        self.fn = fn
        self.executor = executor

    def call(self, args: dict[str, Any], timeout: float) -> Any:
        future = self.executor.submit(self.fn, **args)
        try:
            return future.result(timeout=timeout)
        except FutureTimeout:
            # The worker thread cannot be killed; it finishes in the background.
            future.cancel()
            raise ToolError("timeout", f"tool did not finish within {timeout:g}s") from None
        except ToolError:
            raise
        except Exception as exc:
            # The message may hold internals; agents get the type, the log gets the rest.
            log.warning("python tool raised", exc_info=True)
            raise ToolError("tool_crashed", f"tool raised {type(exc).__name__}") from exc


class HttpBackend:
    def __init__(
        self,
        url: str,
        method: str,
        headers: dict[str, str],
        timeout: float | None,
        max_response_bytes: int,
        client: httpx.Client,
    ):
        self.url = url
        self.method = method
        self.headers = headers
        self.timeout = timeout
        self.max_response_bytes = max_response_bytes
        self.client = client
        self.path_params = [f for _, f, _, _ in string.Formatter().parse(url) if f]

    def _build_url(self, args: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        values = {}
        rest = dict(args)
        for name in self.path_params:
            if name not in rest:
                raise ToolError("invalid_request", f"URL needs argument '{name}'")
            values[name] = quote(str(rest.pop(name)), safe="")
        return self.url.format(**values), rest

    def call(self, args: dict[str, Any], timeout: float) -> Any:
        url, rest = self._build_url(args)
        request: dict[str, Any] = {"headers": self.headers, "timeout": self.timeout or timeout}
        if self.method in ("GET", "DELETE"):
            request["params"] = {k: v if isinstance(v, str) else json.dumps(v) for k, v in rest.items()}
        else:
            request["json"] = rest
        try:
            with self.client.stream(self.method, url, **request) as resp:
                body = bytearray()
                for chunk in resp.iter_bytes():
                    body.extend(chunk)
                    if len(body) > self.max_response_bytes:
                        raise ToolError(
                            "response_too_large", f"upstream response exceeded {self.max_response_bytes} bytes"
                        )
        except httpx.TimeoutException:
            raise ToolError("timeout", "upstream did not respond in time") from None
        except httpx.HTTPError as exc:
            raise ToolError("upstream_unreachable", f"{type(exc).__name__}: {exc}") from None

        if resp.status_code >= 300:
            raise ToolError("upstream_error", f"upstream returned HTTP {resp.status_code}")
        if not body:
            return None
        if "json" in resp.headers.get("content-type", ""):
            try:
                return json.loads(body)
            except ValueError:
                raise ToolError("invalid_response", "upstream sent malformed JSON") from None
        return body.decode(resp.encoding or "utf-8", errors="replace")


# -- catalog --------------------------------------------------------------------


@dataclass
class ToolSpec:
    name: str
    description: str
    input_schema: dict[str, Any]
    backend: Backend
    timeout_seconds: float | None = None
    _validator: Draft202012Validator = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._validator = Draft202012Validator(self.input_schema, format_checker=Draft202012Validator.FORMAT_CHECKER)

    @property
    def param_names(self) -> set[str]:
        return set(self.input_schema.get("properties", {}))

    def validate(self, args: dict[str, Any]) -> list[str]:
        errors = []
        for err in sorted(self._validator.iter_errors(args), key=lambda e: list(e.path)):
            where = "/".join(str(p) for p in err.path)
            errors.append(f"{where}: {err.message}" if where else err.message)
        return errors

    def describe(self) -> dict[str, Any]:
        return {"name": self.name, "description": self.description, "input_schema": self.input_schema}


class ToolCatalog:
    def __init__(self, tools: list[ToolSpec] | None = None, resources: list[Any] | None = None):
        self._tools: dict[str, ToolSpec] = {}
        self._resources = resources or []
        for tool in tools or []:
            self.add(tool)

    def add(self, tool: ToolSpec) -> None:
        if not TOOL_NAME.match(tool.name):
            raise ConfigError(f"invalid tool name '{tool.name}': use letters, digits, '_' or '-' (max 64)")
        if tool.name in self._tools:
            raise ConfigError(f"tool '{tool.name}' is defined twice")
        self._tools[tool.name] = tool

    def get(self, name: str) -> ToolSpec | None:
        return self._tools.get(name)

    def __contains__(self, name: object) -> bool:
        return name in self._tools

    def __iter__(self):
        return iter(sorted(self._tools.values(), key=lambda t: t.name))

    def __len__(self) -> int:
        return len(self._tools)

    def close(self) -> None:
        for res in self._resources:
            if isinstance(res, ThreadPoolExecutor):
                res.shutdown(wait=False, cancel_futures=True)
            else:
                res.close()


# -- loading --------------------------------------------------------------------


class _HttpConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"] = "POST"
    headers: dict[str, str] = Field(default_factory=dict)
    max_response_bytes: int = Field(1_048_576, ge=1)

    @field_validator("method", mode="before")
    @classmethod
    def _upper(cls, v: Any) -> Any:
        return v.upper() if isinstance(v, str) else v

    @field_validator("url")
    @classmethod
    def _scheme(cls, v: str) -> str:
        if not v.startswith(("http://", "https://")):
            raise ValueError("url must start with http:// or https://")
        return v


class _PythonConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    callable: str = Field(pattern=r"^[A-Za-z_][\w.]*:[A-Za-z_]\w*$")


class _ToolConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    description: str = Field(min_length=1)
    input_schema: dict[str, Any]
    timeout_seconds: float | None = Field(None, gt=0, le=600)
    http: _HttpConfig | None = None
    python: _PythonConfig | None = None


class _CatalogConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tools: list[_ToolConfig] = Field(min_length=1)


def _expand_env(value: str, where: str, environ: dict[str, str]) -> str:
    def sub(m: re.Match[str]) -> str:
        if m.group(1) not in environ:
            raise ConfigError(f"{where} refers to ${{{m.group(1)}}}, which is not set")
        return environ[m.group(1)]

    return _ENV_REF.sub(sub, value)


def _check_schema(name: str, schema: dict[str, Any]) -> None:
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        raise ConfigError(f"tool '{name}': invalid input_schema: {exc.message}") from None
    if schema.get("type") != "object":
        raise ConfigError(f'tool \'{name}\': input_schema must have "type": "object"')


def _import_callable(path: str) -> Callable[..., Any]:
    module_name, _, attr = path.partition(":")
    try:
        fn = getattr(importlib.import_module(module_name), attr)
    except (ImportError, AttributeError) as exc:
        raise ConfigError(f"cannot import '{path}': {exc}") from None
    if not callable(fn):
        raise ConfigError(f"'{path}' is not callable")
    return fn


def build_catalog(
    data: Any,
    *,
    environ: dict[str, str] | None = None,
    http_client: httpx.Client | None = None,
    max_workers: int = 32,
) -> ToolCatalog:
    """Build a catalog from parsed config data (a dict with a ``tools`` list)."""
    environ = dict(os.environ) if environ is None else environ
    try:
        config = _CatalogConfig.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(f"invalid tool catalog:\n{exc}") from None

    executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="aethergate-tool")
    owns_client = http_client is None
    client = http_client or httpx.Client(follow_redirects=False)
    resources: list[Any] = [executor] + ([client] if owns_client else [])
    catalog = ToolCatalog(resources=resources)

    for tc in config.tools:
        _check_schema(tc.name, tc.input_schema)
        backend: Backend
        if (tc.http is None) == (tc.python is None):
            raise ConfigError(f"tool '{tc.name}': set exactly one of 'http' or 'python'")
        if tc.http is not None:
            headers = {k: _expand_env(v, f"tool '{tc.name}' header {k}", environ) for k, v in tc.http.headers.items()}
            backend = HttpBackend(
                _expand_env(tc.http.url, f"tool '{tc.name}' url", environ),
                tc.http.method,
                headers,
                tc.timeout_seconds,
                tc.http.max_response_bytes,
                client,
            )
            props = set(tc.input_schema.get("properties", {}))
            missing = [p for p in backend.path_params if p not in props]
            if missing:
                raise ConfigError(f"tool '{tc.name}': URL placeholders {missing} are not in input_schema")
        else:
            assert tc.python is not None
            backend = PythonBackend(_import_callable(tc.python.callable), executor)
        catalog.add(ToolSpec(tc.name, tc.description, tc.input_schema, backend, tc.timeout_seconds))
    return catalog


def load_catalog(path: str | Path, **kwargs: Any) -> ToolCatalog:
    path = Path(path)
    try:
        text = path.read_text()
    except OSError as exc:
        raise ConfigError(f"cannot read tool catalog {path}: {exc}") from None
    try:
        data = json.loads(text) if path.suffix == ".json" else yaml.safe_load(text)
    except (ValueError, yaml.YAMLError) as exc:
        raise ConfigError(f"cannot parse tool catalog {path}: {exc}") from None
    return build_catalog(data, **kwargs)
