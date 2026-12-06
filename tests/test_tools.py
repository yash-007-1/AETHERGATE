import json

import httpx
import pytest

from aethergate.config import demo_catalog_path
from aethergate.tools import ConfigError, ToolError, build_catalog, load_catalog

OBJ = {"type": "object", "properties": {}, "additionalProperties": True}


def py_tool(name="t", fn="helpers_tools:echo", schema=None, **extra):
    return {"name": name, "description": "d", "python": {"callable": fn}, "input_schema": schema or OBJ, **extra}


def http_tool(url="https://api.example/x", schema=None, **http):
    return {"name": "h", "description": "d", "http": {"url": url, **http}, "input_schema": schema or OBJ}


def catalog(*tools, **kw):
    return build_catalog({"tools": list(tools)}, **kw)


def test_demo_catalog_loads():
    c = load_catalog(demo_catalog_path())
    assert {t.name for t in c} == {"calculator_add", "email_send", "files_read", "payments_refund", "weather_get"}
    c.close()


@pytest.mark.parametrize(
    "data, message",
    [
        ({"tools": []}, "invalid tool catalog"),
        ({"tools": [py_tool(name="bad.name")]}, "invalid tool name"),
        ({"tools": [py_tool(), py_tool()]}, "defined twice"),
        ({"tools": [py_tool(schema={"type": "string"})]}, '"type": "object"'),
        ({"tools": [py_tool(schema={"type": "object", "properties": 5})]}, "invalid input_schema"),
        ({"tools": [py_tool(fn="helpers_tools:missing")]}, "cannot import"),
        ({"tools": [py_tool(fn="helpers_tools:not_callable")]}, "not callable"),
        ({"tools": [py_tool(fn="no colon")]}, "invalid tool catalog"),
        ({"tools": [{**py_tool(), "http": {"url": "https://x"}}]}, "exactly one"),
        ({"tools": [http_tool(url="ftp://x")]}, "http://"),
        ({"tools": [http_tool(url="https://x/{order_id}")]}, "placeholders"),
        ({"tools": [http_tool(headers={"Authorization": "Bearer ${NOPE_TOKEN}"})]}, "NOPE_TOKEN"),
        ({"tools": [{**py_tool(), "surprise": 1}]}, "invalid tool catalog"),
    ],
)
def test_catalog_errors(data, message):
    with pytest.raises(ConfigError, match=message):
        build_catalog(data, environ={})


def test_load_catalog_file_errors(tmp_path):
    with pytest.raises(ConfigError, match="cannot read"):
        load_catalog(tmp_path / "missing.yaml")
    bad = tmp_path / "bad.json"
    bad.write_text("{nope")
    with pytest.raises(ConfigError, match="cannot parse"):
        load_catalog(bad)


def test_schema_validation_messages():
    c = catalog(
        py_tool(
            schema={
                "type": "object",
                "properties": {"n": {"type": "integer", "maximum": 5}, "e": {"type": "string", "format": "email"}},
                "required": ["n"],
                "additionalProperties": False,
            }
        )
    )
    spec = c.get("t")
    assert spec.validate({"n": 1}) == []
    assert spec.validate({}) == ["'n' is a required property"]
    assert spec.validate({"n": 9})[0].startswith("n: 9 is greater")
    assert spec.validate({"n": 1, "e": "not-an-email"})[0].startswith("e:")
    assert "Additional properties" in spec.validate({"n": 1, "x": 1})[0]


def test_python_backend_timeout_and_crash():
    c = catalog(
        py_tool("slow", "helpers_tools:slow"),
        py_tool("crash", "helpers_tools:crash"),
    )
    assert c.get("slow").backend.call({"seconds": 0}, 1) == {"slept": 0}
    with pytest.raises(ToolError) as exc:
        c.get("slow").backend.call({"seconds": 1}, 0.05)
    assert exc.value.reason == "timeout"
    with pytest.raises(ToolError) as exc:
        c.get("crash").backend.call({}, 1)
    assert exc.value.reason == "tool_crashed" and exc.value.detail == "tool raised RuntimeError"
    c.close()


def _client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)


def test_http_backend_post_with_path_params_and_env_headers():
    seen = {}

    def handler(req: httpx.Request) -> httpx.Response:
        seen["url"] = str(req.url)
        seen["auth"] = req.headers["authorization"]
        seen["body"] = json.loads(req.content)
        return httpx.Response(200, json={"ok": True})

    schema = {"type": "object", "properties": {"order_id": {"type": "string"}, "amount": {"type": "number"}}}
    c = catalog(
        http_tool("https://pay.example/orders/{order_id}/refund", schema, headers={"Authorization": "Bearer ${PAY}"}),
        environ={"PAY": "s3cret"},
        http_client=_client(handler),
    )
    assert c.get("h").backend.call({"order_id": "A/B 1", "amount": 5}, 5) == {"ok": True}
    # Path values are escaped so an argument cannot change the path.
    assert seen["url"] == "https://pay.example/orders/A%2FB%201/refund"
    assert seen["auth"] == "Bearer s3cret"
    assert seen["body"] == {"amount": 5}


def test_http_backend_get_uses_query_string():
    seen = {}

    def handler(req):
        seen["params"] = dict(req.url.params)
        return httpx.Response(200, text="plain", headers={"content-type": "text/plain"})

    c = catalog(http_tool(method="get"), http_client=_client(handler))
    assert c.get("h").backend.call({"q": "x", "n": 3}, 5) == "plain"
    assert seen["params"] == {"q": "x", "n": "3"}


@pytest.mark.parametrize(
    "response, reason",
    [
        (httpx.Response(500, json={}), "upstream_error"),
        (httpx.Response(302, headers={"location": "http://169.254.169.254/"}), "upstream_error"),
        (httpx.Response(200, content=b"{bad", headers={"content-type": "application/json"}), "invalid_response"),
        (httpx.Response(200, content=b"x" * 2000), "response_too_large"),
    ],
)
def test_http_backend_failures(response, reason):
    c = catalog(http_tool(max_response_bytes=1000), http_client=_client(lambda req: response))
    with pytest.raises(ToolError) as exc:
        c.get("h").backend.call({}, 5)
    assert exc.value.reason == reason


@pytest.mark.parametrize(
    "error, reason",
    [
        (httpx.ReadTimeout("slow"), "timeout"),
        (httpx.ConnectError("refused"), "upstream_unreachable"),
    ],
)
def test_http_backend_transport_errors(error, reason):
    def handler(req):
        raise error

    c = catalog(http_tool(), http_client=_client(handler))
    with pytest.raises(ToolError) as exc:
        c.get("h").backend.call({}, 5)
    assert exc.value.reason == reason


def test_empty_http_response_is_none():
    c = catalog(http_tool(), http_client=_client(lambda req: httpx.Response(204)))
    assert c.get("h").backend.call({}, 5) is None
