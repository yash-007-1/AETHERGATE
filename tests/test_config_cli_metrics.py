import json
import logging

import pytest

from aethergate.__main__ import main
from aethergate.config import DEV_ADMIN_KEY, Settings, demo_catalog_path
from aethergate.logging_setup import JsonFormatter
from aethergate.metrics import prometheus, summarise
from aethergate.tools import ConfigError

STRONG = "k" * 40

# -- settings ----------------------------------------------------------------------------


def test_development_defaults():
    s = Settings.from_env({})
    assert s.env == "development"
    assert s.effective_admin_keys == (DEV_ADMIN_KEY,)
    assert s.effective_tools_file == demo_catalog_path()


def test_production_requires_keys_and_tools():
    with pytest.raises(ConfigError) as exc:
        Settings.from_env({"AETHERGATE_ENV": "production"})
    assert "ADMIN_KEYS is required" in str(exc.value) and "TOOLS_FILE is required" in str(exc.value)


@pytest.mark.parametrize("keys", ["short", DEV_ADMIN_KEY, f"{STRONG},short"])
def test_production_rejects_weak_keys(keys):
    with pytest.raises(ConfigError, match="at least 32"):
        Settings.from_env(
            {"AETHERGATE_ENV": "production", "AETHERGATE_ADMIN_KEYS": keys, "AETHERGATE_TOOLS_FILE": "tools.yaml"}
        )


def test_dev_key_cannot_be_configured_explicitly():
    with pytest.raises(ConfigError):
        Settings.from_env({"AETHERGATE_ADMIN_KEYS": DEV_ADMIN_KEY})


def test_production_settings():
    s = Settings.from_env(
        {
            "AETHERGATE_ENV": "production",
            "AETHERGATE_ADMIN_KEYS": f" {STRONG} , {'j' * 40} ",
            "AETHERGATE_TOOLS_FILE": "tools.yaml",
            "AETHERGATE_MAX_GRANT_TTL_SECONDS": "600",
            "AETHERGATE_AUDIT_ARGS": "none",
            "AETHERGATE_DOCS_ENABLED": "false",
            "AETHERGATE_TOOL_TIMEOUT_SECONDS": "2.5",
        }
    )
    assert s.admin_keys == (STRONG, "j" * 40)
    assert s.effective_tools_file == "tools.yaml"
    assert (s.max_grant_ttl_seconds, s.audit_args, s.docs_enabled, s.tool_timeout_seconds) == (600, "none", False, 2.5)
    assert STRONG not in repr(s)


@pytest.mark.parametrize(
    "var, value",
    [
        ("ENV", "staging"),
        ("AUDIT_ARGS", "all"),
        ("LOG_FORMAT", "xml"),
        ("DOCS_ENABLED", "maybe"),
        ("MAX_GRANT_TTL_SECONDS", "0"),
        ("TOOL_WORKERS", "many"),
    ],
)
def test_invalid_settings(var, value):
    with pytest.raises(ConfigError):
        Settings.from_env({f"AETHERGATE_{var}": value})


# -- CLI ------------------------------------------------------------------------------------


def test_cli_init_db_and_check_config(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("AETHERGATE_DATABASE_URL", f"sqlite:///{tmp_path / 'cli.db'}")
    assert main(["init-db"]) == 0
    assert main(["check-config"]) == 0
    out = capsys.readouterr().out
    assert "database ready" in out and "5 from" in out and "configuration OK" in out
    assert main(["prune-audit", "--older-than-days", "30"]) == 0
    assert "removed 0" in capsys.readouterr().out


def test_cli_reports_config_errors(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("AETHERGATE_ENV", "production")
    assert main(["check-config"]) == 2
    assert "configuration error" in capsys.readouterr().err


def test_cli_prune_requires_initialised_db(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("AETHERGATE_DATABASE_URL", f"sqlite:///{tmp_path / 'empty.db'}")
    assert main(["prune-audit", "--older-than-days", "1"]) == 2
    assert "init-db" in capsys.readouterr().err


def test_cli_demo_refuses_production(monkeypatch, capsys):
    monkeypatch.setenv("AETHERGATE_ENV", "production")
    assert main(["serve", "--demo"]) == 2


def test_gen_admin_key(capsys):
    main(["gen-admin-key"])
    key = capsys.readouterr().out.strip()
    assert len(key) >= 40


# -- metrics -----------------------------------------------------------------------------------


def row(tool, decision, outcome=None, reason=None, n=1):
    return {
        "tool": tool,
        "decision": decision,
        "outcome": outcome,
        "reason": reason,
        "executed": outcome in ("succeeded", "downstream_failure"),
        "n": n,
    }


def test_empty_rates_are_null():
    m = summarise([])
    assert all(r["value"] is None for r in m["rates"].values())


def test_all_denied_is_not_zero_errors():
    m = summarise([row("t", "denied", reason="expired", n=4)])
    assert m["rates"]["denial_rate"]["value"] == 1.0
    assert m["rates"]["failure_rate"]["value"] is None
    assert m["rates"]["downstream_failure_rate"]["value"] is None


def test_each_rate_has_its_own_denominator():
    m = summarise(
        [
            row("t", "allowed", "succeeded", n=2),
            row("t", "allowed", "gateway_failure", "invalid_arguments"),
            row("u", "allowed", "downstream_failure", "timeout"),
            row("u", "denied", reason="tool_not_in_scope"),
            row("u", "allowed", None),  # still running
        ]
    )
    c = m["counts"]
    assert (c["attempted"], c["denied"], c["allowed"], c["in_flight"]) == (6, 1, 5, 1)
    assert (c["failed"], c["gateway_failures"], c["executed"], c["downstream_failures"]) == (2, 1, 3, 1)
    assert m["rates"]["denial_rate"]["value"] == 1 / 6
    assert m["rates"]["failure_rate"]["value"] == 2 / 4  # the running call is not counted yet
    assert m["rates"]["downstream_failure_rate"]["value"] == 1 / 3
    assert m["denied_by_reason"] == {"tool_not_in_scope": 1}
    assert m["failed_by_reason"] == {"invalid_arguments": 1, "timeout": 1}
    assert m["by_tool"]["u"]["counts"]["in_flight"] == 1


def test_prometheus_escaping():
    text = prometheus([row('we"ird\\tool', "denied", reason="x\ny")], 0)
    assert 'tool="we\\"ird\\\\tool",reason="x\\ny"' in text
    assert text.endswith("\n")


# -- logging -------------------------------------------------------------------------------------


def test_json_log_lines_include_extras():
    record = logging.LogRecord("aethergate", logging.INFO, "", 0, "tool call %s", ("denied",), None)
    record.request_id = "req_1"
    out = json.loads(JsonFormatter().format(record))
    assert out["message"] == "tool call denied" and out["request_id"] == "req_1" and out["level"] == "INFO"
