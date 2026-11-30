"""Static smoke tests: the server imports, all tools register read-only with sane schemas, config validates."""

from __future__ import annotations

import asyncio
import pathlib
import tomllib
from datetime import timedelta

import pytest

from seq_mcp import __version__, server
from seq_mcp.config import ConfigError, Settings, parse_duration

EXPECTED_TOOLS = {
    "search_events",
    "get_event",
    "query",
    "list_signals",
    "get_trace",
    "list_metrics",
    "list_metric_dimensions",
    "server_info",
    "api_get",
}


def _tools() -> dict[str, object]:
    return {t.name: t for t in asyncio.run(server.mcp.list_tools())}


def test_all_tools_registered_and_read_only():
    tools = _tools()
    assert set(tools) == EXPECTED_TOOLS
    for name, tool in tools.items():
        assert tool.description and tool.description.strip(), name
        assert "confirm" not in tool.input_schema.get("properties", {}), f"{name} must not write"
        assert tool.annotations.read_only_hint is True, name


def test_required_params_present():
    tools = _tools()
    assert "event_id" in tools["get_event"].input_schema["properties"]
    assert "sql" in tools["query"].input_schema["properties"]
    assert "trace_id" in tools["get_trace"].input_schema["properties"]
    assert {"filter", "signal", "from_time", "to_time", "limit", "full"} <= set(tools["search_events"].input_schema["properties"])


def test_settings_requires_credentials():
    with pytest.raises(ConfigError, match="SEQ_BASE_URL, SEQ_API_KEY"):
        Settings.from_env({})


def test_settings_defaults_and_derived():
    s = Settings.from_env({"SEQ_BASE_URL": "https://seq.example.com/api/", "SEQ_API_KEY": "k"})
    assert s.base_url == "https://seq.example.com"
    assert (s.max_rows, s.default_range, s.timeout, s.transport) == (200, timedelta(hours=1), 30.0, "stdio")
    assert "k" not in repr(s)


@pytest.mark.parametrize("env, message", [
    ({"SEQ_DEFAULT_RANGE": "forever"}, "SEQ_DEFAULT_RANGE"),
    ({"SEQ_MAX_ROWS": "0"}, "SEQ_MAX_ROWS"),
    ({"SEQ_BASE_URL": "seq.example.com"}, "http"),
    ({"MCP_TRANSPORT": "carrier-pigeon"}, "MCP_TRANSPORT"),
])
def test_settings_validation(env, message):
    with pytest.raises(ConfigError, match=message):
        Settings.from_env({"SEQ_BASE_URL": "https://seq.example.com", "SEQ_API_KEY": "k", **env})


def test_durations():
    assert parse_duration("15m") == timedelta(minutes=15)
    assert parse_duration("7d") == timedelta(days=7)
    with pytest.raises(ValueError):
        parse_duration("0h")


def test_version_matches_pyproject():
    pyproject = pathlib.Path(__file__).parents[1] / "pyproject.toml"
    assert tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]["version"] == __version__
    assert server.mcp._lowlevel_server.version == __version__  # noqa: SLF001
