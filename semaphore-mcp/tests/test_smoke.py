"""Static smoke tests plus mocked-API tool tests for semaphore-mcp.

These run with no credentials and make no network calls (httpx.MockTransport stands in for Semaphore).
"""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from semaphore_mcp import server
from semaphore_mcp.config import ConfigError, Settings

EXPECTED_TOOLS = {
    "semaphore_info",
    "list_projects",
    "list_templates",
    "get_template",
    "list_tasks",
    "get_task",
    "get_task_output",
    "list_inventories",
    "list_environments",
    "list_repositories",
    "list_keys",
    "semaphore_get",
    "list_schedules",
    "run_task",
    "stop_task",
    "save_template",
    "save_inventory",
    "save_environment",
    "save_repository",
    "save_schedule",
    "save_view",
    "delete_object",
}
WRITE_TOOLS = {"run_task", "stop_task", "save_template", "save_inventory", "save_environment", "save_repository",
               "save_schedule", "save_view", "delete_object"}

BASE = {"SEMAPHORE_URL": "https://semaphore.example.com", "SEMAPHORE_API_TOKEN": "tok-123456789"}


def _tools() -> dict[str, object]:
    listed = asyncio.run(server.mcp.list_tools())
    return {t.name: t for t in listed}


def _mock(handler, **env: str) -> list[httpx.Request]:
    """Install a client whose HTTP goes to ``handler``; returns the list of sent requests."""
    sent: list[httpx.Request] = []

    def record(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return handler(request)

    client = server.ApiClient(Settings.from_env({**BASE, **env}))
    client._client = httpx.AsyncClient(transport=httpx.MockTransport(record))
    server._client = client
    return sent


@pytest.fixture(autouse=True)
def _reset_client():
    yield
    server._client = None


# ---- registration ---------------------------------------------------------

def test_all_tools_registered():
    assert EXPECTED_TOOLS <= set(_tools())


def test_tools_have_descriptions_and_schemas():
    for name, tool in _tools().items():
        if name not in EXPECTED_TOOLS:
            continue
        assert tool.description and tool.description.strip(), f"{name} missing description"
        assert tool.input_schema and "properties" in tool.input_schema, f"{name} missing schema"


def test_only_write_tools_take_confirm():
    tools = _tools()
    for name in EXPECTED_TOOLS:
        has_confirm = "confirm" in tools[name].input_schema["properties"]
        assert has_confirm == (name in WRITE_TOOLS), name


# ---- settings -------------------------------------------------------------

def test_settings_requires_credentials():
    with pytest.raises(ConfigError):
        Settings.from_env({})


def test_settings_appends_api_and_derives_origin():
    s = Settings.from_env({**BASE, "SEMAPHORE_URL": "https://semaphore.example.com/"})
    assert s.base_url == "https://semaphore.example.com/api"
    assert s.base_origin == "https://semaphore.example.com"
    assert s.transport == "stdio" and s.httpx_verify is True and s.default_project is None
    assert Settings.from_env({**BASE, "SEMAPHORE_URL": "https://x.example/api"}).base_url == "https://x.example/api"


def test_settings_default_project_and_bad_values():
    assert Settings.from_env({**BASE, "SEMAPHORE_PROJECT_ID": "3"}).default_project == 3
    with pytest.raises(ConfigError):
        Settings.from_env({**BASE, "MCP_TRANSPORT": "carrier-pigeon"})
    with pytest.raises(ConfigError):
        Settings.from_env({**BASE, "SEMAPHORE_URL": "semaphore.example.com"})


def test_write_flags_default_to_off_and_confirm():
    s = Settings.from_env(BASE)
    assert s.allow_write is False and s.confirm_write is True


# ---- reads ----------------------------------------------------------------

def test_project_required_without_default():
    _mock(lambda r: httpx.Response(200, json=[]))
    with pytest.raises(ValueError, match="SEMAPHORE_PROJECT_ID"):
        asyncio.run(server.list_templates())


def test_list_templates_uses_default_project_bearer_and_filters():
    def handler(r: httpx.Request) -> httpx.Response:
        assert r.url.path == "/api/project/3/templates"
        assert r.url.params["sort"] == "name" and r.url.params["order"] == "asc"
        assert r.headers["authorization"] == "Bearer tok-123456789"
        return httpx.Response(200, json=[
            {"id": 1, "name": "Deploy web", "playbook": "web.yml", "last_task": {"id": 9, "status": "success"}},
            {"id": 2, "name": "Patch DB", "playbook": "db.yml"},
        ])

    _mock(handler, SEMAPHORE_PROJECT_ID="3")
    out = asyncio.run(server.list_templates(query="web"))
    assert out["count"] == 1
    assert out["items"][0] == {"id": 1, "name": "Deploy web", "playbook": "web.yml",
                               "last_task.id": 9, "last_task.status": "success"}


def test_list_tasks_filters_and_sorts():
    tasks = [
        {"id": 1, "template_id": 5, "status": "success"},
        {"id": 3, "template_id": 5, "status": "error"},
        {"id": 2, "template_id": 6, "status": "error"},
    ]
    _mock(lambda r: httpx.Response(200, json=tasks))
    out = asyncio.run(server.list_tasks(project_id=1, status="error"))
    assert [t["id"] for t in out["items"]] == [3, 2]
    out = asyncio.run(server.list_tasks(project_id=1, template_id=5, limit=1))
    assert [t["id"] for t in out["items"]] == [3]
    with pytest.raises(ValueError, match="Unknown status"):
        asyncio.run(server.list_tasks(project_id=1, status="exploded"))


def test_get_task_output_tail_and_grep():
    rows = [{"task_id": 7, "time": f"t{i}", "output": line} for i, line in enumerate(
        ["PLAY [all]", "ok: [web1]", "fatal: [web2]: UNREACHABLE", "PLAY RECAP", "web2 : failed=1"])]
    _mock(lambda r: httpx.Response(200, json=rows))
    out = asyncio.run(server.get_task_output(7, project_id=1, tail=2))
    assert out["output"] == "PLAY RECAP\nweb2 : failed=1" and out["total_lines"] == 5
    out = asyncio.run(server.get_task_output(7, project_id=1, contains="FATAL", with_time=True))
    assert out["output"] == "t2  fatal: [web2]: UNREACHABLE" and out["matched_lines"] == 1


def test_semaphore_get_stays_on_host_and_strips_api_prefix():
    sent = _mock(lambda r: httpx.Response(200, json={"ok": True}))
    assert asyncio.run(server.semaphore_get("api/project/1/views")) == {"ok": True}
    assert sent[0].url.path == "/api/project/1/views"
    with pytest.raises(ValueError, match="configured host"):
        asyncio.run(server.semaphore_get("https://evil.example.com/api/info"))
    with pytest.raises(ValueError, match="configured host"):
        asyncio.run(server.semaphore_get("https://semaphore.example.com.evil.io/api/info"))


def test_api_errors_are_clean():
    _mock(lambda r: httpx.Response(401, json={"error": "invalid token"}))
    with pytest.raises(server.ApiError, match="SEMAPHORE_API_TOKEN"):
        asyncio.run(server.list_projects())


# ---- writes ---------------------------------------------------------------

def test_write_refused_without_allow_write():
    _mock(lambda r: httpx.Response(201, json={}))
    with pytest.raises(ValueError, match="SEMAPHORE_ALLOW_WRITE"):
        asyncio.run(server.run_task(template_id=1, project_id=1))
    with pytest.raises(ValueError, match="SEMAPHORE_ALLOW_WRITE"):
        asyncio.run(server.stop_task(4, project_id=1))


def test_run_task_needs_matching_confirm_code_and_sends_payload():
    def handler(r: httpx.Request) -> httpx.Response:
        return httpx.Response(201, json={"id": 42, "template_id": 5, "status": "waiting"})

    sent = _mock(handler, SEMAPHORE_ALLOW_WRITE="true")

    async def calls():
        kw = dict(template_id=5, project_id=2, dry_run=True, limit="web*", environment={"v": "1.2"}, tags=["app"])
        preview = await server.run_task(**kw)
        assert preview["status"] == "confirmation_required" and "dry run" in preview["summary"]
        code = preview["confirm_code"]
        assert (await server.run_task(**{**kw, "limit": "db*"}, confirm=code))["status"] == "confirmation_required"
        assert sent == []
        done = await server.run_task(**kw, confirm=code)
        assert done["id"] == 42 and done["status"] == "waiting"

    asyncio.run(calls())
    assert len(sent) == 1 and sent[0].method == "POST" and sent[0].url.path == "/api/project/2/tasks"
    body = json.loads(sent[0].content)
    assert body == {"template_id": 5, "dry_run": True, "limit": "web*",
                    "environment": json.dumps({"v": "1.2"}), "params": {"tags": ["app"]}}


def test_stop_task_runs_directly_when_confirmation_off():
    def handler(r: httpx.Request) -> httpx.Response:
        if r.method == "POST":
            return httpx.Response(204)
        return httpx.Response(200, json={"id": 4, "status": "stopped"})

    sent = _mock(handler, SEMAPHORE_ALLOW_WRITE="true", SEMAPHORE_CONFIRM_WRITE="false")
    out = asyncio.run(server.stop_task(4, project_id=1, force=True))
    assert out == {"stopped": True, "task": {"id": 4, "status": "stopped"}}
    assert sent[0].url.path == "/api/project/1/tasks/4/stop" and json.loads(sent[0].content) == {"force": True}


def test_version_is_reported():
    """pyproject, __version__ and the MCP handshake's serverInfo.version agree."""
    import pathlib
    import tomllib

    from semaphore_mcp import __version__, server as srv

    pyproject = tomllib.loads((pathlib.Path(__file__).parents[1] / "pyproject.toml").read_text(encoding="utf-8"))
    assert __version__ == pyproject["project"]["version"]
    assert srv.mcp.version == __version__
