"""save_* / delete_object / list_schedules against a small stateful fake of the Semaphore API (no network)."""

from __future__ import annotations

import asyncio
import json
import re

import httpx
import pytest

from semaphore_mcp import server
from semaphore_mcp.config import Settings

BASE = {"SEMAPHORE_URL": "https://semaphore.example.com", "SEMAPHORE_API_TOKEN": "tok-123456789",
        "SEMAPHORE_PROJECT_ID": "1", "SEMAPHORE_ALLOW_WRITE": "true"}


class FakeSemaphore:
    """Project 1 with one object of each kind; records every request."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.store: dict[str, dict[int, dict]] = {
            "templates": {5: {"id": 5, "project_id": 1, "name": "Deploy web", "app": "ansible", "playbook": "web.yml",
                              "repository_id": 2, "inventory_id": 3, "environment_id": 4, "arguments": "[]",
                              "vaults": [{"id": 9, "name": "vault", "type": "password", "vault_key_id": 7}],
                              "last_task": {"id": 77, "status": "success"}, "survey_vars": []}},
            "inventory": {3: {"id": 3, "project_id": 1, "name": "prod", "type": "static", "inventory": "[web]\nweb1",
                              "ssh_key_id": 6, "ssh_key": {"id": 6, "name": "deploy"}}},
            "environment": {4: {"id": 4, "project_id": 1, "name": "prod vars", "json": "{}", "env": "{}",
                                "password": "", "secrets": [{"id": 1, "name": "DB_PASSWORD", "type": "env"}]}},
            "repositories": {2: {"id": 2, "project_id": 1, "name": "ops", "git_url": "git@git.example.com:ops/ansible.git",
                                 "git_branch": "main", "ssh_key_id": 6}},
            "schedules": {8: {"id": 8, "project_id": 1, "template_id": 5, "name": "nightly", "cron_format": "0 3 * * *",
                              "active": True}},
            "views": {1: {"id": 1, "project_id": 1, "title": "Prod", "position": 0}},
        }
        self.next_id = 100

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path.removeprefix("/api")
        if m := re.fullmatch(r"/project/1/templates/(\d+)/schedules", path):
            return httpx.Response(200, json=[s for s in self.store["schedules"].values() if s["template_id"] == int(m[1])])
        m = re.fullmatch(r"/project/1/(\w+)(?:/(\d+))?", path)
        if not m or m[1] not in self.store:
            return httpx.Response(404, json={"error": "not found"})
        coll, oid = self.store[m[1]], int(m[2]) if m[2] else None
        body = json.loads(request.content) if request.content else None
        if request.method == "GET":
            if oid is None:
                return httpx.Response(200, json=list(coll.values()))
            return httpx.Response(200, json=coll[oid]) if oid in coll else httpx.Response(404, json={"error": "not found"})
        if request.method == "POST":
            self.next_id += 1
            coll[self.next_id] = {**body, "id": self.next_id}
            return httpx.Response(201, json=coll[self.next_id])
        if request.method == "PUT":
            coll[oid] = body
            return httpx.Response(204)
        if request.method == "DELETE":
            if m[1] == "inventory" and any(t.get("inventory_id") == oid for t in self.store["templates"].values()):
                return httpx.Response(400, json={"error": "Inventory is in use by one or more templates"})
            coll.pop(oid, None)
            return httpx.Response(204)
        return httpx.Response(405)


@pytest.fixture
def fake():
    f = FakeSemaphore()

    def use(**env: str) -> None:
        client = server.ApiClient(Settings.from_env({**BASE, **env}))
        client._client = httpx.AsyncClient(transport=httpx.MockTransport(f))
        server._client = client

    f.use = use
    use()
    yield f
    server._client = None


def run(coro):
    return asyncio.run(coro)


def sent(fake, method: str) -> list[httpx.Request]:
    return [r for r in fake.requests if r.method == method]


def test_create_template_previews_then_creates_with_defaults(fake):
    args = dict(name="Patch servers", playbook="patch.yml", repository_id=2, inventory_id=3, arguments=["--forks", "10"])
    preview = run(server.save_template(**args))
    assert preview["status"] == "confirmation_required" and not sent(fake, "POST")
    assert preview["change"]["create"]["app"] == "ansible"
    out = run(server.save_template(**args, confirm=preview["confirm_code"]))
    body = json.loads(sent(fake, "POST")[0].content)
    assert body["project_id"] == 1 and body["arguments"] == '["--forks", "10"]' and out["created"] is True
    assert out["template"]["name"] == "Patch servers"
    with pytest.raises(ValueError, match="needs: playbook, repository_id"):
        run(server.save_template(name="x"))


def test_update_template_changes_only_given_fields_and_keeps_the_rest(fake):
    preview = run(server.save_template(template_id=5, description="Nightly deploy", git_branch="release"))
    assert preview["diff"] == {"description": {"from": None, "to": "Nightly deploy"},
                               "git_branch": {"from": None, "to": "release"}}
    run(server.save_template(template_id=5, description="Nightly deploy", git_branch="release", confirm=preview["confirm_code"]))
    body = json.loads(sent(fake, "PUT")[0].content)
    assert body["playbook"] == "web.yml" and body["vaults"][0]["vault_key_id"] == 7  # untouched fields go back as they were
    assert "last_task" not in body and body["id"] == 5 and body["project_id"] == 1
    again = run(server.save_template(template_id=5, description="Nightly deploy"))
    assert again["changed"] is False and len(sent(fake, "PUT")) == 1
    with pytest.raises(ValueError, match="type must be"):
        run(server.save_template(template_id=5, type="nightly"))


def test_environment_refuses_secrets_and_keeps_ui_secrets(fake):
    with pytest.raises(ValueError, match="look like secrets"):
        run(server.save_environment(environment_id=4, env_vars={"DB_PASSWORD": "x"}))
    with pytest.raises(ValueError, match="look like secrets"):
        run(server.save_environment(name="x", extra_vars={"api_token": "x"}))
    fake.use(SEMAPHORE_CONFIRM_WRITE="false")
    run(server.save_environment(environment_id=4, extra_vars={"env": "prod", "replicas": 3}))
    body = json.loads(sent(fake, "PUT")[0].content)
    assert body["json"] == '{"env": "prod", "replicas": 3}' and "secrets" not in body and "password" not in body


def test_inventory_repository_schedule_and_view(fake):
    fake.use(SEMAPHORE_CONFIRM_WRITE="false")
    inv = run(server.save_inventory(name="staging", type="static-yaml", inventory="all:\n  hosts:\n    web2:", ssh_key_id=6))
    assert inv["inventory"]["type"] == "static-yaml"
    with pytest.raises(ValueError, match="type must be"):
        run(server.save_inventory(name="x", type="dynamic"))
    with pytest.raises(ValueError, match="credentials"):
        run(server.save_repository(name="x", git_url="https://bot:hunter2@git.example.com/ops.git", git_branch="main", ssh_key_id=6))
    repo = run(server.save_repository(repository_id=2, git_branch="develop"))
    assert repo["diff"] == {"git_branch": {"from": "main", "to": "develop"}}
    with pytest.raises(ValueError, match="5 fields"):
        run(server.save_schedule(template_id=5, cron_format="every night"))
    sched = run(server.save_schedule(template_id=5, cron_format="0 4 * * 1-5", name="weekdays"))
    assert sched["schedule"]["active"] is True
    paused = run(server.save_schedule(schedule_id=8, active=False))
    assert paused["diff"] == {"active": {"from": True, "to": False}}
    listed = run(server.list_schedules(5))
    assert {s["cron_format"] for s in listed["items"]} == {"0 3 * * *", "0 4 * * 1-5"}
    view = run(server.save_view(title="Staging", position=1))
    assert view["view"]["title"] == "Staging"


def test_delete_needs_its_own_switch_and_always_asks(fake):
    fake.use(SEMAPHORE_CONFIRM_WRITE="false")
    with pytest.raises(ValueError, match="SEMAPHORE_ALLOW_DELETE"):
        run(server.delete_object("schedule", 8))
    fake.use(SEMAPHORE_CONFIRM_WRITE="false", SEMAPHORE_ALLOW_DELETE="true")
    preview = run(server.delete_object("schedule", 8))
    assert preview["status"] == "confirmation_required" and "nightly" in preview["summary"] and not sent(fake, "DELETE")
    done = run(server.delete_object("schedule", 8, confirm=preview["confirm_code"]))
    assert done == {"deleted": True, "kind": "schedule", "id": 8, "name": "nightly"} and 8 not in fake.store["schedules"]
    code = run(server.delete_object("inventory", 3))["confirm_code"]
    with pytest.raises(server.ApiError, match="in use"):
        run(server.delete_object("inventory", 3, confirm=code))
    with pytest.raises(ValueError, match="kind must be"):
        run(server.delete_object("project", 1))


def test_writes_refused_without_allow_write(fake):
    fake.use(SEMAPHORE_ALLOW_WRITE="false")
    for call in (server.save_template(template_id=5, description="x"), server.save_view(title="x"),
                 server.delete_object("view", 1)):
        with pytest.raises(ValueError, match="SEMAPHORE_ALLOW_WRITE"):
            run(call)
    assert not sent(fake, "PUT") and not sent(fake, "POST") and not sent(fake, "DELETE")


def test_annotations():
    tools = {t.name: t for t in asyncio.run(server.mcp.list_tools())}
    assert tools["delete_object"].annotations.destructive_hint is True
    for name in ("save_template", "save_inventory", "save_environment", "save_repository", "save_schedule", "save_view"):
        assert tools[name].annotations.read_only_hint is False and tools[name].annotations.destructive_hint is False, name
    assert tools["list_schedules"].annotations.read_only_hint is True
