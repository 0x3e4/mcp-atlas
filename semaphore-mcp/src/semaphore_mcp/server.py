"""MCP server exposing Semaphore UI (Ansible / Terraform / OpenTofu / shell task runner) tools.

Transport defaults to ``stdio`` (for Claude Code); set ``MCP_TRANSPORT=streamable-http`` for an
always-on HTTP server.

Reads: server info, projects, templates, schedules, tasks (history, status, output), inventories,
environments, repositories, access keys (names only) and a raw ``semaphore_get`` escape hatch. Writes (opt-in
behind ``SEMAPHORE_ALLOW_WRITE``): run / stop tasks, and create or change templates, inventories, variable
groups (environments), repositories, schedules and views. Deletes need ``SEMAPHORE_ALLOW_DELETE`` as well and
always ask. Every write first returns a preview + confirm code unless ``SEMAPHORE_CONFIRM_WRITE=false``.
Access keys and secret values stay in the Semaphore UI: no tool writes them.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sys
from dataclasses import dataclass
from typing import Annotated, Any

from mcp.server.mcpserver import MCPServer
from pydantic import Field

from . import __version__
from ._atlas_guard import _SECRET_KEY as _GUARD_SECRET_NAME  # noqa: PLC2701 - the guard's secret-name pattern
from ._atlas_guard import harden, run_http
from .client import ApiClient, ApiError
from .config import ConfigError, Settings

mcp = MCPServer(
    "semaphore-mcp",
    instructions=(
        "Semaphore UI runs Ansible playbooks, Terraform/OpenTofu and shell scripts as 'tasks' started from "
        "'templates' inside 'projects'. Most tools take project_id; it may be omitted when "
        "SEMAPHORE_PROJECT_ID is set. Typical flow: list_templates → run_task → get_task / get_task_output. "
        "To set up automation: save_repository / save_inventory / save_environment → save_template → "
        "save_schedule. "
        "Write tools need the user's confirmation: the first call changes nothing and returns a preview "
        "with a confirm_code. Show the user a short overview of what will change, end with 'Confirm it?', "
        "and only after they say yes repeat the call with confirm=<code>."
    ),
    version=__version__,
)

# Lazily-built shared client so the module imports without credentials (e.g. for tests).
_client: ApiClient | None = None


def _get_client() -> ApiClient:
    global _client
    if _client is None:
        _client = ApiClient(Settings.from_env())
    return _client


def _require_write() -> None:
    """Gate write tools behind the opt-in SEMAPHORE_ALLOW_WRITE flag."""
    if not _get_client().settings.allow_write:
        raise ValueError(
            "Write tools are disabled. Set SEMAPHORE_ALLOW_WRITE=true (and use a token whose user has a "
            "Task Runner / Manager role in the project) to enable them."
        )


# Per-process key: confirm codes are bound to one tool + its exact arguments and die with a restart.
_CONFIRM_KEY = secrets.token_bytes(16)
_CONFIRM_DESC = (
    "Confirm code from this tool's preview. Leave empty on the first call; pass it only after the user "
    "has seen the overview and confirmed."
)


def _confirm(tool: str, change: dict[str, Any], summary: str, code: str | None, *,
             always: bool = False) -> dict[str, Any] | None:
    """Return a preview the agent must confirm with the user, or None when the write may run.

    ``always=True`` (deletes) asks even when SEMAPHORE_CONFIRM_WRITE=false.
    """
    if not _get_client().settings.confirm_write and not always:
        return None
    raw = json.dumps([tool, change], sort_keys=True, default=str).encode()
    expected = hmac.new(_CONFIRM_KEY, raw, hashlib.sha256).hexdigest()[:12]
    if code and hmac.compare_digest(code.strip(), expected):
        return None
    out: dict[str, Any] = {
        "status": "confirmation_required",
        "changed": False,
        "summary": summary,
        "change": change,
        "confirm_code": expected,
        "next": (
            "Show the user a short overview of this change and end with 'Confirm it?'. Only after they "
            f"confirm, call {tool} again with the same arguments and confirm='{expected}'."
        ),
    }
    if code:
        out["note"] = "The confirm code did not match these arguments (changed, expired or restarted) — confirm again."
    return out


# ---- helpers ------------------------------------------------------------

def _clamp(limit: int | None, default: int = 50, maximum: int = 500) -> int:
    """Bound a caller-supplied limit so a tool can't flood the agent's context."""
    if limit is None:
        return default
    return max(1, min(int(limit), maximum))


def _pick(obj: dict[str, Any], fields: tuple[str, ...]) -> dict[str, Any]:
    """Project a dict down to ``fields`` (supports dotted paths like ``a.b.c``); drops empty values."""
    out: dict[str, Any] = {}
    for field in fields:
        cur: Any = obj
        for part in field.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                cur = None
                break
        if cur not in (None, "", [], {}):
            out[field] = cur
    return out


def _project(project_id: int | None) -> int:
    """Resolve the project: the argument, else SEMAPHORE_PROJECT_ID."""
    pid = project_id if project_id is not None else _get_client().settings.default_project
    if pid is None:
        raise ValueError("project_id is required (or set SEMAPHORE_PROJECT_ID). Use list_projects to find it.")
    return int(pid)


def _as_list(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return [d for d in data if isinstance(d, dict)]
    return []


def _shape(items: list[dict[str, Any]], fields: tuple[str, ...], full: bool, limit: int | None = None) -> dict[str, Any]:
    cap = _clamp(limit, default=_get_client().settings.max_rows, maximum=1000) if limit is not None \
        else _get_client().settings.max_rows
    total = len(items)
    rows = items if full else items[:cap]
    out: dict[str, Any] = {"count": total, "items": rows if full else [_pick(i, fields) for i in rows]}
    if not full and total > cap:
        out["truncated"] = f"showing {cap} of {total}; pass a higher limit or full=true"
    return out


_PROJECT_FIELDS = ("id", "name", "type", "created", "max_parallel_tasks", "alert")
_TEMPLATE_FIELDS = (
    "id", "name", "description", "app", "type", "playbook", "inventory_id", "repository_id",
    "environment_id", "view_id", "git_branch", "allow_override_args_in_task",
    "last_task.id", "last_task.status", "last_task.end",
)
_TASK_FIELDS = (
    "id", "template_id", "tpl_alias", "status", "message", "user_name", "created", "start", "end",
    "git_branch", "commit_hash", "limit", "dry_run", "debug", "diff", "inventory_id",
)
_INVENTORY_FIELDS = ("id", "name", "type", "ssh_key_id", "become_key_id", "repository_id", "template_id")
_ENVIRONMENT_FIELDS = ("id", "name")
_REPOSITORY_FIELDS = ("id", "name", "git_url", "git_branch", "ssh_key_id")
_KEY_FIELDS = ("id", "name", "type")

_TASK_STATUSES = ("waiting", "starting", "running", "stopping", "stopped", "success", "error",
                  "confirmed", "rejected")

ProjectId = Annotated[
    int | None,
    Field(description="Project id (see list_projects). Optional when SEMAPHORE_PROJECT_ID is set."),
]


# ---- tools: reads --------------------------------------------------------

@mcp.tool()
async def semaphore_info() -> dict[str, Any]:
    """Semaphore server info (version, Ansible version, features) and the user the token belongs to."""
    client = _get_client()
    info = await client.get("/info") or {}
    try:
        me = await client.get("/user/") or {}
    except ApiError:
        me = {}
    return {"info": info, "user": _pick(me, ("id", "username", "name", "email", "admin"))}


@mcp.tool()
async def list_projects(
    full: Annotated[bool, Field(description="Return full objects instead of a trimmed summary.")] = False,
) -> dict[str, Any]:
    """List the projects the token's user can see."""
    data = _as_list(await _get_client().get("/projects"))
    return _shape(data, _PROJECT_FIELDS, full)


@mcp.tool()
async def list_templates(
    project_id: ProjectId = None,
    query: Annotated[str | None, Field(description="Case-insensitive filter on name / description / playbook.")] = None,
    full: Annotated[bool, Field(description="Return full objects (incl. survey vars, last task).")] = False,
) -> dict[str, Any]:
    """List task templates of a project (what can be run), each with its last task's status."""
    pid = _project(project_id)
    data = _as_list(await _get_client().get(f"/project/{pid}/templates", params={"sort": "name", "order": "asc"}))
    if query:
        q = query.lower()
        data = [t for t in data if any(q in str(t.get(k) or "").lower() for k in ("name", "description", "playbook"))]
    return _shape(data, _TEMPLATE_FIELDS, full)


@mcp.tool()
async def get_template(
    template_id: Annotated[int, Field(description="Template id (see list_templates).")],
    project_id: ProjectId = None,
) -> dict[str, Any]:
    """Get one template in full: playbook, inventory, repository, environment, arguments, survey variables."""
    pid = _project(project_id)
    return await _get_client().get(f"/project/{pid}/templates/{template_id}") or {}


@mcp.tool()
async def list_tasks(
    project_id: ProjectId = None,
    template_id: Annotated[int | None, Field(description="Only tasks of this template.")] = None,
    status: Annotated[
        str | None,
        Field(description="Only these statuses, comma-separated: " + ", ".join(_TASK_STATUSES) + "."),
    ] = None,
    limit: Annotated[int, Field(description="Max tasks to return (newest first).", ge=1, le=200)] = 50,
    full: Annotated[bool, Field(description="Return full task objects.")] = False,
) -> dict[str, Any]:
    """Recent task runs of a project (up to the last 200), newest first — who ran what, when, and how it ended."""
    pid = _project(project_id)
    data = _as_list(await _get_client().get(f"/project/{pid}/tasks/last"))
    if template_id is not None:
        data = [t for t in data if t.get("template_id") == template_id]
    if status:
        wanted = {s.strip().lower() for s in status.split(",") if s.strip()}
        unknown = wanted - set(_TASK_STATUSES)
        if unknown:
            raise ValueError(f"Unknown status {sorted(unknown)}; use {', '.join(_TASK_STATUSES)}.")
        data = [t for t in data if str(t.get("status", "")).lower() in wanted]
    data.sort(key=lambda t: t.get("id") or 0, reverse=True)
    data = data[: _clamp(limit, maximum=200)]
    return _shape(data, _TASK_FIELDS, full, limit=limit)


@mcp.tool()
async def get_task(
    task_id: Annotated[int, Field(description="Task id (see list_tasks or run_task).")],
    project_id: ProjectId = None,
) -> dict[str, Any]:
    """Get one task: status (waiting/running/success/error/…), timing, parameters and who started it."""
    pid = _project(project_id)
    return await _get_client().get(f"/project/{pid}/tasks/{task_id}") or {}


@mcp.tool()
async def get_task_output(
    task_id: Annotated[int, Field(description="Task id.")],
    project_id: ProjectId = None,
    tail: Annotated[int, Field(description="Only the last N lines (0 = all, capped at 2000).", ge=0, le=2000)] = 200,
    contains: Annotated[
        str | None,
        Field(description="Only lines containing this text (case-insensitive), e.g. 'fatal', 'failed=', 'error'."),
    ] = None,
    with_time: Annotated[bool, Field(description="Prefix each line with its timestamp.")] = False,
) -> dict[str, Any]:
    """The console output (Ansible / Terraform / shell log) of a task — the place to see why a run failed.

    Defaults to the last 200 lines; use ``contains`` to grep (e.g. 'fatal' or 'PLAY RECAP').
    """
    pid = _project(project_id)
    rows = _as_list(await _get_client().get(f"/project/{pid}/tasks/{task_id}/output"))
    total = len(rows)
    if contains:
        needle = contains.lower()
        rows = [r for r in rows if needle in str(r.get("output") or "").lower()]
    matched = len(rows)
    cap = 2000 if tail == 0 else tail
    rows = rows[-cap:]
    lines = [f"{r.get('time', '')}  {r.get('output', '')}" if with_time else str(r.get("output") or "") for r in rows]
    out: dict[str, Any] = {"task_id": task_id, "total_lines": total, "returned": len(lines), "output": "\n".join(lines)}
    if contains:
        out["matched_lines"] = matched
    return out


@mcp.tool()
async def list_inventories(
    project_id: ProjectId = None,
    full: Annotated[bool, Field(description="Return full objects incl. the inventory text.")] = False,
) -> dict[str, Any]:
    """Inventories of a project (static, file, terraform workspace …)."""
    pid = _project(project_id)
    return _shape(_as_list(await _get_client().get(f"/project/{pid}/inventory")), _INVENTORY_FIELDS, full)


@mcp.tool()
async def list_environments(
    project_id: ProjectId = None,
    full: Annotated[bool, Field(description="Return full objects incl. extra vars / env vars (secrets stay masked).")] = False,
) -> dict[str, Any]:
    """Variable groups ('environments') of a project — extra vars and environment variables for tasks."""
    pid = _project(project_id)
    return _shape(_as_list(await _get_client().get(f"/project/{pid}/environment")), _ENVIRONMENT_FIELDS, full)


@mcp.tool()
async def list_repositories(
    project_id: ProjectId = None,
    full: Annotated[bool, Field(description="Return full objects.")] = False,
) -> dict[str, Any]:
    """Git repositories of a project (URL, branch, access key)."""
    pid = _project(project_id)
    return _shape(_as_list(await _get_client().get(f"/project/{pid}/repositories")), _REPOSITORY_FIELDS, full)


@mcp.tool()
async def list_keys(
    project_id: ProjectId = None,
) -> dict[str, Any]:
    """Key store entries of a project — names and types only (SSH key, login/password, …), never secrets."""
    pid = _project(project_id)
    return _shape(_as_list(await _get_client().get(f"/project/{pid}/keys")), _KEY_FIELDS, False)


@mcp.tool()
async def semaphore_get(
    path: Annotated[
        str,
        Field(description="API path below /api, e.g. '/project/1/templates/5/schedules' or '/project/1/views', "
                          "or a full URL on the configured host."),
    ],
    params: Annotated[dict[str, Any] | None, Field(description="Optional query parameters.")] = None,
) -> Any:
    """Escape hatch: raw read-only GET against any Semaphore API endpoint (schedules, views, users, events …).

    Only GET is supported, and absolute URLs must target the configured host.
    """
    client = _get_client()
    if path.startswith(("http://", "https://")) and not path.startswith(client.settings.base_origin + "/"):
        raise ValueError(f"semaphore_get only allows the configured host ({client.settings.base_origin}).")
    data = await client.get(path, params=params)
    return data if data is not None else {}


# ---- tools: writes (opt-in, gated by SEMAPHORE_ALLOW_WRITE) --------------

@mcp.tool()
async def run_task(
    template_id: Annotated[int | None, Field(description="Template to run (see list_templates).")] = None,
    template_name: Annotated[str | None, Field(description="Alternatively the template's exact name.")] = None,
    project_id: ProjectId = None,
    message: Annotated[str | None, Field(description="Note shown with the task in Semaphore (why it was run).")] = None,
    dry_run: Annotated[bool, Field(description="Ansible --check (no changes on the hosts).")] = False,
    diff: Annotated[bool, Field(description="Ansible --diff.")] = False,
    debug: Annotated[bool, Field(description="Verbose output (-vvvv).")] = False,
    limit: Annotated[str | None, Field(description="Ansible --limit host pattern; needs 'allow override' on the template.")] = None,
    tags: Annotated[list[str] | None, Field(description="Ansible --tags.")] = None,
    skip_tags: Annotated[list[str] | None, Field(description="Ansible --skip-tags.")] = None,
    git_branch: Annotated[str | None, Field(description="Branch to check out instead of the template's.")] = None,
    inventory_id: Annotated[int | None, Field(description="Use another inventory than the template's.")] = None,
    environment: Annotated[
        dict[str, Any] | None,
        Field(description="Extra vars / survey answers for this run, e.g. {\"version\": \"1.2.3\"}."),
    ] = None,
    arguments: Annotated[
        list[str] | None,
        Field(description="Extra CLI arguments; needs 'allow override args' on the template."),
    ] = None,
    confirm: Annotated[str | None, Field(description=_CONFIRM_DESC)] = None,
) -> dict[str, Any]:
    """Start a task from a template (WRITE — requires SEMAPHORE_ALLOW_WRITE). Returns the queued task.

    Use dry_run=true for an Ansible check run. Follow up with get_task / get_task_output.
    """
    _require_write()
    if template_id is None and not template_name:
        raise ValueError("Give template_id or template_name (see list_templates).")
    pid = _project(project_id)
    payload: dict[str, Any] = {}
    if template_id is not None:
        payload["template_id"] = template_id
    else:
        payload["template_name"] = template_name
    for key, value in (("message", message), ("limit", limit), ("git_branch", git_branch),
                       ("inventory_id", inventory_id)):
        if value not in (None, ""):
            payload[key] = value
    for key, value in (("dry_run", dry_run), ("diff", diff), ("debug", debug)):
        if value:
            payload[key] = True
    if environment:
        payload["environment"] = json.dumps(environment)
    if arguments:
        payload["arguments"] = json.dumps(arguments)
    params: dict[str, Any] = {}
    if tags:
        params["tags"] = tags
    if skip_tags:
        params["skip_tags"] = skip_tags
    if params:
        payload["params"] = params

    target = f"template {template_id}" if template_id is not None else f"template '{template_name}'"
    flags = [f for f, on in (("dry run", dry_run), ("diff", diff), ("debug", debug)) if on]
    summary = f"Run {target} in project {pid}" + (f" ({', '.join(flags)})" if flags else "") + \
        (f", limit {limit}" if limit else "") + "."
    if preview := _confirm("run_task", {"project_id": pid, **payload}, summary, confirm):
        return preview
    data = await _get_client().post(f"/project/{pid}/tasks", json=payload) or {}
    out = _pick(data, _TASK_FIELDS)
    out["next"] = "Poll get_task for the status; read get_task_output for the log."
    return out


@mcp.tool()
async def stop_task(
    task_id: Annotated[int, Field(description="The running task to stop.")],
    project_id: ProjectId = None,
    force: Annotated[bool, Field(description="Kill the process immediately instead of a graceful stop.")] = False,
    confirm: Annotated[str | None, Field(description=_CONFIRM_DESC)] = None,
) -> dict[str, Any]:
    """Stop a running task (WRITE, destructive — requires SEMAPHORE_ALLOW_WRITE). Interrupting a playbook
    can leave hosts half-configured."""
    _require_write()
    pid = _project(project_id)
    summary = f"{'Force-kill' if force else 'Stop'} task {task_id} in project {pid}."
    if preview := _confirm("stop_task", {"project_id": pid, "task_id": task_id, "force": force}, summary, confirm):
        return preview
    await _get_client().post(f"/project/{pid}/tasks/{task_id}/stop", json={"force": force})
    task = await _get_client().get(f"/project/{pid}/tasks/{task_id}") or {}
    return {"stopped": True, "task": _pick(task, _TASK_FIELDS)}


# ---- tools: create / change / delete project objects ------------------------

_APP = re.compile(r"^[a-z0-9_-]{1,32}$")
_CRON = re.compile(r"^\S+(\s+\S+){4,5}$")
_URL_CREDENTIALS = re.compile(r"^[a-z][a-z0-9+.-]*://[^/@\s]+:[^/@\s]*@", re.I)
_SURVEY_TYPES = ("", "int", "enum", "select", "secret", "text")


@dataclass(frozen=True)
class _Kind:
    """A project object the save_* / delete_object tools manage."""

    path: str  # collection path below /project/{pid}/
    label: str  # human label
    fields: tuple[str, ...]  # attributes a PUT / POST accepts (from the API spec's *Request schema)
    required: tuple[str, ...]  # needed to create one
    name_field: str = "name"
    drop_on_update: tuple[str, ...] = ()  # read back from GET but must not be sent back


_KINDS: dict[str, _Kind] = {
    "template": _Kind(
        "templates", "template",
        ("name", "app", "playbook", "repository_id", "inventory_id", "environment_id", "view_id", "description",
         "git_branch", "arguments", "allow_override_args_in_task", "survey_vars", "working_directory", "type",
         "start_version", "build_template_id", "autorun", "suppress_success_alerts", "suppress_error_alerts",
         "limit", "vaults", "task_params"),
        ("name", "app", "playbook", "repository_id"),
    ),
    "inventory": _Kind("inventory", "inventory",
                       ("name", "type", "inventory", "ssh_key_id", "become_key_id", "repository_id"),
                       ("name", "type")),
    "environment": _Kind("environment", "variable group (environment)", ("name", "json", "env"), ("name",),
                         drop_on_update=("secrets", "password")),
    "repository": _Kind("repositories", "repository", ("name", "git_url", "git_branch", "ssh_key_id"),
                        ("name", "git_url", "git_branch", "ssh_key_id")),
    "schedule": _Kind("schedules", "schedule", ("name", "template_id", "cron_format", "active", "type", "run_at",
                                                "task_params"),
                      ("template_id", "cron_format")),
    "view": _Kind("views", "view", ("title", "position"), ("title",), name_field="title"),
}


def _secret_name(name: str) -> bool:
    return bool(_GUARD_SECRET_NAME.match(name)) or any(
        part in name.lower() for part in ("password", "passwd", "secret", "token", "apikey", "api_key", "private"))


def _changes(**values: Any) -> dict[str, Any]:
    return {k: v for k, v in values.items() if v is not None}


async def _save(kind_name: str, object_id: int | None, project_id: int | None, changes: dict[str, Any],
                tool: str, confirm: str | None) -> dict[str, Any]:
    """Create (no id) or change (id) one project object, with a preview of exactly what will be sent."""
    _require_write()
    kind = _KINDS[kind_name]
    pid = _project(project_id)
    client = _get_client()
    if not changes:
        raise ValueError(f"Nothing to set for the {kind.label}.")
    if object_id is None:
        missing = [f for f in kind.required if changes.get(f) in (None, "")]
        if missing:
            raise ValueError(f"Creating a {kind.label} needs: {', '.join(missing)}.")
        body = {**changes, "project_id": pid}
        name = changes.get(kind.name_field) or ""
        summary = f"Create {kind.label} '{name}' in project {pid}."
        change = {"project_id": pid, "kind": kind_name, "create": changes}
        if preview := _confirm(tool, change, summary, confirm):
            return preview
        created = await client.post(f"/project/{pid}/{kind.path}", json=body) or {}
        return {"created": True, "kind": kind_name, kind_name: created}

    current = await client.get(f"/project/{pid}/{kind.path}/{object_id}") or {}
    if not isinstance(current, dict) or not current:
        raise ValueError(f"No {kind.label} {object_id} in project {pid}.")
    diff = {k: {"from": current.get(k), "to": v} for k, v in changes.items() if current.get(k) != v}
    if not diff:
        return {"changed": False, "kind": kind_name, "id": object_id, "note": "Already set that way; nothing sent."}
    body = {k: current[k] for k in kind.fields if k in current and k not in kind.drop_on_update}
    body.update(changes)
    body.update({"id": object_id, "project_id": pid})
    name = current.get(kind.name_field) or object_id
    summary = f"Change {kind.label} '{name}' (id {object_id}) in project {pid}: {', '.join(diff)}."
    change = {"project_id": pid, "kind": kind_name, "id": object_id, "set": changes}
    if preview := _confirm(tool, change, summary, confirm):
        preview["diff"] = diff
        return preview
    await client.put(f"/project/{pid}/{kind.path}/{object_id}", json=body)
    after = await client.get(f"/project/{pid}/{kind.path}/{object_id}") or {}
    return {"changed": True, "kind": kind_name, "id": object_id, "diff": diff, kind_name: after}


@mcp.tool()
async def list_schedules(
    template_id: Annotated[int, Field(description="Template whose schedules to list (see list_templates).")],
    project_id: ProjectId = None,
) -> dict[str, Any]:
    """Cron schedules of a template: when it runs automatically, and whether each schedule is active."""
    pid = _project(project_id)
    data = _as_list(await _get_client().get(f"/project/{pid}/templates/{template_id}/schedules"))
    return _shape(data, ("id", "name", "cron_format", "active", "type", "run_at", "template_id"), False)


@mcp.tool()
async def save_template(
    template_id: Annotated[int | None, Field(description="Template to change; omit to create a new one.")] = None,
    project_id: ProjectId = None,
    name: Annotated[str | None, Field(description="Template name (required to create).")] = None,
    app: Annotated[str | None, Field(description="Runner: ansible (default for new templates), terraform, tofu, terragrunt, bash, powershell, python, pulumi.")] = None,
    playbook: Annotated[str | None, Field(description="Playbook / script path inside the repository, e.g. 'site.yml' (required to create).")] = None,
    repository_id: Annotated[int | None, Field(description="Repository (see list_repositories; required to create).")] = None,
    inventory_id: Annotated[int | None, Field(description="Inventory (see list_inventories); Ansible templates need one.")] = None,
    environment_id: Annotated[int | None, Field(description="Variable group (see list_environments).")] = None,
    view_id: Annotated[int | None, Field(description="View (tab) the template appears under.")] = None,
    description: Annotated[str | None, Field(description="Description shown in Semaphore.")] = None,
    git_branch: Annotated[str | None, Field(description="Branch to check out (else the repository's).")] = None,
    arguments: Annotated[list[str] | None, Field(description="Extra CLI arguments, e.g. ['--forks', '10'].")] = None,
    allow_override_args_in_task: Annotated[bool | None, Field(description="Let a task run override arguments / limit.")] = None,
    limit: Annotated[str | None, Field(description="Default Ansible --limit host pattern.")] = None,
    survey_vars: Annotated[list[dict[str, Any]] | None, Field(description="Questions asked before each run: [{\"name\": \"version\", \"title\": \"Version\", \"type\": \"text\"|\"int\"|\"enum\"|\"select\"|\"secret\"|\"\", \"required\": true, \"default_value\": \"…\", \"values\": [{\"name\": …, \"value\": …}]}]. Replaces the whole list.")] = None,
    working_directory: Annotated[str | None, Field(description="Working directory inside the repository.")] = None,
    type: Annotated[str | None, Field(description="'' (task), 'build' or 'deploy'.")] = None,
    start_version: Annotated[str | None, Field(description="Build templates: first version number.")] = None,
    build_template_id: Annotated[int | None, Field(description="Deploy templates: the build template they deploy.")] = None,
    autorun: Annotated[bool | None, Field(description="Deploy templates: run after each successful build.")] = None,
    suppress_success_alerts: Annotated[bool | None, Field(description="No alert on success.")] = None,
    confirm: Annotated[str | None, Field(description=_CONFIRM_DESC)] = None,
) -> dict[str, Any]:
    """Create or change a task template (WRITE — requires SEMAPHORE_ALLOW_WRITE).

    Without template_id a new template is created; with it, only the fields you pass change (the preview
    shows old → new). Needs a project role that may manage templates (Manager / Owner).
    """
    if app is not None and not _APP.match(app):
        raise ValueError("app must be a runner name such as ansible, terraform, tofu, bash, powershell, python.")
    if type is not None and type not in ("", "build", "deploy"):
        raise ValueError("type must be '', 'build' or 'deploy'.")
    if survey_vars is not None:
        for var in survey_vars:
            if not isinstance(var, dict) or not var.get("name"):
                raise ValueError("Each survey var needs at least a name.")
            if var.get("type", "") not in _SURVEY_TYPES:
                raise ValueError(f"Survey var type must be one of {_SURVEY_TYPES}; got {var.get('type')!r}.")
    changes = _changes(
        name=name, app=app or ("ansible" if template_id is None else None), playbook=playbook,
        repository_id=repository_id, inventory_id=inventory_id, environment_id=environment_id, view_id=view_id,
        description=description, git_branch=git_branch,
        arguments=json.dumps(arguments) if arguments is not None else None,
        allow_override_args_in_task=allow_override_args_in_task, limit=limit, survey_vars=survey_vars,
        working_directory=working_directory, type=type, start_version=start_version,
        build_template_id=build_template_id, autorun=autorun, suppress_success_alerts=suppress_success_alerts,
    )
    if template_id is not None and list(changes) == []:
        raise ValueError("Nothing to change: pass at least one field.")
    return await _save("template", template_id, project_id, changes, "save_template", confirm)


@mcp.tool()
async def save_inventory(
    inventory_id: Annotated[int | None, Field(description="Inventory to change; omit to create one.")] = None,
    project_id: ProjectId = None,
    name: Annotated[str | None, Field(description="Inventory name (required to create).")] = None,
    type: Annotated[str | None, Field(description="static (INI text), static-yaml, file (path in a repository) or terraform-workspace (required to create).")] = None,
    inventory: Annotated[str | None, Field(description="The inventory: INI / YAML text for static types, the file path for 'file', the workspace name for 'terraform-workspace'.")] = None,
    ssh_key_id: Annotated[int | None, Field(description="Access key used to connect to the hosts (see list_keys).")] = None,
    become_key_id: Annotated[int | None, Field(description="Access key for become / sudo.")] = None,
    repository_id: Annotated[int | None, Field(description="Repository holding the inventory file (type 'file').")] = None,
    confirm: Annotated[str | None, Field(description=_CONFIRM_DESC)] = None,
) -> dict[str, Any]:
    """Create or change an inventory (WRITE — requires SEMAPHORE_ALLOW_WRITE). Only the fields you pass change."""
    if type is not None and type not in ("static", "static-yaml", "file", "terraform-workspace"):
        raise ValueError("type must be static, static-yaml, file or terraform-workspace.")
    changes = _changes(name=name, type=type, inventory=inventory, ssh_key_id=ssh_key_id,
                       become_key_id=become_key_id, repository_id=repository_id)
    return await _save("inventory", inventory_id, project_id, changes, "save_inventory", confirm)


@mcp.tool()
async def save_environment(
    environment_id: Annotated[int | None, Field(description="Variable group to change; omit to create one.")] = None,
    project_id: ProjectId = None,
    name: Annotated[str | None, Field(description="Name (required to create).")] = None,
    extra_vars: Annotated[dict[str, Any] | None, Field(description="Ansible extra vars, e.g. {\"env\": \"prod\"}. Replaces the whole set.")] = None,
    env_vars: Annotated[dict[str, str] | None, Field(description="Environment variables for the task process. Replaces the whole set.")] = None,
    confirm: Annotated[str | None, Field(description=_CONFIRM_DESC)] = None,
) -> dict[str, Any]:
    """Create or change a variable group / environment (WRITE — requires SEMAPHORE_ALLOW_WRITE).

    Only plain values: names that look like secrets (password, token, secret, key …) are refused. Put secrets
    into the group's secret fields in the Semaphore UI; this tool never reads or changes them.
    """
    for label, values in (("extra_vars", extra_vars), ("env_vars", env_vars)):
        bad = sorted(k for k in (values or {}) if _secret_name(str(k)))
        if bad:
            raise ValueError(f"{label} {bad} look like secrets; set them as secrets in the Semaphore UI instead.")
    changes = _changes(name=name, json=json.dumps(extra_vars) if extra_vars is not None else None,
                       env=json.dumps(env_vars) if env_vars is not None else None)
    return await _save("environment", environment_id, project_id, changes, "save_environment", confirm)


@mcp.tool()
async def save_repository(
    repository_id: Annotated[int | None, Field(description="Repository to change; omit to create one.")] = None,
    project_id: ProjectId = None,
    name: Annotated[str | None, Field(description="Name (required to create).")] = None,
    git_url: Annotated[str | None, Field(description="Clone URL, e.g. git@git.example.com:ops/ansible.git (required to create; no credentials in the URL).")] = None,
    git_branch: Annotated[str | None, Field(description="Branch (required to create).")] = None,
    ssh_key_id: Annotated[int | None, Field(description="Access key for the clone (see list_keys; a 'None' key for public repos). Required to create.")] = None,
    confirm: Annotated[str | None, Field(description=_CONFIRM_DESC)] = None,
) -> dict[str, Any]:
    """Create or change a Git repository entry (WRITE — requires SEMAPHORE_ALLOW_WRITE)."""
    if git_url and _URL_CREDENTIALS.match(git_url):
        raise ValueError("git_url carries credentials; use an access key (ssh_key_id) instead.")
    changes = _changes(name=name, git_url=git_url, git_branch=git_branch, ssh_key_id=ssh_key_id)
    return await _save("repository", repository_id, project_id, changes, "save_repository", confirm)


@mcp.tool()
async def save_schedule(
    schedule_id: Annotated[int | None, Field(description="Schedule to change; omit to create one.")] = None,
    project_id: ProjectId = None,
    template_id: Annotated[int | None, Field(description="Template to run (required to create).")] = None,
    cron_format: Annotated[str | None, Field(description="Cron expression, e.g. '0 3 * * 1-5' (03:00 on weekdays). Required to create.")] = None,
    name: Annotated[str | None, Field(description="Name of the schedule.")] = None,
    active: Annotated[bool | None, Field(description="Whether the schedule runs (false = paused).")] = None,
    confirm: Annotated[str | None, Field(description=_CONFIRM_DESC)] = None,
) -> dict[str, Any]:
    """Create, change, pause or resume a cron schedule (WRITE — requires SEMAPHORE_ALLOW_WRITE).

    A schedule starts tasks on its own; check the cron expression and the template in the preview.
    """
    if cron_format is not None and not _CRON.match(cron_format.strip()):
        raise ValueError("cron_format needs 5 fields (minute hour day month weekday), e.g. '0 3 * * 1-5'.")
    changes = _changes(template_id=template_id, cron_format=cron_format.strip() if cron_format else None,
                       name=name, active=active)
    if schedule_id is None and "active" not in changes:
        changes["active"] = True
    return await _save("schedule", schedule_id, project_id, changes, "save_schedule", confirm)


@mcp.tool()
async def save_view(
    view_id: Annotated[int | None, Field(description="View to change; omit to create one.")] = None,
    project_id: ProjectId = None,
    title: Annotated[str | None, Field(description="Title of the view (tab) that groups templates (required to create).")] = None,
    position: Annotated[int | None, Field(description="Order among the views.")] = None,
    confirm: Annotated[str | None, Field(description=_CONFIRM_DESC)] = None,
) -> dict[str, Any]:
    """Create or rename / reorder a view, the tabs templates are grouped under (WRITE — requires
    SEMAPHORE_ALLOW_WRITE). Assign templates with save_template(view_id=…)."""
    changes = _changes(title=title, position=position)
    return await _save("view", view_id, project_id, changes, "save_view", confirm)


@mcp.tool()
async def delete_object(
    kind: Annotated[str, Field(description="template, inventory, environment, repository, schedule or view.")],
    object_id: Annotated[int, Field(description="Id of the object to delete.")],
    project_id: ProjectId = None,
    confirm: Annotated[str | None, Field(description=_CONFIRM_DESC)] = None,
) -> dict[str, Any]:
    """Delete a template, inventory, variable group, repository, schedule or view (WRITE, destructive —
    requires SEMAPHORE_ALLOW_WRITE and SEMAPHORE_ALLOW_DELETE).

    Always asks first, even with SEMAPHORE_CONFIRM_WRITE=false. Deleting a template also removes its task
    history; Semaphore refuses to delete an inventory, repository or variable group still used by templates.
    """
    _require_write()
    if not _get_client().settings.allow_delete:
        raise ValueError("Deletes are disabled. Set SEMAPHORE_ALLOW_DELETE=true (on top of SEMAPHORE_ALLOW_WRITE).")
    if kind not in _KINDS:
        raise ValueError(f"kind must be one of {', '.join(_KINDS)}.")
    spec = _KINDS[kind]
    pid = _project(project_id)
    current = await _get_client().get(f"/project/{pid}/{spec.path}/{object_id}") or {}
    if not isinstance(current, dict) or not current:
        raise ValueError(f"No {spec.label} {object_id} in project {pid}.")
    name = current.get(spec.name_field) or object_id
    warning = " Its task history goes with it." if kind == "template" else ""
    summary = f"DELETE {spec.label} '{name}' (id {object_id}) in project {pid}.{warning}"
    change = {"project_id": pid, "kind": kind, "id": object_id, "name": name}
    if preview := _confirm("delete_object", change, summary, confirm, always=True):
        return preview
    await _get_client().delete(f"/project/{pid}/{spec.path}/{object_id}")
    return {"deleted": True, "kind": kind, "id": object_id, "name": name}


# ---- security guard (shared across mcp-atlas, see _atlas_guard.py) ---------

GUARD = harden(
    mcp, server="semaphore-mcp", version=__version__, errors=(ApiError,),
    # Task logs, task notes and template descriptions are written by other people / playbooks.
    untrusted_keys={"output", "message", "description"},
    destructive={"stop_task", "delete_object"},
)


def main() -> None:
    """Console entry point: load settings, wire transport, and run the server."""
    try:
        settings = Settings.from_env()
    except ConfigError as exc:
        print(f"semaphore-mcp: {exc}", file=sys.stderr)
        raise SystemExit(2)

    global _client
    _client = ApiClient(settings)

    if settings.transport == "streamable-http":
        run_http(mcp, host=settings.host, port=settings.port)
    else:
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
