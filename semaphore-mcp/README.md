# semaphore-mcp

A **lightweight** [MCP](https://modelcontextprotocol.io) server that connects a local agent (e.g. Claude
Code) to **[Semaphore UI](https://semaphoreui.com)** — the web UI that runs Ansible playbooks,
Terraform / OpenTofu and shell scripts as tasks. Ask in natural language which templates exist, what ran
last night, why a run failed — and, if you switch it on, start or stop runs and set up templates,
inventories, variable groups, repositories, schedules and views.

- One shared `httpx.AsyncClient`; the Semaphore API token is sent as `Authorization: Bearer …`.
- **stdio** transport by default (for Claude Code); optional **streamable-http** mode.
- **Read-only by default**; write tools are **opt-in** behind `SEMAPHORE_ALLOW_WRITE`, deletes need
  `SEMAPHORE_ALLOW_DELETE` too, and each write asks for confirmation first (`SEMAPHORE_CONFIRM_WRITE`;
  deletes always ask).
- Access keys and secret values are never written: they stay in the Semaphore UI.
- A raw escape-hatch tool (`semaphore_get`) so anything in the API stays reachable.

## Tools

Most tools take `project_id`; set `SEMAPHORE_PROJECT_ID` to make it optional.

| Tool | What it does |
|---|---|
| `semaphore_info()` | Semaphore version, Ansible version, features, and the user the token belongs to. |
| `list_projects(full?)` | Projects the token's user can see. |
| `list_templates(project_id?, query?, full?)` | Task templates (what can be run), filterable, each with its last task's status. |
| `get_template(template_id, project_id?)` | One template in full: playbook, inventory, repository, environment, arguments, survey vars. |
| `list_tasks(project_id?, template_id?, status?, limit=50, full?)` | Recent runs (last 200), newest first; filter by template and status (`success`, `error`, `running` …). |
| `get_task(task_id, project_id?)` | One run: status, timing, parameters, who started it. |
| `get_task_output(task_id, project_id?, tail=200, contains?, with_time?)` | The console log of a run — last N lines, or grep for `fatal`, `PLAY RECAP`, `failed=` … |
| `list_inventories(project_id?, full?)` | Inventories (static, file, Terraform workspace …). |
| `list_environments(project_id?, full?)` | Variable groups (extra vars / env vars); secrets stay masked. |
| `list_repositories(project_id?, full?)` | Git repositories (URL, branch, key). |
| `list_keys(project_id?)` | Key store entries — names and types only, never secrets. |
| `list_schedules(template_id, project_id?)` | Cron schedules of a template, and whether each is active. |
| `semaphore_get(path, params?)` | Escape hatch: raw read-only GET below `/api` (views, users, events, runners …). |

Results are trimmed to the useful fields; pass `full=true` for the raw objects. List results are capped at
`SEMAPHORE_MAX_ROWS` (default 200).

### Write tools (opt-in)

These change Semaphore and only work when **`SEMAPHORE_ALLOW_WRITE=true`** (otherwise they refuse with a
clear message). Running tasks needs the **Task Runner** role in the project; creating and changing templates,
inventories, variable groups, repositories, schedules and views needs **Manager** or **Owner**.

| Tool | What it does |
|---|---|
| `run_task(template_id \| template_name, project_id?, message?, dry_run?, diff?, debug?, limit?, tags?, skip_tags?, git_branch?, inventory_id?, environment?, arguments?)` | Start a run from a template. `dry_run` = Ansible `--check`. `limit` / `arguments` need the template's *allow override* setting. |
| `stop_task(task_id, project_id?, force?)` | Stop a running task (`force` kills it). Marked **destructive** — interrupting a playbook can leave hosts half-configured. |
| `save_template(template_id?, name?, app?, playbook?, repository_id?, inventory_id?, environment_id?, view_id?, description?, git_branch?, arguments?, allow_override_args_in_task?, limit?, survey_vars?, working_directory?, type?, start_version?, build_template_id?, autorun?, suppress_success_alerts?)` | Create a task template (no `template_id`; `app` defaults to `ansible`) or change one: only the fields you pass change, the preview shows old → new, vaults and everything else stay as they are. `survey_vars` = the questions asked before each run. |
| `save_inventory(inventory_id?, name?, type?, inventory?, ssh_key_id?, become_key_id?, repository_id?)` | Create or change an inventory: `static` (INI), `static-yaml`, `file` (path in a repository) or `terraform-workspace`. |
| `save_environment(environment_id?, name?, extra_vars?, env_vars?)` | Create or change a variable group's extra vars / environment variables. Names that look like secrets (`password`, `token`, `secret`, `key` …) are refused; the group's secrets are never sent or changed. |
| `save_repository(repository_id?, name?, git_url?, git_branch?, ssh_key_id?)` | Create or change a Git repository entry. URLs with embedded credentials are refused (use an access key). |
| `save_schedule(schedule_id?, template_id?, cron_format?, name?, active?)` | Create a cron schedule for a template, change it, or pause / resume it (`active`). |
| `save_view(view_id?, title?, position?)` | Create, rename or reorder a view (the tabs templates are grouped under). |
| `delete_object(kind, object_id, project_id?)` | Delete a `template`, `inventory`, `environment`, `repository`, `schedule` or `view`. Needs **`SEMAPHORE_ALLOW_DELETE=true`** on top and **always asks**, even with `SEMAPHORE_CONFIRM_WRITE=false`. A template takes its task history with it. |

Typical setup of new automation: `save_repository` → `save_inventory` → `save_environment` →
`save_template` → `run_task(dry_run=true)` → `save_schedule`.

**Confirmation before every write** (`SEMAPHORE_CONFIRM_WRITE`, default `true`): a write tool's first call
changes nothing and returns a preview with a `confirm_code`. The agent shows you a short overview and asks
*"Confirm it?"*; only after you say yes does it repeat the call with `confirm=<code>`. The code is tied to
those exact arguments (a different limit or template needs a fresh confirmation; codes also expire when the
server restarts). Set `SEMAPHORE_CONFIRM_WRITE=false` to let writes run directly; deletes still ask.

No tools write access keys or secret values (SSH keys, passwords, vault passwords, a variable group's
secrets): set those in the Semaphore UI and reference them by id (`ssh_key_id`, …).

## 1. Get a token

The server acts as one Semaphore user. Create a dedicated user (e.g. `mcp`) and give it the **Guest** role
in the projects it should read — **Task Runner** if it should start runs, **Manager** if it should set up
templates, inventories, schedules and the like. Then create an API token for
that user, either in the UI (user menu → *API Tokens*, in recent versions) or over the API:

```bash
# log in (stores the session cookie), then create a token
curl -c /tmp/sem.cookie -H 'Content-Type: application/json' \
  -d '{"auth": "mcp", "password": "…"}' https://semaphore.example.com/api/auth/login
curl -b /tmp/sem.cookie -H 'Content-Type: application/json' \
  -d '{"name": "mcp"}' https://semaphore.example.com/api/user/tokens
# → {"id": "<this is the token>", …}
rm /tmp/sem.cookie
```

That `id` is `SEMAPHORE_API_TOKEN`.

## 2. Configure

```bash
cp .env.example semaphore.env
# edit semaphore.env: SEMAPHORE_URL, SEMAPHORE_API_TOKEN (optional: SEMAPHORE_PROJECT_ID)
```

## 3. Run & register with Claude Code

### Docker (recommended)

```bash
poetry lock          # first time only, generates poetry.lock
docker build -t semaphore-mcp .
claude mcp add semaphore -- docker run -i --rm --env-file ./semaphore.env semaphore-mcp
```

(`docker run -i` keeps stdin attached for the stdio transport; do **not** add `-t`.)

### Local (Poetry) — alternative

```bash
poetry install
# export the variables from semaphore.env into your shell first, then:
claude mcp add semaphore -- poetry run semaphore-mcp
```

### Always-on HTTP (optional)

[`compose.yml.example`](compose.yml.example) runs the server as a long-lived `streamable-http` service on
`0.0.0.0:8000`:

```bash
cp compose.yml.example compose.yml
docker compose up -d        # serves MCP at http://localhost:8000/mcp
```

Behind an MCP gateway (e.g. mcpjungle) drop the `ports:` block, join the shared `atlas-net` network and
register `http://semaphore-mcp:8000/mcp` — see the repo-root
[README → *Behind an MCP gateway*](../README.md#behind-an-mcp-gateway-eg-mcpjungle).
[`compose.yml.multiuser.example`](compose.yml.multiuser.example) runs a read-only instance next to a
run-enabled one with another user's token.

## 4. Verify

In Claude Code, run `/mcp` to confirm the `semaphore` server connected, then ask things like:

- "which Semaphore templates are in project 1?"
- "what failed in the last 24 hours, and why?" (→ `list_tasks status=error` + `get_task_output contains=fatal`)
- "do a dry run of *Deploy web* limited to web01" (needs `SEMAPHORE_ALLOW_WRITE=true`)

## Development

```bash
poetry install
python ../scripts/sync_shared.py                   # copies the shared guard into src/semaphore_mcp/
poetry run pytest -q                               # static + mocked-API tests (no network, no credentials)
poetry run mcp dev src/semaphore_mcp/server.py     # MCP Inspector to exercise tools
```

## Security & hardening

This server uses the shared mcp-atlas guard (see the [repo README → Security](../README.md#security)):
writes are confirmed in the client's own dialog where the client supports it (`MCP_CONFIRM_MODE`), every tool
carries read-only / destructive hints, **task output, task messages and descriptions come back marked as
`<untrusted>`** (a playbook's log can contain anything), secrets are masked, writes that would carry secrets
out are refused, and every write is audited (stderr, GELF `MCP_AUDIT_GELF`, syslog `MCP_AUDIT_SYSLOG`). In
HTTP mode set `MCP_AUTH_TOKEN` and `MCP_ALLOWED_HOSTS`; the compose examples already run the container
read-only and without capabilities. The token can come from a file (Docker / Kubernetes secret): set
`SEMAPHORE_API_TOKEN_FILE=/run/secrets/…` and leave `SEMAPHORE_API_TOKEN` unset.

Keep in mind that **starting a task runs code on your hosts** with whatever credentials the template uses,
and that a template or schedule set up here does the same later on its own. Prefer separate instances: a
read-only one for everyone, a run-enabled one with a Task Runner user, and a setup instance with a Manager
user only where templates are maintained. Keep confirmation on, and use `dry_run=true` first.

## Notes & scope

- Built against the Semaphore API spec 2.16 (`/api`, bearer token). Older 2.x versions work for the read tools.
- `list_tasks` reads `/project/{id}/tasks/last` (the last 200 runs) and filters locally; older history is
  reachable with `semaphore_get`.
- Template create / change follows the API's `TemplateRequest` (a change sends the full template back with
  your fields replaced). Not yet tried against a live Semaphore: check the first created template in the UI.
- Workflows, runners, users, template permissions and access keys have no dedicated tools — use
  `semaphore_get` to read them.
