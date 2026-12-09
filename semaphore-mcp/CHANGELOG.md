# Changelog

All notable changes to semaphore-mcp will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.1] - 2026-12-09

### Changed

- Dependencies (each release at least 7 days old): httpcore2 2.17.0, httpx 0.29.0, httpx2 2.17.0, opentelemetry-api 1.45.3, typer 0.29.3, uvicorn 0.55.0.
- Held back by the 7-day rule: cryptography 51.0.1, idna 3.21, opentelemetry-api 1.46.1 (2026-12-04, from 2026-12-11), httpx2 / httpcore2 2.18.1, uvicorn 0.56.0 (2026-12-07, from 2026-12-14) and Poetry 2.5.3 in the image (2026-12-08, from 2026-12-15).

## [1.0.0] - 2026-12-02

First stable release.

### Added

- Set up automation, behind `SEMAPHORE_ALLOW_WRITE` and confirmed first: `save_template` (create, or change
  only the fields given, with an old → new preview; survey questions, arguments, build / deploy types),
  `save_inventory`, `save_environment` (extra vars and environment variables), `save_repository`,
  `save_schedule` (create, change, pause / resume) and `save_view`.
- `delete_object` for templates, inventories, variable groups, repositories, schedules and views, behind
  the new `SEMAPHORE_ALLOW_DELETE`; it always asks, even with `SEMAPHORE_CONFIRM_WRITE=false`.
- `list_schedules`: a template's cron schedules.

### Security

- No tool writes access keys or secret values. `save_environment` refuses variable names that look like
  secrets and never sends the group's secrets back; `save_repository` refuses Git URLs with credentials.
- A change sends the object back with only the given fields replaced; read-only fields from the API
  (last task, key objects) are not sent.

## [0.1.0] - 2026-12-02

### Added

- First version, built from `_template` against the Semaphore UI API (spec 2.16).
- Read tools: `semaphore_info`, `list_projects`, `list_templates`, `get_template`, `list_tasks`,
  `get_task`, `get_task_output` (tail / grep), `list_inventories`, `list_environments`,
  `list_repositories`, `list_keys` (names and types only) and the raw `semaphore_get` escape hatch.
- Write tools behind `SEMAPHORE_ALLOW_WRITE`: `run_task` (template by id or name; dry run, diff, debug,
  limit, tags, skip tags, branch, inventory, extra vars, arguments) and `stop_task` (graceful or forced,
  marked destructive). Both confirm first unless `SEMAPHORE_CONFIRM_WRITE=false`.
- `SEMAPHORE_PROJECT_ID` as default project, so `project_id` can be left out.
- Shared mcp-atlas guard: task output, task messages and descriptions come back marked `<untrusted>`.
