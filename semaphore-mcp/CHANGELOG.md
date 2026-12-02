# Changelog

All notable changes to semaphore-mcp will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
