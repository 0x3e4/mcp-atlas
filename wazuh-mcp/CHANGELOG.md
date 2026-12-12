# Changelog

All notable changes to wazuh-mcp will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.4.2] - 2026-12-12

### Fixed

- The free-text `query` of `search_inventory` and `inventory_summary` found no numbers in numeric fields:
  `query="3389"` with `kind="ports"` returned nothing, although `where={"destination.port": 3389}` found
  the ports. The lenient text query skips long and IP fields. A query that is a whole number now also
  matches the kind's ports, PIDs, UIDs / GIDs and MTU exactly. An IP address or CIDR now also matches
  its IP fields (ports, users, networks, protocols). Sizes, counters and ranges stay with `where`, and
  the tool description says so.

## [1.4.1] - 2026-12-12

### Fixed

- `search_inventory` and `inventory_summary` with a `query` failed with a 400 on Wazuh 4.14.11
  (`failed to create query: For input string: "openssl"` or `'3389' is not an IP string literal`). The
  `wazuh-states-*` indices set no `index.query.default_field`, so the free-text query runs on every
  field, numeric and IP fields included. The text query is now `lenient`, so fields that cannot take the
  value are skipped. This also covers `search_alerts` and `search_archives`, which build the same query.
  `vulnerability_summary` has no free-text query and was not affected.
- `inventory_summary` with `kind="system"` returned empty groups by default. Wazuh 4.14 does not fill
  `host.os.full` in `wazuh-states-inventory-system*` (only the vulnerability index has it). The main
  field for `system` is now `host.os.name`, and `search_inventory` returns `host.os.name` instead of
  the empty `host.os.full`. `vulnerability_summary(by="os")` keeps `host.os.full`.

## [1.4.0] - 2026-12-12

### Added

- `search_inventory` searches the IT Hygiene inventory of all agents at once, from the Wazuh 4.14 state
  indices in the Indexer: packages, processes, ports, services, users, groups, system, hardware,
  hotfixes, interfaces, networks, protocols and browser extensions, plus the FIM state (`fim-files`,
  `fim-registries`). It filters by free text, agent and `where` field filters (exact value, `*`
  wildcard, a list for any of several values, `>` / `<` ranges such as `"<now-90d"`).
- `inventory_summary` counts the same data by any field, with the number of distinct agents per group
  (for example OS versions in the fleet, or which openssl versions run on how many hosts).
- `vulnerability_summary` counts vulnerabilities per severity, agent, CVE, package or OS. Each group
  shows the number of affected agents and the highest CVSS base score.
- `get_vulnerabilities` takes a `package` filter, several severities or CVEs (comma-separated), and
  accepts severities in any case. It now returns the worst CVSS score first.
- `WAZUH_STATES_PREFIX` (default `wazuh-states-`) for state indices with another prefix.

### Fixed

- `get_vulnerabilities` returned no publication date: it read `vulnerability.published`, but the field
  is `vulnerability.published_at`. It now also returns `vulnerability.detected_at`.

### Security

- Inventory text that comes from the endpoints (process command lines and arguments, package and
  service descriptions, user full names) is marked `<untrusted>`.

## [1.3.5] - 2026-12-12

### Fixed

- `WAZUH_CA_BUNDLE` works again on Python 3.13 and later with the root CA that wazuh-certs-tool
  generates. The connection to the Indexer (and the Manager API) failed with
  `CERTIFICATE_VERIFY_FAILED: CA cert does not include key usage extension`, because
  `ssl.create_default_context()` turns on `VERIFY_X509_STRICT` by default and that CA has no key usage
  extension. With a CA bundle the server now builds its own SSL context that trusts the bundle and
  clears only `VERIFY_X509_STRICT`. The chain, expiry, hostname and IP checks stay on. Without a CA
  bundle, and with `WAZUH_VERIFY_SSL=false`, nothing changes. A CA bundle that cannot be read now gives
  a clear error that names `WAZUH_CA_BUNDLE`.

### Changed

- Dependencies (each release at least 7 days old): cryptography 51.0.1, httpx2 / httpcore2 2.18.0, idna 3.21, opentelemetry-api 1.46.1.
- Held back by the 7-day rule: httpx2 / httpcore2 2.18.1, uvicorn 0.56.0 (2026-12-07, from 2026-12-14), Poetry 2.5.3 in the image (2026-12-08, from 2026-12-15) and idna 3.22 (2026-12-10, from 2026-12-17).

## [1.3.4] - 2026-12-09

### Changed

- Dependencies (each release at least 7 days old): httpcore2 2.17.0, httpx 0.29.0, httpx2 2.17.0, opentelemetry-api 1.45.3, typer 0.29.3, uvicorn 0.55.0.
- Held back by the 7-day rule: cryptography 51.0.1, idna 3.21, opentelemetry-api 1.46.1 (2026-12-04, from 2026-12-11), httpx2 / httpcore2 2.18.1, uvicorn 0.56.0 (2026-12-07, from 2026-12-14) and Poetry 2.5.3 in the image (2026-12-08, from 2026-12-15).

## [1.3.3] - 2026-12-02

### Changed

- Dependencies (each release at least 7 days old): packaging 26.4, cosign-installer v4.1.4 in CI.
- Held back by the 7-day rule: httpx 0.29.0, typer 0.29.3, uvicorn 0.55.0, httpx2 / httpcore2 2.17.0, opentelemetry-api 1.45.3 and cryptography 51.0.0 until they are a week old.

## [1.3.2] - 2026-11-30

### Changed

- Dependencies (each release at least 7 days old): sse-starlette 3.7.1, Poetry 2.5.2 in the image.
- Held back by the 7-day rule: httpx 0.29.0, packaging 26.4, typer 0.29.3, uvicorn 0.55.0 (and cosign-installer v4.1.4 in CI) until they are a week old.

## [1.3.1] - 2026-11-28

### Changed

- Dependencies (each release at least 7 days old): certifi 2026.11.20, pydantic 2.14.4 / pydantic-core 2.50.5.
- Held back by the 7-day rule: httpx 0.29.0, packaging 26.4, sse-starlette 3.7.1, typer 0.29.3 (and Poetry 2.5.2 in the image, cosign-installer v4.1.4 in CI) until they are a week old.

## [1.3.0] - 2026-11-26

### Added

- `MCP_COMPACT_TOOLS=true` (shared guard, default off) sends a smaller tool list: the first paragraph of
  each description, no schema titles, plain optional types and short `confirm` / `dry_run` help.
  This server's tool list shrinks from about 3,511 to 1,832 tokens (−48 %). Parameter
  descriptions stay whole, since they list the valid values. Meant for local models and gateways that
  pass every tool on; see also atlas-hub-mcp.

## [1.2.0] - 2026-11-26

### Changed

- Dependencies (each release at least 7 days old): annotated-doc 0.0.7, httpcore2 / httpx2 2.16.2, python-multipart 0.0.34, typer 0.29.2.
- Held back by the 7-day rule: certifi 2026.11.20, packaging 26.4, pydantic 2.14.4 / pydantic-core 2.50.5, sse-starlette 3.7.1 (and Poetry 2.5.2 in the image) until they are a week old.

### Security

- Credentials can come from files (Docker / Kubernetes secrets): `WAZUH_PASS_FILE=/run/secrets/…` fills
  `WAZUH_PASS`, and the same works for every password, secret, token, API key, user and client-id
  variable (`<VAR>_FILE`). The value is then neither in the env file nor in `docker inspect`. A missing
  or empty file, or both variables set to different values, stops the server at start instead of
  running with the wrong credentials (shared guard `load_secret_files`).
  wazuh-mcp loads them before it reads its settings at import time.

## [1.1.0] - 2026-11-18

### Security

- The shared mcp-atlas guard (`_atlas_guard.py`, from `_shared/atlas_guard.py`) wraps every tool:
  - Writes are confirmed in the client's own dialog (MCP elicitation) when the client supports it, so
    the model never sees or relays the confirm code. `MCP_CONFIRM_MODE`: `auto` (default; the code
    flow stays as the fallback), `elicit`, `elicit-destructive`, `code`.
  - Tool annotations: read-only, destructive, idempotent and open-world hints.
  - Audit log of every write as JSON lines on stderr, GELF to Graylog (`MCP_AUDIT_GELF`) and RFC 5424
    syslog over UDP / TCP / TLS (`MCP_AUDIT_SYSLOG`); `MCP_AUDIT_INSTANCE`, `MCP_AUDIT_READS`.
  - Text other people wrote comes back wrapped in `<untrusted>…</untrusted>`; invisible, bidi and
    Unicode-tag characters are removed; secrets are masked in every result.
    Read tools repeat that warning in their description (`MCP_DESCRIBE_UNTRUSTED`), because
    gateways such as mcpjungle drop the server instructions.
  - Writes whose arguments carry private keys, tokens or the server's own credentials are refused
    (`MCP_SECRET_SCAN`). Writes are limited per minute (`MCP_WRITE_LIMIT`, default 30), and tools can
    be limited (`MCP_TOOLS` / `MCP_DISABLED_TOOLS`).
- HTTP mode: DNS-rebinding protection with `MCP_ALLOWED_HOSTS` (it was switched off) and an optional
  bearer token (`MCP_AUTH_TOKEN` / `MCP_AUTH_TOKEN_FILE`).
- The compose examples run the container with a read-only root file system, no capabilities and
  no privilege escalation, `/tmp` as tmpfs and memory / CPU limits. They set `MCP_ALLOWED_HOSTS` to the
  container name: HTTP clients that use another host name get 421 until it is added. The base image is
  pinned by digest.

### Fixed

- Errors from bad arguments or from the upstream API reached the model only as "Error executing tool …",
  because mcp 2.x hides the text of anything but a `ToolError`. The reason comes through now. Unexpected
  crashes still show only the generic message, and their traceback goes to the server log.

### Changed

- `pytest` is a declared dev dependency (it was missing from `pyproject.toml` and `poetry.lock`, so CI could not run the tests).

## [1.0.3] - 2026-11-18

### Changed

- Dependencies moved to the newest releases that are at least 7 days old: annotated-doc 0.0.6,
  markdown-it-py 4.3.0, typer 0.29.0.

## [1.0.2] - 2026-11-16

### Changed

- Dependencies moved to the newest releases that are at least 7 days old: click 8.5.1, pydantic
  2.14.3, pydantic-core 2.50.4, sse-starlette 3.7.0, typer 0.28.0, typing-inspection 0.4.5.

## [1.0.1] - 2026-11-09

### Changed

- Dependencies only move to releases that are at least 7 days old. pydantic 2.14.3 → 2.14.2,
  pydantic-core 2.50.4 → 2.50.2 and typing-inspection 0.4.5 → 0.4.4 went back to the newest
  releases that meet this; the newer ones follow once they are old enough.

## [1.0.0] - 2026-11-05

First versioned release.

### Added

- Read tools for Wazuh (alerts, event archive, vulnerabilities, agents, rules) and opt-in writes (agent restart, groups, active response).

### Changed

- Moved to MCP SDK 2.x (`MCPServer`). Tools, parameters and env vars are unchanged; the server now
  reports its own version as `serverInfo.version`. `FASTMCP_HOST` is no longer read: the HTTP daemon
  binds to `MCP_HOST`.
- All dependencies updated; Docker images use Poetry 2.5.1.

### Security

- mcp 1.30+ / 2.x: CVE-2026-59950, CVE-2026-59951, CVE-2026-116684, CVE-2026-116685,
  CVE-2026-116686.
- pyjwt 2.15.1, anyio 4.16.0, cryptography 50.0.2 (CVE-2026-69247) and certifi 2026.10.23 fix the
  advisories pip-audit reported for the earlier locks.
