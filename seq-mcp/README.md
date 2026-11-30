# seq-mcp

A **read-only** [MCP](https://modelcontextprotocol.io) server for [Seq](https://datalust.co/seq) (Datalust).
Search log events and spans, run Seq SQL, follow a distributed trace, browse signals and metrics, in
natural language, over the Seq HTTP API.

- **Read-only by design**: no write tools and no write switch. The API key needs only Seq's **Read**
  permission.
- **Log text is treated as untrusted.** Rendered messages, message templates, exceptions, property
  values, span names and resource / scope attributes come back wrapped in `<untrusted>…</untrusted>`.
  Applications and their users write that text, so it is a prompt-injection channel. Property values
  whose names say "secret" (`Authorization`, `Password`, …) are masked.
- Runs behind the shared mcp-atlas guard: audit (stderr / GELF / syslog), HTTP token, allowed hosts,
  compact tool lists, `<VAR>_FILE` secrets.
- **stdio** by default; **streamable HTTP** for a gateway such as mcpjungle.

### Why not `seqcli mcp`?

Seq 2026.1 ships an MCP server inside `seqcli`. It's a good fit for a coding agent on a developer machine,
but it speaks **STDIO only** and has no audit, no tool annotations for gateways and no marking of untrusted
text. seq-mcp offers the same kind of tools (it follows seqcli's tool set) as a hardened HTTP service for a
gateway and several users.

| seqcli MCP tool | seq-mcp tool |
|---|---|
| `seq_search_events`, `seq_read_search_result` | `search_events` (compact or `full=true`), `get_event` |
| `seq_query` | `query` |
| `seq_list_signals` | `list_signals` |
| `seq_load_trace` | `get_trace` |
| `seq_search_metric_definitions`, `seq_list_metric_dimensions`, `seq_list_metric_dimension_values` | `list_metrics`, `list_metric_dimensions` (`values_of=` for the values) |
| `seq_inspect_result_schema`, `seq_new_session` | – (not needed: no session cache; `get_event` shows all properties) |
| – | `server_info`, `api_get` |

## Tools

| Tool | What it does |
|---|---|
| `search_events(filter?, signal?, from_time?, to_time?, limit=50, full?)` | Log events and spans, newest first. Compact by default (id, timestamp, level, rendered message, trace / span id, whether an exception is attached); `full=true` adds properties, message template, exception and resource / scope attributes. `GET /api/events`. |
| `get_event(event_id)` | One event with everything Seq stores for it. `GET /api/events/{id}`. |
| `query(sql, signal?, from_time?, to_time?)` | Seq SQL: counts, groupings, percentiles, `group by time(…)` time series. Rows capped at `SEQ_MAX_ROWS`; `@Timestamp` / `@Start` columns converted from ticks to ISO 8601, `@Elapsed` to milliseconds. `GET /api/data`. |
| `list_signals()` | Saved signals: id, title, description, filters. Pass an id as `signal=`. `GET /api/signals`. |
| `get_trace(trace_id, span_id?, include_logs?)` | A distributed trace as a tree of spans (children in start order) with duration, level, message and exception; `span_id` for one subtree. Seq SQL on `@TraceId`, as seqcli does. |
| `list_metrics(filter?, groups?, from_time?, to_time?, limit?)` | Metric definitions (OpenTelemetry metrics). `GET /api/metrics/search`. |
| `list_metric_dimensions(metric?, values_of?, …)` | A metric's dimensions, or the values one dimension takes. `GET /api/metrics/dimensions` / `…/dimension`. |
| `server_info()` | Seq version, instance name, enabled features and node health. `GET /api`, `GET /health`. |
| `api_get(path, params?)` | Escape hatch: raw read-only GET below `/api/` (dashboards, alert state, retention, diagnostics …). |

**Times** are ISO 8601 (`2026-11-30T08:00:00Z`, `2026-11-30`) or a span back from now (`15m`, `2h`, `7d`).
Without `from_time`, searches, queries and metric lookups cover the last `SEQ_DEFAULT_RANGE` (default 1h).
Seq's own message comes back on a mistake (a syntax error in a filter or in SQL, with Seq's reasons and
suggestion), so the model can correct the query.

## 1. Create an API key

In Seq: **Settings → API keys → Add API key**. Give it a title (e.g. `seq-mcp`), grant only **Read**, no
Ingest / Write / Project / System. Copy the token once; it isn't shown again.

## 2. Configure

Copy [`.env.example`](.env.example) to `seq.env`:

| Variable | Default | Meaning |
|---|---|---|
| `SEQ_BASE_URL` | – (required) | Seq server URL, e.g. `https://seq.example.com` (a trailing `/api` is accepted). |
| `SEQ_API_KEY` | – (required) | The Read-only API key, sent as `X-Seq-ApiKey`. Or `SEQ_API_KEY_FILE=/run/secrets/…` (Docker secret). |
| `SEQ_DEFAULT_RANGE` | `1h` | Time range when a tool gets no `from_time` (`15m`, `6h`, `1d` …). |
| `SEQ_MAX_ROWS` | `200` | Max events / rows / items per answer (1–10000). |
| `SEQ_TIMEOUT` | `30` | Seconds per request; also the query timeout sent to Seq. |
| `SEQ_VERIFY_SSL` / `SEQ_CA_BUNDLE` | `true` / – | TLS verification; point `SEQ_CA_BUNDLE` at your internal CA. |

## 3. Run

**Claude Code (stdio):**

```bash
docker build -t seq-mcp .
claude mcp add seq -- docker run -i --rm --env-file ./seq.env seq-mcp
```

**Always-on behind a gateway (streamable HTTP):** `cp compose.yml.example compose.yml`, adjust, then
`docker compose up -d`. The compose file runs `ghcr.io/0x3e4/seq-mcp` with `MCP_TRANSPORT=streamable-http`
on `0.0.0.0:8000`, a bearer token (`MCP_AUTH_TOKEN` in `seq.env`) and `MCP_ALLOWED_HOSTS=<container>:8000`.
Register it with mcpjungle (same token):

```bash
mcpjungle register --name seq --url http://seq-mcp:8000/mcp --bearer-token "$MCP_AUTH_TOKEN"
```

### Replacing a seqcli + mcp-proxy setup

If Seq is already reachable through `seqcli mcp run` wrapped by `mcp-proxy`, seq-mcp can take its place
without changing clients:

1. Create a Read-only API key for seq-mcp (or reuse the one seqcli used, if it has only Read).
2. Stop the old container and start seq-mcp **under the same container name and on the same network**
   (`container_name`, `networks` in `compose.yml`), with `MCP_ALLOWED_HOSTS=<container name>:8000` and a
   bearer token.
3. In mcpjungle, deregister the old server and register seq-mcp **under the same name**, pointing at
   `http://<container name>:8000/mcp` with the token. Clients keep their gateway URL.
4. Tool names differ from seqcli's (see the table above, e.g. `seq_search_events` → `search_events`).
   Update allow-lists, tool groups or prompts that name tools.

## 4. Verify

Ask *"Which Seq version is this?"* (`server_info`), then *"Show the errors of the last hour"*
(`search_events` with `@Level = 'Error'`). A 401 means the key is wrong; a 403 that it lacks Read.

## Security & hardening

This server uses the shared mcp-atlas guard (see the [repo README → Security](../README.md#security)).
Every tool is annotated read-only; every call can be audited (`MCP_AUDIT_READS=true`). Log-sourced text is
wrapped in `<untrusted>`, structured property values are turned into one JSON string so they're marked as a
whole, and values of properties named like secrets are masked. The API key travels only in the
`X-Seq-ApiKey` header (never in a URL) and only to `SEQ_BASE_URL`; `api_get` stays below `/api/` and refuses
an `apiKey` parameter. Credentials can come from files (Docker / Kubernetes secrets): set
`SEQ_API_KEY_FILE=/run/secrets/…` and leave `SEQ_API_KEY` unset; this works for every password, secret,
token, API key and user variable (`<VAR>_FILE`). The variables are in [`.env.example`](.env.example).

## Licensing: several users and the free edition

Seq's free **Individual** license allows **one person** to use an installation. Tested on a local Seq 2026.1
without a license: two seq-mcp instances, each with its own Read key (and also both with the same key), ran
all tools in parallel while the admin was logged in to the web UI. Seq accepted every request and logged no
license or session warning; API keys aren't limited the way web logins are. That's a technical result, not a
license right: when several people use Seq data through a gateway, the installation needs a multi-user
subscription (Team: up to 10 users). See [datalust.co/pricing](https://datalust.co/pricing).

## Notes & scope

- **Version 0.1.0.** Built from the Seq server API reference, Datalust's `seq-api` client and seqcli's MCP
  tools; tested against a mocked API and a local Seq 2026.1 (all tools, two instances in parallel). Not
  tried yet: metrics with real OpenTelemetry samples (the endpoints answer, the test Seq had none).
- `list_signals` lists the **shared** signals: Seq only lists shared or one owner's signals, and an API key
  has no owner.
- Time columns in `query` are recognised by name (`@Timestamp`, `@Start`, `time(…)`, `@Elapsed`); an
  aliased time column (`select max(@Timestamp) as last`) comes back as raw ticks (100 ns since 0001-01-01).
- `get_trace` loads at most `max(SEQ_MAX_ROWS, 1000)` events of a trace and says so when it's cut off.
- No write tools on purpose (no ingestion, no deleting events, no signal / alert changes).
