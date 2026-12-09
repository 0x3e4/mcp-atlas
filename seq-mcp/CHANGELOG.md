# Changelog

All notable changes to seq-mcp will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.2] - 2026-12-09

### Changed

- Dependencies (each release at least 7 days old): httpcore2 2.17.0, httpx 0.29.0, httpx2 2.17.0, opentelemetry-api 1.45.3, typer 0.29.3, uvicorn 0.55.0.
- Held back by the 7-day rule: cryptography 51.0.1, idna 3.21, opentelemetry-api 1.46.1 (2026-12-04, from 2026-12-11), httpx2 / httpcore2 2.18.1, uvicorn 0.56.0 (2026-12-07, from 2026-12-14) and Poetry 2.5.3 in the image (2026-12-08, from 2026-12-15).

## [0.1.1] - 2026-12-02

### Changed

- Dependencies (each release at least 7 days old): packaging 26.4, cosign-installer v4.1.4 in CI.
- Held back by the 7-day rule: httpx 0.29.0, typer 0.29.3, uvicorn 0.55.0, httpx2 / httpcore2 2.17.0, opentelemetry-api 1.45.3 and cryptography 51.0.0 until they are a week old.

## [0.1.0] - 2026-11-30

First version; tested against a local Seq 2026.1 (free edition), two instances in parallel.

### Added

- Read-only access to Seq over its HTTP API (API key with only the Read permission, `X-Seq-ApiKey`):
  `search_events`, `get_event`, `query` (Seq SQL, rows capped at `SEQ_MAX_ROWS`, time columns converted
  from ticks), `list_signals`, `get_trace` (spans as a tree), `list_metrics`, `list_metric_dimensions`,
  `server_info` and the raw `api_get` below `/api/`. The tool set follows seqcli's MCP server.
  `list_signals` lists the shared signals (Seq answers 400 to a request for all signals).
- `SEQ_DEFAULT_RANGE` (default 1h), `SEQ_MAX_ROWS` (200), `SEQ_TIMEOUT` (30 s); times as ISO 8601 or a span
  back from now (`15m`, `2h`, `7d`).
- Seq's own error text (with reasons and suggestion) reaches the model on a bad filter or query; 401 / 403
  name the missing Read permission.

### Security

- Log-sourced text (rendered message, message template, exception, property values, span names,
  resource / scope attributes, query cells except Seq's built-in columns such as `@Level`) is wrapped in
  `<untrusted>`; structured property values are
  marked as one JSON string; values of properties named like secrets are masked.
- The API key goes only in a header and only to `SEQ_BASE_URL`; `api_get` stays below `/api/`.
- The shared mcp-atlas guard: read-only annotations, audit, HTTP token, allowed hosts, `MCP_COMPACT_TOOLS`,
  `SEQ_API_KEY_FILE`.
