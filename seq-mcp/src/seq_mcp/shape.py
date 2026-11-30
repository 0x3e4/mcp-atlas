"""Shaping Seq API answers for the model: pure functions, no network.

Everything that comes from a log source (rendered message, message template, exception, property values,
resource / scope attributes, span names) ends up under one of a few fixed keys (``message``,
``message_template``, ``exception``, ``value``), which the shared guard wraps in ``<untrusted>``. Query
results are tables whose column names the query decides, so their text cells are marked here directly.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any, Callable

from ._atlas_guard import _SECRET_KEY as SECRET_NAME  # noqa: PLC2701 - the guard's own secret-name pattern
from .config import parse_duration

_EPOCH_TICKS = datetime(1, 1, 1, tzinfo=UTC)
# Ticks (100 ns since 0001-01-01) of 1990-01-01 and 2200-01-01: anything in between in a time column is a time.
_TICKS_MIN, _TICKS_MAX = 627_667_488_000_000_000, 693_937_152_000_000_000
_TRACE_ID = re.compile(r"^[0-9a-f]{32}$")
_SPAN_ID = re.compile(r"^[0-9a-f]{16}$")
_ISO = re.compile(r"^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?)?(Z|[+-]\d{2}:?\d{2})?$")


# ---- time ------------------------------------------------------------------------------------------------

def parse_time(value: str | None, name: str, now: datetime) -> datetime | None:
    """An ISO 8601 timestamp ('2026-11-30T08:00:00Z', '2026-11-30') or a span back from now ('15m', '2h', '7d')."""
    if value in (None, ""):
        return None
    text = str(value).strip()
    try:
        return now - parse_duration(text)
    except ValueError:
        pass
    if not _ISO.match(text):
        raise ValueError(f"{name} must be an ISO 8601 time (2026-11-30T08:00:00Z) or a span like 15m, 2h, 7d; got {value!r}.")
    parsed = datetime.fromisoformat(text.replace("Z", "+00:00").replace(" ", "T"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def utc(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def time_range(from_time: str | None, to_time: str | None, default: timedelta, now: datetime) -> tuple[datetime, datetime | None]:
    """(start, end): start defaults to ``now - default``; end stays open (= now) unless given."""
    start = parse_time(from_time, "from_time", now) or now - default
    end = parse_time(to_time, "to_time", now)
    if end is not None and end <= start:
        raise ValueError("to_time must be later than from_time.")
    return start, end


def ticks_to_iso(ticks: int) -> str:
    return utc(_EPOCH_TICKS + timedelta(microseconds=ticks // 10))


def ticks_to_ms(ticks: int | float) -> float:
    return round(float(ticks) / 10_000, 3)


# ---- events -----------------------------------------------------------------------------------------------

def _text(value: Any) -> Any:
    """Property values: scalars stay, structures become one JSON string (so the whole value gets marked)."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return json.dumps(value, ensure_ascii=False, default=str)


def property_value(name: Any, value: Any) -> Any:
    """A property's value for the model: masked when the name says secret (Authorization, Password …)."""
    if isinstance(name, str) and SECRET_NAME.match(name) and value not in (None, ""):
        return "<masked>"
    return _text(value)


def _properties(parts: Any) -> list[dict[str, Any]]:
    if not isinstance(parts, list):
        return []
    return [{"name": p.get("Name"), "value": property_value(p.get("Name"), p.get("Value"))}
            for p in parts if isinstance(p, dict)]


def message_template(tokens: Any) -> str | None:
    if not isinstance(tokens, list):
        return None
    out = []
    for t in tokens:
        if isinstance(t, dict):
            out.append(t.get("Text") if t.get("Text") is not None else t.get("RawText") or "{" + str(t.get("PropertyName")) + "}")
    return "".join(str(x) for x in out) or None


def _message(e: dict[str, Any]) -> str | None:
    if e.get("RenderedMessage"):
        return e["RenderedMessage"]
    tokens = e.get("MessageTemplateTokens")
    if isinstance(tokens, list):  # render ourselves: text tokens + formatted property values
        return "".join(str(t.get("Text") if t.get("Text") is not None else t.get("FormattedValue") or t.get("RawText") or "")
                       for t in tokens if isinstance(t, dict)) or None
    return None


def compact_event(e: dict[str, Any]) -> dict[str, Any]:
    out = {
        "id": e.get("Id"),
        "timestamp": e.get("Timestamp"),
        "level": e.get("Level"),
        "message": _message(e),
        "trace_id": e.get("TraceId"),
        "span_id": e.get("SpanId"),
    }
    if e.get("Exception"):
        out["has_exception"] = True
    return {k: v for k, v in out.items() if v not in (None, "")}


def full_event(e: dict[str, Any]) -> dict[str, Any]:
    out = {
        "id": e.get("Id"),
        "timestamp": e.get("Timestamp"),
        "level": e.get("Level"),
        "event_type": e.get("EventType"),
        "message": _message(e),
        "message_template": message_template(e.get("MessageTemplateTokens")),
        "exception": e.get("Exception"),
        "trace_id": e.get("TraceId"),
        "span_id": e.get("SpanId"),
        "parent_id": e.get("ParentId"),
        "span_kind": e.get("SpanKind"),
        "start": e.get("Start"),
        "elapsed": e.get("Elapsed"),
        "properties": _properties(e.get("Properties")),
        "resource": _properties(e.get("Resource")),
        "scope": _properties(e.get("Scope")),
    }
    return {k: v for k, v in out.items() if v not in (None, "", [])}


def events_of(data: Any) -> list[dict[str, Any]]:
    """GET /api/events answers with a list; the signal / paging endpoints with {"Events": [...]}."""
    if isinstance(data, list):
        return [e for e in data if isinstance(e, dict)]
    if isinstance(data, dict) and isinstance(data.get("Events"), list):
        return [e for e in data["Events"] if isinstance(e, dict)]
    return []


# ---- query results -----------------------------------------------------------------------------------------

# Built-in columns Seq fills itself (not log text): their values stay unmarked.
_SEQ_COLUMNS = frozenset({"@level", "@id", "@traceid", "@spanid", "@parentid", "@eventtype", "@spankind"})


def _time_column(name: str) -> str | None:
    lowered = name.lower()
    if lowered.strip() in _SEQ_COLUMNS:
        return "seq"
    if "@elapsed" in lowered:
        return "duration"
    if any(k in lowered for k in ("@timestamp", "@start", "time(", "time_slice")) or lowered in ("time", "timestamp"):
        return "time"
    return None


def _cell(value: Any, kind: str | None, mark: Callable[[str], str]) -> Any:
    if isinstance(value, bool):
        return value
    if kind == "time" and isinstance(value, int) and _TICKS_MIN <= value <= _TICKS_MAX:
        return ticks_to_iso(value)
    if kind == "duration" and isinstance(value, (int, float)):
        return {"ms": ticks_to_ms(value)}
    if isinstance(value, str):
        return value if kind == "seq" else mark(value)
    if isinstance(value, (dict, list)):
        return mark(json.dumps(value, ensure_ascii=False, default=str))
    return value


def table(result: dict[str, Any], limit: int, mark: Callable[[str], str]) -> dict[str, Any]:
    """A Seq QueryResultPart as {columns, rows, slices?}, text cells marked, at most ``limit`` rows in total."""
    columns = [str(c) for c in result.get("Columns") or []]
    kinds = [_time_column(c) for c in columns]

    def rows_of(rows: Any, budget: int) -> tuple[list[list[Any]], int]:
        out = []
        for row in rows or []:
            if len(out) >= budget:
                break
            out.append([_cell(v, kinds[i] if i < len(kinds) else None, mark) for i, v in enumerate(row or [])])
        return out, len(rows or [])

    out: dict[str, Any] = {"columns": columns}
    total = shown = 0
    if result.get("Rows") is not None:
        out["rows"], total = rows_of(result.get("Rows"), limit)
        shown = len(out["rows"])
    slices = result.get("Slices")
    if slices:  # 'group by time(...)' answers with time slices
        out["slices"] = []
        for s in slices:
            if shown >= limit:
                total += len(s.get("Rows") or [])
                continue
            rows, n = rows_of(s.get("Rows"), limit - shown)
            total += n
            shown += len(rows)
            out["slices"].append({"time": s.get("Time"), "rows": rows})
    series = result.get("Series")
    if series and "rows" not in out and "slices" not in out:
        out["series"] = [
            {"key": [_cell(k, None, mark) for k in (s.get("Key") or [])],
             "slices": [{"time": t.get("Time"), "rows": rows_of(t.get("Rows"), limit)[0]} for t in (s.get("Slices") or [])][:limit]}
            for s in series[:limit]
        ]
    out["row_count"] = total
    if total > shown and ("rows" in out or "slices" in out):
        out["truncated"] = f"Showing {shown} of {total} rows (SEQ_MAX_ROWS); aggregate or narrow the query."
    return out


# ---- traces ---------------------------------------------------------------------------------------------------

TRACE_COLUMNS = ("@Id", "@Timestamp", "@Level", "@Message", "@Exception", "@SpanId", "@ParentId", "@Start", "@Elapsed")


def trace_sql(trace_id: str, include_logs: bool, limit: int) -> str:
    if not _TRACE_ID.match(trace_id):
        raise ValueError("trace_id must be 32 hexadecimal digits.")
    where = f"@TraceId = '{trace_id}'" + ("" if include_logs else " and @Start is not null")
    return f"select {', '.join(TRACE_COLUMNS)} from stream where {where} limit {limit}"


def valid_span_id(span_id: str) -> str:
    sid = span_id.strip().lower()
    if not _SPAN_ID.match(sid):
        raise ValueError("span_id must be 16 hexadecimal digits.")
    return sid


def trace_tree(result: dict[str, Any], trace_id: str, limit: int, span_id: str | None = None) -> dict[str, Any]:
    """Nest the spans (and log events) of a trace under their parents, children in start order."""
    nodes: dict[str, dict[str, Any]] = {}
    loose: list[tuple[str | None, dict[str, Any]]] = []
    rows = result.get("Rows") or []
    for row in rows:
        row = list(row) + [None] * (len(TRACE_COLUMNS) - len(row))
        eid, ts, level, message, exception, sid, parent, start, elapsed = row[: len(TRACE_COLUMNS)]
        node: dict[str, Any] = {
            "span_id": sid,
            "parent_id": parent,
            "start": ticks_to_iso(start) if isinstance(start, int) else start,
            "elapsed_ms": ticks_to_ms(elapsed) if isinstance(elapsed, (int, float)) else elapsed,
            "level": level,
            "message": message,
            "exception": exception,
            "event_id": eid,
        }
        if not node["start"]:
            node["timestamp"] = ticks_to_iso(ts) if isinstance(ts, int) else ts
        node = {k: v for k, v in node.items() if v not in (None, "")}
        if start is not None and sid:
            node["children"] = []
            nodes[sid] = node
        else:  # a log event inside the trace: hang it below its span
            loose.append((sid, node))
    roots, orphans = [], []
    for sid, node in nodes.items():
        parent = node.get("parent_id")
        if parent and parent in nodes:
            nodes[parent]["children"].append(node)
        elif parent:
            orphans.append(node)
        else:
            roots.append(node)
    for sid, node in loose:
        (nodes[sid]["children"] if sid in nodes else orphans).append(node)

    def order(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        items.sort(key=lambda n: str(n.get("start") or n.get("timestamp") or ""))
        for n in items:
            if n.get("children"):
                order(n["children"])
            elif "children" in n:
                del n["children"]
        return items

    out: dict[str, Any] = {"trace_id": trace_id, "spans": len(nodes), "events": len(rows),
                           "complete": len(rows) < limit}
    if span_id:
        if span_id not in nodes:
            raise ValueError(f"Span {span_id} is not part of trace {trace_id}.")
        out["root"] = order([nodes[span_id]])[0]
        return out
    out["roots"] = order(roots)
    if orphans:
        out["orphans"] = order(orphans)
    if not out["complete"]:
        out["note"] = f"Only the first {limit} events of the trace were loaded; the tree may be incomplete."
    return out
