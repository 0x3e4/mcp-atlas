"""Async client for the Seq HTTP API (read-only).

Every request carries the API key in the ``X-Seq-ApiKey`` header (never in the query string, so it can't end up
in proxy logs). Failures become ``SeqError`` (a ``ToolError``) with a short message the model can act on:
401/403 name the missing permission, a 400 passes Seq's own explanation through (syntax errors in a filter or
an SQL query, with Seq's reasons and suggestion), so the model can correct the query and try again.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

import httpx
from mcp.server.mcpserver.exceptions import ToolError

from .config import Settings


class SeqError(ToolError):
    """A clean, model-readable failure of a Seq request."""


class SeqClient:
    """Minimal async client for one Seq instance; GET only."""

    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._settings = settings
        self._transport = transport
        self._client: httpx.AsyncClient | None = None

    @property
    def settings(self) -> Settings:
        return self._settings

    def _http(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=self._settings.timeout,
                verify=self._settings.httpx_verify,
                transport=self._transport,
                headers={"X-Seq-ApiKey": self._settings.api_key, "Accept": "application/json"},
            )
        return self._client

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        """GET a path below the Seq base URL (``/api/...`` or ``/health``); returns the parsed JSON."""
        url = f"{self._settings.base_url}/{path.lstrip('/')}"
        if urlsplit(url).netloc != urlsplit(self._settings.base_url).netloc:
            raise SeqError("Refusing to send the API key to another host.")
        query = {k: _param(v) for k, v in (params or {}).items() if v not in (None, "")}
        try:
            resp = await self._http().get(url, params=query)
        except httpx.TimeoutException as exc:
            raise SeqError(
                f"Seq did not answer within {self._settings.timeout:g}s (SEQ_TIMEOUT). Narrow the time range or "
                "the filter, or use a signal."
            ) from exc
        except httpx.HTTPError as exc:
            raise SeqError(f"Network error calling Seq at {self._settings.base_origin}: {type(exc).__name__}: {exc}") from exc
        if resp.status_code >= 400:
            raise SeqError(format_error(resp))
        if resp.status_code == 204 or not resp.content:
            return None
        try:
            return resp.json()
        except ValueError as exc:
            raise SeqError(f"Seq answered {path} with something other than JSON (is SEQ_BASE_URL right?).") from exc


def _param(value: Any) -> Any:
    if isinstance(value, bool):
        return "true" if value else "false"
    return value


def seq_message(body: Any) -> str:
    """Seq's own error text: Error (+ Reasons + Suggestion), as the API and the query endpoint return it."""
    if not isinstance(body, dict):
        return ""
    error = body.get("Error") or body.get("error") or body.get("Message") or body.get("message") or ""
    if isinstance(error, dict):
        error = error.get("message") or error.get("Message") or ""
    parts = [str(error).strip()] if error else []
    reasons = body.get("Reasons") or body.get("reasons")
    if isinstance(reasons, list):
        parts += [str(r).strip() for r in reasons if str(r).strip()]
    suggestion = body.get("Suggestion") or body.get("suggestion")
    if suggestion:
        parts.append(f"Suggestion: {str(suggestion).strip()}")
    return " ".join(parts)


def format_error(resp: httpx.Response) -> str:
    status = resp.status_code
    try:
        detail = seq_message(resp.json())
    except ValueError:
        detail = resp.text[:300].strip()
    if status == 401:
        return ("401 Unauthorized: Seq rejected the API key. Check SEQ_API_KEY (the key needs the Read "
                "permission).") + (f" Seq: {detail}" if detail else "")
    if status == 403:
        return ("403 Forbidden: the API key lacks the permission for this call; seq-mcp needs a key with Read.")\
            + (f" Seq: {detail}" if detail else "")
    if status == 400:
        return f"Seq rejected the request (400): {detail.rstrip(' .') or 'bad request'}. Fix the filter / query and try again."
    if status == 404:
        return f"404 Not Found: {detail or 'nothing at ' + resp.request.url.path}."
    if status == 503:
        return f"503: Seq is unavailable or still starting. {detail}".strip()
    return f"Seq answered HTTP {status}. {detail}".strip()
