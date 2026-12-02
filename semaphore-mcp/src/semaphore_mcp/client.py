"""Async HTTP client for the Semaphore UI REST API (``<SEMAPHORE_URL>/api``).

A single ``httpx.AsyncClient`` is shared across all tools. Authentication is a Semaphore API token sent
as ``Authorization: Bearer <token>`` on every request. All HTTP and network failures are converted to
``ApiError`` with a short, actionable message so tools never leak tracebacks to the model.
"""

from __future__ import annotations

from typing import Any

import httpx

from .config import Settings


class ApiError(RuntimeError):
    """A clean, user-facing error for a failed Semaphore request."""


class ApiClient:
    """Minimal async REST client for Semaphore UI."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._client: httpx.AsyncClient | None = None

    @property
    def settings(self) -> Settings:
        return self._settings

    async def _http(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=self._settings.timeout,
                verify=self._settings.httpx_verify,
            )
        return self._client

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    # ---- authentication ------------------------------------------------------

    def _auth_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._settings.api_token}", "Accept": "application/json"}

    # ---- requests ------------------------------------------------------------

    async def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        """GET ``path`` (relative to ``…/api``, or an absolute URL on the same host)."""
        return await self._request("GET", path, params=params)

    async def post(self, path: str, json: Any = None) -> Any:
        """POST ``json`` to ``path``."""
        return await self._request("POST", path, json=json)

    async def put(self, path: str, json: Any) -> Any:
        """PUT ``json`` to ``path`` (Semaphore answers 204 on success)."""
        return await self._request("PUT", path, json=json)

    async def delete(self, path: str) -> Any:
        """DELETE ``path``."""
        return await self._request("DELETE", path)

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json: Any | None = None,
    ) -> Any:
        url = self._url(path)
        client = await self._http()
        headers = self._auth_headers()
        if json is not None:
            headers["Content-Type"] = "application/json; charset=utf-8"
        try:
            resp = await client.request(method, url, params=params, json=json, headers=headers)
        except httpx.HTTPError as exc:
            raise ApiError(f"Network error calling {method} {path}: {exc}") from exc

        if resp.status_code >= 400:
            raise ApiError(_format_error(resp))
        if resp.status_code == 204 or not resp.content:
            return None
        ctype = resp.headers.get("content-type", "")
        if "json" not in ctype:
            return resp.text
        return resp.json()

    def _url(self, path: str) -> str:
        if path.startswith(("http://", "https://")):
            return path
        path = path.lstrip("/")
        # Accept both "project/1/..." and "api/project/1/..." (as copied from the browser / docs).
        if path.startswith("api/"):
            path = path[4:]
        return f"{self._settings.base_url}/{path}"


def _format_error(resp: httpx.Response) -> str:
    status = resp.status_code
    detail = ""
    try:
        body = resp.json()
        if isinstance(body, dict):
            err = body.get("error") or body.get("message") or ""
            if isinstance(err, dict):
                detail = err.get("message") or err.get("code") or ""
            elif isinstance(err, str):
                detail = err
    except ValueError:
        detail = resp.text[:300]

    if status == 401:
        return f"401 Unauthorized — check SEMAPHORE_API_TOKEN (and SEMAPHORE_URL). {detail}".strip()
    if status == 403:
        return f"403 Forbidden — the token's user lacks the project role for this call. {detail}".strip()
    if status == 404:
        return f"404 Not Found — {detail or 'no such project / object, or the user may not read it'}.".strip()
    if status == 429:
        retry_after = resp.headers.get("Retry-After")
        hint = f" Retry-After={retry_after}s." if retry_after else ""
        return f"429 Too Many Requests — back off and retry.{hint}".strip()
    detail = f" {detail}" if detail else ""
    return f"Semaphore {status} error.{detail}".strip()
