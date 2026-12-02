"""Configuration for the Semaphore UI MCP server, loaded from environment variables.

Secrets are never hardcoded; everything comes from the process environment (typically supplied
via ``--env-file`` for Docker, or a local ``.env`` exported into the shell).
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from urllib.parse import urlsplit

VALID_TRANSPORTS = ("stdio", "streamable-http")

# The env vars that must be present, or startup fails with a clear message.
_REQUIRED = ("SEMAPHORE_URL", "SEMAPHORE_API_TOKEN")


class ConfigError(RuntimeError):
    """Raised when required configuration is missing or invalid."""


@dataclass(frozen=True)
class Settings:
    """Resolved server configuration."""

    base_url: str
    api_token: str
    allow_write: bool = False
    allow_delete: bool = False
    confirm_write: bool = True
    default_project: int | None = None
    transport: str = "stdio"
    host: str = "127.0.0.1"
    port: int = 8000
    timeout: float = 30.0
    max_rows: int = 200
    verify_ssl: bool = True
    ca_bundle: str = ""

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "Settings":
        """Build settings from ``env`` (defaults to ``os.environ``).

        ``SEMAPHORE_URL`` is the web address of Semaphore (``https://semaphore.example.com``); the API
        lives under ``/api``, which is appended unless the URL already ends with it.
        """
        env = os.environ if env is None else env

        missing = [name for name in _REQUIRED if not env.get(name)]
        if missing:
            raise ConfigError(
                "Missing required environment variable(s): "
                + ", ".join(missing)
                + ". Set them (e.g. via --env-file ./semaphore.env) before starting the server."
            )

        transport = env.get("MCP_TRANSPORT", "stdio").strip().lower()
        if transport not in VALID_TRANSPORTS:
            raise ConfigError(
                f"MCP_TRANSPORT must be one of {VALID_TRANSPORTS}; got {transport!r}."
            )

        url = env["SEMAPHORE_URL"].strip().rstrip("/")
        if not url.startswith(("http://", "https://")):
            raise ConfigError(f"SEMAPHORE_URL must start with http:// or https://; got {url!r}.")
        if not url.endswith("/api"):
            url += "/api"

        project_raw = (env.get("SEMAPHORE_PROJECT_ID") or "").strip()
        default_project = _int_env(env, "SEMAPHORE_PROJECT_ID", 0) if project_raw else None

        return cls(
            base_url=url,
            api_token=env["SEMAPHORE_API_TOKEN"].strip(),
            allow_write=_bool_env(env, "SEMAPHORE_ALLOW_WRITE", False),
            allow_delete=_bool_env(env, "SEMAPHORE_ALLOW_DELETE", False),
            confirm_write=_bool_env(env, "SEMAPHORE_CONFIRM_WRITE", True),
            default_project=default_project,
            transport=transport,
            host=env.get("MCP_HOST", "127.0.0.1").strip(),
            port=_int_env(env, "MCP_PORT", 8000),
            timeout=_float_env(env, "SEMAPHORE_TIMEOUT", 30.0),
            max_rows=_int_env(env, "SEMAPHORE_MAX_ROWS", 200),
            verify_ssl=_bool_env(env, "SEMAPHORE_VERIFY_SSL", True),
            ca_bundle=env.get("SEMAPHORE_CA_BUNDLE", "").strip(),
        )

    @property
    def base_origin(self) -> str:
        """Scheme + host of the base URL (e.g. ``https://semaphore.example.com``)."""
        parts = urlsplit(self.base_url)
        return f"{parts.scheme}://{parts.netloc}"

    @property
    def httpx_verify(self) -> str | bool:
        """Value for httpx ``verify=``: a CA bundle path if set, else the verify_ssl bool."""
        return self.ca_bundle or self.verify_ssl


def _int_env(env: dict[str, str], name: str, default: int) -> int:
    raw = env.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer; got {raw!r}.") from exc


def _float_env(env: dict[str, str], name: str, default: float) -> float:
    raw = env.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return float(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be a number; got {raw!r}.") from exc


def _bool_env(env: dict[str, str], name: str, default: bool) -> bool:
    raw = env.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")
