"""Configuration for seq-mcp, loaded from environment variables.

Secrets come from the environment only (``SEQ_API_KEY``, or ``SEQ_API_KEY_FILE`` through the shared guard).
The server is read-only: there is no write switch, and the API key needs only Seq's ``Read`` permission.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from datetime import timedelta
from urllib.parse import urlsplit

VALID_TRANSPORTS = ("stdio", "streamable-http")
_REQUIRED = ("SEQ_BASE_URL", "SEQ_API_KEY")
_DURATION = re.compile(r"^\s*(\d+)\s*([smhdw])\s*$", re.IGNORECASE)
_UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days", "w": "weeks"}


class ConfigError(RuntimeError):
    """Raised when required configuration is missing or invalid."""


def parse_duration(text: str) -> timedelta:
    """'15m', '1h', '7d', '2w' → timedelta. Raises ValueError for anything else."""
    m = _DURATION.match(text or "")
    if not m or int(m.group(1)) <= 0:
        raise ValueError(f"Not a duration: {text!r} (use e.g. 15m, 1h, 7d).")
    return timedelta(**{_UNITS[m.group(2).lower()]: int(m.group(1))})


@dataclass(frozen=True)
class Settings:
    """Resolved server configuration."""

    base_url: str
    api_key: str = field(repr=False)
    transport: str = "stdio"
    host: str = "127.0.0.1"
    port: int = 8000
    timeout: float = 30.0
    max_rows: int = 200
    default_range: timedelta = timedelta(hours=1)
    verify_ssl: bool = True
    ca_bundle: str = ""

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "Settings":
        env = os.environ if env is None else env
        missing = [name for name in _REQUIRED if not (env.get(name) or "").strip()]
        if missing:
            raise ConfigError(
                "Missing required environment variable(s): " + ", ".join(missing)
                + ". Set them (e.g. via --env-file ./seq.env) before starting the server."
            )
        base_url = env["SEQ_BASE_URL"].strip().rstrip("/")
        if base_url.lower().endswith("/api"):
            base_url = base_url[:-4]
        parts = urlsplit(base_url)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            raise ConfigError(f"SEQ_BASE_URL must be an http(s) URL; got {base_url!r}.")
        transport = env.get("MCP_TRANSPORT", "stdio").strip().lower()
        if transport not in VALID_TRANSPORTS:
            raise ConfigError(f"MCP_TRANSPORT must be one of {VALID_TRANSPORTS}; got {transport!r}.")
        try:
            default_range = parse_duration(env.get("SEQ_DEFAULT_RANGE") or "1h")
        except ValueError as exc:
            raise ConfigError(f"SEQ_DEFAULT_RANGE: {exc}") from exc
        max_rows = _int_env(env, "SEQ_MAX_ROWS", 200)
        if not 1 <= max_rows <= 10000:
            raise ConfigError(f"SEQ_MAX_ROWS must be 1-10000; got {max_rows}.")
        return cls(
            base_url=base_url,
            api_key=env["SEQ_API_KEY"].strip(),
            transport=transport,
            host=env.get("MCP_HOST", "127.0.0.1").strip(),
            port=_int_env(env, "MCP_PORT", 8000),
            timeout=_float_env(env, "SEQ_TIMEOUT", 30.0),
            max_rows=max_rows,
            default_range=default_range,
            verify_ssl=_bool_env(env, "SEQ_VERIFY_SSL", True),
            ca_bundle=env.get("SEQ_CA_BUNDLE", "").strip(),
        )

    @property
    def base_origin(self) -> str:
        parts = urlsplit(self.base_url)
        return f"{parts.scheme}://{parts.netloc}"

    @property
    def httpx_verify(self) -> str | bool:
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
