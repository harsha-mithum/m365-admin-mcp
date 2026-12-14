"""Configuration loading and validation for m365-admin-mcp."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv


class ConfigurationError(ValueError):
    """Raised when required Entra ID configuration is missing or invalid."""


@dataclass(frozen=True)
class GraphConfig:
    """Entra ID app-only credentials and HTTP settings."""

    tenant_id: str
    client_id: str
    client_secret: str = field(repr=False)
    timeout_seconds: float = 30.0
    max_retries: int = 3

    @classmethod
    def from_env(cls, env_file: str | Path | None = None) -> "GraphConfig":
        """Load configuration from environment variables (and optional .env file).

        Existing environment variables always take precedence over `.env` so
        MCP client `env` blocks override local files.
        """
        if env_file is not None:
            load_dotenv(dotenv_path=env_file, override=False)
        else:
            load_dotenv(override=False)

        missing: list[str] = []
        values: dict[str, str] = {}
        for key in ("MS_TENANT_ID", "MS_CLIENT_ID", "MS_CLIENT_SECRET"):
            raw = os.environ.get(key, "").strip()
            if not raw:
                missing.append(key)
            else:
                values[key] = raw

        if missing:
            raise ConfigurationError(
                "Missing required Entra ID environment variable(s): "
                + ", ".join(missing)
                + ". Set them in your MCP client config or in a local .env file."
            )

        timeout_raw = os.environ.get("MS_GRAPH_TIMEOUT_SECONDS", "30").strip()
        retries_raw = os.environ.get("MS_GRAPH_MAX_RETRIES", "3").strip()
        try:
            timeout_seconds = max(5.0, float(timeout_raw))
        except ValueError as exc:
            raise ConfigurationError(
                f"Invalid MS_GRAPH_TIMEOUT_SECONDS value: {timeout_raw!r}"
            ) from exc

        try:
            max_retries = max(0, min(5, int(retries_raw)))
        except ValueError as exc:
            raise ConfigurationError(
                f"Invalid MS_GRAPH_MAX_RETRIES value: {retries_raw!r}"
            ) from exc

        return cls(
            tenant_id=values["MS_TENANT_ID"],
            client_id=values["MS_CLIENT_ID"],
            client_secret=values["MS_CLIENT_SECRET"],
            timeout_seconds=timeout_seconds,
            max_retries=max_retries,
        )
