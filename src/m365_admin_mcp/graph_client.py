"""Async Microsoft Graph API client with OAuth2 client_credentials token caching."""

from __future__ import annotations

import asyncio
import time
import urllib.parse
from typing import Any

import httpx

from .config import GraphConfig

GRAPH_BASE_URL = "https://graph.microsoft.com/v1.0"
GRAPH_SCOPE = "https://graph.microsoft.com/.default"
TOKEN_REFRESH_BUFFER_SECONDS = 120
MAX_RETRY_AFTER_SECONDS = 10.0


def odata_escape(value: str) -> str:
    """Escape a string literal for safe interpolation inside OData single quotes."""
    return value.replace("'", "''")


def quote_segment(value: str) -> str:
    """Percent-encode a URL path segment (e.g., user UPN, object ID, tenant ID)."""
    return urllib.parse.quote(value.strip(), safe="")


class GraphAPIError(RuntimeError):
    """Structured error raised for Entra ID auth or Microsoft Graph HTTP failures."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        error_code: str | None = None,
        permission_hint: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code
        self.permission_hint = permission_hint

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"error": str(self)}
        if self.status_code is not None:
            payload["status_code"] = self.status_code
        if self.error_code:
            payload["error_code"] = self.error_code
        if self.permission_hint:
            payload["required_permission"] = self.permission_hint
        return payload


class GraphClient:
    """Read-only async client for Microsoft Graph v1.0 using app-only credentials."""

    def __init__(
        self,
        config: GraphConfig,
        *,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.config = config
        self._external_client = http_client is not None
        self._http = http_client
        self._token: str | None = None
        self._token_expires_at: float = 0.0
        self._token_lock = asyncio.Lock()

    def _get_http(self) -> httpx.AsyncClient:
        if self._http is None:
            self._http = httpx.AsyncClient(
                timeout=httpx.Timeout(self.config.timeout_seconds),
                headers={"Accept": "application/json"},
            )
        return self._http

    async def aclose(self) -> None:
        if self._http is not None and not self._external_client:
            await self._http.aclose()
            self._http = None

    async def get_access_token(self, *, force_refresh: bool = False) -> str:
        """Acquire or return a cached OAuth2 access token for Microsoft Graph."""
        now = time.monotonic()
        if not force_refresh and self._token and now < self._token_expires_at:
            return self._token

        async with self._token_lock:
            now = time.monotonic()
            if not force_refresh and self._token and now < self._token_expires_at:
                return self._token

            token_url = (
                f"https://login.microsoftonline.com/"
                f"{quote_segment(self.config.tenant_id)}/oauth2/v2.0/token"
            )
            form_data = {
                "client_id": self.config.client_id,
                "client_secret": self.config.client_secret,
                "scope": GRAPH_SCOPE,
                "grant_type": "client_credentials",
            }
            try:
                resp = await self._get_http().post(
                    token_url,
                    data=form_data,
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                )
            except httpx.HTTPError as exc:
                raise GraphAPIError(
                    f"Network error contacting Microsoft Entra ID token endpoint: {exc}"
                ) from exc

            if resp.status_code >= 400:
                raise self._parse_token_error(resp)

            data = resp.json()
            access_token = data.get("access_token")
            if not access_token:
                raise GraphAPIError(
                    "Microsoft Entra ID response did not include an access_token.",
                    status_code=resp.status_code,
                )

            expires_in = int(data.get("expires_in", 3600))
            ttl = max(30, expires_in - TOKEN_REFRESH_BUFFER_SECONDS)
            self._token = str(access_token)
            self._token_expires_at = time.monotonic() + ttl
            return self._token

    async def get(
        self,
        path_or_url: str,
        *,
        params: dict[str, Any] | None = None,
        eventual_consistency: bool = False,
        required_permission: str | None = None,
    ) -> dict[str, Any]:
        """Perform an authenticated GET request to Microsoft Graph with retries."""
        url = (
            path_or_url
            if path_or_url.startswith("https://")
            else f"{GRAPH_BASE_URL}/{path_or_url.lstrip('/')}"
        )

        refreshed_once = False
        attempt = 0
        while True:
            token = await self.get_access_token(force_refresh=refreshed_once and attempt == 0)
            headers = {"Authorization": f"Bearer {token}"}
            if eventual_consistency:
                headers["ConsistencyLevel"] = "eventual"

            try:
                resp = await self._get_http().get(url, params=params, headers=headers)
            except httpx.HTTPError as exc:
                if attempt < self.config.max_retries:
                    attempt += 1
                    await asyncio.sleep(min(2.0**attempt, MAX_RETRY_AFTER_SECONDS))
                    continue
                raise GraphAPIError(
                    f"Network error calling Microsoft Graph ({path_or_url}): {exc}"
                ) from exc

            if resp.status_code == 401 and not refreshed_once:
                refreshed_once = True
                self._token = None
                self._token_expires_at = 0.0
                continue

            if resp.status_code in (429, 503, 504) and attempt < self.config.max_retries:
                attempt += 1
                retry_after = self._parse_retry_after(resp.headers.get("Retry-After"), attempt)
                await asyncio.sleep(retry_after)
                continue

            if resp.status_code >= 400:
                raise self._parse_graph_error(resp, required_permission=required_permission)

            if not resp.content:
                return {}
            return resp.json()

    async def get_paginated(
        self,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        limit: int = 50,
        eventual_consistency: bool = False,
        required_permission: str | None = None,
    ) -> dict[str, Any]:
        """Fetch a Graph collection following `@odata.nextLink` up to `limit` items."""
        capped_limit = max(1, min(limit, 500))
        query = dict(params or {})
        query.setdefault("$top", min(capped_limit, 100))

        items: list[dict[str, Any]] = []
        total_count: int | None = None
        next_url: str | None = path
        first_page = True
        has_more = False

        while next_url and len(items) < capped_limit:
            page = await self.get(
                next_url,
                params=query if first_page else None,
                eventual_consistency=eventual_consistency,
                required_permission=required_permission,
            )
            first_page = False

            if total_count is None and isinstance(page.get("@odata.count"), int):
                total_count = page["@odata.count"]

            page_values = page.get("value") or []
            remaining = capped_limit - len(items)
            if len(page_values) > remaining:
                items.extend(page_values[:remaining])
                has_more = True
                break

            items.extend(page_values)
            next_url = page.get("@odata.nextLink")
            if next_url and len(items) >= capped_limit:
                has_more = True
                break

        result: dict[str, Any] = {
            "count": len(items),
            "has_more": has_more,
            "items": items,
        }
        if total_count is not None:
            result["total_count"] = total_count
        return result

    @staticmethod
    def _parse_retry_after(header_value: str | None, attempt: int) -> float:
        if header_value:
            try:
                return max(0.5, min(float(header_value), MAX_RETRY_AFTER_SECONDS))
            except ValueError:
                pass
        return min(float(2**attempt), MAX_RETRY_AFTER_SECONDS)

    @staticmethod
    def _parse_token_error(resp: httpx.Response) -> GraphAPIError:
        try:
            data = resp.json()
        except ValueError:
            return GraphAPIError(
                f"Entra ID token request failed (HTTP {resp.status_code}): {resp.text[:300]}",
                status_code=resp.status_code,
            )

        err_code = data.get("error")
        codes = data.get("error_codes")
        desc = data.get("error_description") or resp.text[:300]
        code_str = f"{err_code} {codes}" if codes else err_code
        return GraphAPIError(
            f"Entra ID token request failed (HTTP {resp.status_code}): {desc}",
            status_code=resp.status_code,
            error_code=str(code_str) if code_str else None,
        )

    @staticmethod
    def _parse_graph_error(
        resp: httpx.Response,
        *,
        required_permission: str | None = None,
    ) -> GraphAPIError:
        err_code: str | None = None
        err_msg: str = resp.text[:300]
        try:
            data = resp.json()
            if isinstance(data, dict) and isinstance(data.get("error"), dict):
                err_code = data["error"].get("code")
                err_msg = data["error"].get("message") or err_msg
        except ValueError:
            pass

        hint: str | None = None
        if resp.status_code == 403:
            if required_permission:
                hint = (
                    f"Ensure Entra ID Application permission '{required_permission}' "
                    "is added and Admin Consent is granted."
                )
            else:
                hint = "Check Entra ID Application permissions and Admin Consent."

        message = f"Microsoft Graph error (HTTP {resp.status_code})"
        if err_code:
            message += f" [{err_code}]"
        message += f": {err_msg}"
        if hint:
            message += f" Hint: {hint}"

        return GraphAPIError(
            message,
            status_code=resp.status_code,
            error_code=err_code,
            permission_hint=required_permission if resp.status_code == 403 else None,
        )
