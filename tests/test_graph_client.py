"""Unit tests for GraphConfig and GraphClient."""

from __future__ import annotations

import json
import pytest
import httpx

from m365_admin_mcp.config import ConfigurationError, GraphConfig
from m365_admin_mcp.graph_client import (
    GraphAPIError,
    GraphClient,
    odata_escape,
    quote_segment,
)


def _config() -> GraphConfig:
    return GraphConfig(
        tenant_id="11111111-1111-1111-1111-111111111111",
        client_id="22222222-2222-2222-2222-222222222222",
        client_secret="super-secret-value",
        timeout_seconds=10.0,
        max_retries=2,
    )


def test_config_from_env_strips_whitespace_and_hides_secret(monkeypatch):
    monkeypatch.setenv("MS_TENANT_ID", "  tenant-123  ")
    monkeypatch.setenv("MS_CLIENT_ID", " client-456\n")
    monkeypatch.setenv("MS_CLIENT_SECRET", " secret-789 ")

    cfg = GraphConfig.from_env(env_file="nonexistent.env")
    assert cfg.tenant_id == "tenant-123"
    assert cfg.client_id == "client-456"
    assert cfg.client_secret == "secret-789"
    assert "secret-789" not in repr(cfg)


def test_config_from_env_missing_raises(monkeypatch):
    monkeypatch.delenv("MS_TENANT_ID", raising=False)
    monkeypatch.delenv("MS_CLIENT_ID", raising=False)
    monkeypatch.delenv("MS_CLIENT_SECRET", raising=False)

    with pytest.raises(ConfigurationError) as exc:
        GraphConfig.from_env(env_file="nonexistent.env")
    assert "MS_TENANT_ID" in str(exc.value)
    assert "MS_CLIENT_ID" in str(exc.value)
    assert "MS_CLIENT_SECRET" in str(exc.value)


def test_odata_escape_and_quote_segment():
    assert odata_escape("O'Brien") == "O''Brien"
    assert quote_segment("user+alias@contoso.com") == "user%2Balias%40contoso.com"


async def test_token_caching_and_get():
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(f"{request.method} {request.url.path}")
        if request.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "tok-1", "expires_in": 3600})
        assert request.headers["Authorization"] == "Bearer tok-1"
        return httpx.Response(200, json={"value": [{"id": "u1"}]})

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as http:
        client = GraphClient(_config(), http_client=http)
        r1 = await client.get("/users")
        r2 = await client.get("/users")

    assert r1["value"][0]["id"] == "u1"
    assert r2["value"][0]["id"] == "u1"
    token_calls = [c for c in calls if "/oauth2/v2.0/token" in c]
    assert len(token_calls) == 1


async def test_401_triggers_single_token_refresh():
    token_count = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal token_count
        if request.url.host == "login.microsoftonline.com":
            token_count += 1
            return httpx.Response(
                200, json={"access_token": f"tok-{token_count}", "expires_in": 3600}
            )
        if request.headers["Authorization"] == "Bearer tok-1":
            return httpx.Response(
                401, json={"error": {"code": "InvalidAuthenticationToken", "message": "Expired"}}
            )
        return httpx.Response(200, json={"ok": True})

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as http:
        client = GraphClient(_config(), http_client=http)
        data = await client.get("/users")

    assert data == {"ok": True}
    assert token_count == 2


async def test_429_retries_and_succeeds():
    graph_attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal graph_attempts
        if request.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "tok-1", "expires_in": 3600})
        graph_attempts += 1
        if graph_attempts == 1:
            return httpx.Response(429, headers={"Retry-After": "0"}, json={"error": {"code": "TooManyRequests"}})
        return httpx.Response(200, json={"value": []})

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as http:
        client = GraphClient(_config(), http_client=http)
        data = await client.get("/users")

    assert data == {"value": []}
    assert graph_attempts == 2


async def test_pagination_caps_at_limit():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "tok-1", "expires_in": 3600})
        if "skiptoken=page2" in str(request.url):
            return httpx.Response(
                200,
                json={
                    "value": [{"id": "3"}, {"id": "4"}],
                    "@odata.nextLink": "https://graph.microsoft.com/v1.0/users?skiptoken=page3",
                },
            )
        return httpx.Response(
            200,
            json={
                "@odata.count": 10,
                "value": [{"id": "1"}, {"id": "2"}],
                "@odata.nextLink": "https://graph.microsoft.com/v1.0/users?skiptoken=page2",
            },
        )

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as http:
        client = GraphClient(_config(), http_client=http)
        page = await client.get_paginated("/users", limit=3)

    assert page["count"] == 3
    assert page["total_count"] == 10
    assert page["has_more"] is True
    assert [i["id"] for i in page["items"]] == ["1", "2", "3"]


async def test_403_error_includes_permission_hint():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "tok-1", "expires_in": 3600})
        return httpx.Response(
            403,
            json={
                "error": {
                    "code": "Authorization_RequestDenied",
                    "message": "Insufficient privileges to complete the operation.",
                }
            },
        )

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as http:
        client = GraphClient(_config(), http_client=http)
        with pytest.raises(GraphAPIError) as exc:
            await client.get("/auditLogs/signIns", required_permission="AuditLog.Read.All")

    err_dict = exc.value.to_dict()
    assert err_dict["status_code"] == 403
    assert err_dict["error_code"] == "Authorization_RequestDenied"
    assert err_dict["required_permission"] == "AuditLog.Read.All"


async def test_token_aadsts_error_parsed():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            400,
            content=json.dumps(
                {
                    "error": "unauthorized_client",
                    "error_codes": [700016],
                    "error_description": "AADSTS700016: Application not found.",
                }
            ).encode("utf-8"),
        )

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as http:
        client = GraphClient(_config(), http_client=http)
        with pytest.raises(GraphAPIError) as exc:
            await client.get_access_token()

    assert exc.value.status_code == 400
    assert "700016" in (exc.value.error_code or "")
    assert "AADSTS700016" in str(exc.value)
