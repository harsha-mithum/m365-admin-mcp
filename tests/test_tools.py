"""Unit tests for Entra ID MCP tools and FastMCP server registration."""

from __future__ import annotations

import httpx

from m365_admin_mcp.config import GraphConfig
from m365_admin_mcp.graph_client import GraphClient
from m365_admin_mcp.server import mcp
from m365_admin_mcp.tools import logs, mfa, roles, users


def _make_client(handler) -> GraphClient:
    cfg = GraphConfig(
        tenant_id="11111111-1111-1111-1111-111111111111",
        client_id="22222222-2222-2222-2222-222222222222",
        client_secret="secret",
        max_retries=0,
    )
    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return GraphClient(cfg, http_client=http)


async def test_check_connection_tolerates_missing_org_permission():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        if request.url.path.endswith("/organization"):
            return httpx.Response(403, json={"error": {"code": "Authorization_RequestDenied", "message": "Forbidden"}})
        if request.url.path.endswith("/users"):
            return httpx.Response(200, json={"value": [{"id": "u1"}]})
        return httpx.Response(404)

    client = _make_client(handler)
    try:
        res = await users.check_connection(client)
    finally:
        await client._http.aclose()

    assert res["connected"] is True
    assert res["users_api_accessible"] is True
    assert res["sample_users_returned"] == 1
    assert "organization_note" in res


async def test_list_and_search_users_and_details():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        path = request.url.path
        if path == "/v1.0/users":
            return httpx.Response(
                200,
                json={
                    "@odata.count": 1,
                    "value": [
                        {
                            "id": "u-1",
                            "displayName": "Alice O'Connor",
                            "userPrincipalName": "alice@contoso.com",
                            "mail": "alice@contoso.com",
                            "department": "IT",
                            "accountEnabled": True,
                            "userType": "Member",
                        }
                    ],
                },
            )
        if path == "/v1.0/users/alice@contoso.com":
            return httpx.Response(
                200,
                json={
                    "id": "u-1",
                    "displayName": "Alice O'Connor",
                    "userPrincipalName": "alice@contoso.com",
                    "accountEnabled": True,
                    "assignedLicenses": [{"skuId": "sku-e5"}],
                },
            )
        if path == "/v1.0/users/alice@contoso.com/manager":
            return httpx.Response(404, json={"error": {"code": "Request_ResourceNotFound"}})
        if path == "/v1.0/users/alice@contoso.com/memberOf":
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "@odata.type": "#microsoft.graph.directoryRole",
                            "id": "r-1",
                            "displayName": "Global Administrator",
                        },
                        {
                            "@odata.type": "#microsoft.graph.group",
                            "id": "g-1",
                            "displayName": "IT Admins",
                        },
                    ]
                },
            )
        return httpx.Response(404)

    client = _make_client(handler)
    try:
        bad = await users.list_users(client, user_type="Admin")
        assert "error" in bad

        listed = await users.list_users(client, account_enabled=True, department="IT")
        assert listed["count"] == 1
        assert listed["users"][0]["user_principal_name"] == "alice@contoso.com"

        searched = await users.search_users(client, query="O'Connor")
        assert searched["count"] == 1

        details = await users.get_user_details(client, user_id_or_upn="alice@contoso.com")
        assert details["manager"] is None
        assert details["user"]["assigned_license_sku_ids"] == ["sku-e5"]
        assert details["directory_roles"][0]["display_name"] == "Global Administrator"
        assert details["groups"][0]["display_name"] == "IT Admins"
    finally:
        await client._http.aclose()


async def test_roles_and_privileged_admins():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        if request.url.path == "/v1.0/directoryRoles":
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "role-ga",
                            "displayName": "Global Administrator",
                            "roleTemplateId": "62e90394-69f5-4237-9190-012177145e10",
                            "description": "Full access",
                        },
                        {
                            "id": "role-reader",
                            "displayName": "Global Reader",
                            "roleTemplateId": "f2ef992c-3afb-46b9-b7cf-a126ee74c451",
                            "description": "Read-only",
                        },
                    ]
                },
            )
        if request.url.path == "/v1.0/directoryRoles/role-ga/members":
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "@odata.type": "#microsoft.graph.user",
                            "id": "u-admin",
                            "displayName": "Admin User",
                            "userPrincipalName": "admin@contoso.com",
                            "accountEnabled": True,
                        }
                    ]
                },
            )
        return httpx.Response(404)

    client = _make_client(handler)
    try:
        members = await roles.get_role_members(client, role_id_or_name="global administrator")
        assert members["member_count"] == 1
        assert members["members"][0]["user_principal_name"] == "admin@contoso.com"

        missing = await roles.get_role_members(client, role_id_or_name="Nonexistent Role")
        assert "error" in missing

        audit = await roles.list_privileged_admins(client)
        assert audit["privileged_roles_with_members"] == 1
        assert audit["unique_privileged_principals"] == 1
        assert audit["roles"][0]["role_name"] == "Global Administrator"
    finally:
        await client._http.aclose()


async def test_mfa_tools():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        if request.url.path.endswith("/authentication/methods"):
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "@odata.type": "#microsoft.graph.passwordAuthenticationMethod",
                            "id": "m-pw",
                        },
                        {
                            "@odata.type": "#microsoft.graph.microsoftAuthenticatorAuthenticationMethod",
                            "id": "m-auth",
                            "displayName": "iPhone 16",
                        },
                    ]
                },
            )
        if request.url.path.endswith("/userRegistrationDetails"):
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "u1",
                            "userPrincipalName": "admin@contoso.com",
                            "userDisplayName": "Admin",
                            "isAdmin": True,
                            "isMfaRegistered": False,
                            "isMfaCapable": False,
                            "isSsprRegistered": False,
                            "methodsRegistered": [],
                        },
                        {
                            "id": "u2",
                            "userPrincipalName": "alice@contoso.com",
                            "userDisplayName": "Alice",
                            "isAdmin": False,
                            "isMfaRegistered": True,
                            "isMfaCapable": True,
                            "isSsprRegistered": True,
                            "defaultMfaMethod": "microsoftAuthenticatorPush",
                            "methodsRegistered": ["microsoftAuthenticatorPush"],
                        },
                    ]
                },
            )
        return httpx.Response(404)

    client = _make_client(handler)
    try:
        methods = await mfa.get_user_auth_methods(client, user_id_or_upn="alice@contoso.com")
        assert methods["method_count"] == 2
        assert methods["has_non_password_method"] is True
        assert methods["methods"][1]["method_type"] == "microsoft_authenticator"

        report = await mfa.get_mfa_registration_report(client)
        assert report["summary"]["mfa_registered"] == 1
        assert report["summary"]["mfa_not_registered"] == 1
        assert report["summary"]["admins_without_mfa"] == 1
    finally:
        await client._http.aclose()


async def test_signin_and_directory_audit_logs():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        if request.url.path == "/v1.0/auditLogs/signIns":
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "s-1",
                            "createdDateTime": "2026-12-14T08:00:00Z",
                            "userPrincipalName": "alice@contoso.com",
                            "appDisplayName": "Microsoft 365",
                            "ipAddress": "198.51.100.10",
                            "status": {"errorCode": 50126, "failureReason": "Invalid username or password"},
                            "location": {"city": "Seattle", "countryOrRegion": "US"},
                            "conditionalAccessStatus": "notApplied",
                        }
                    ]
                },
            )
        if request.url.path == "/v1.0/auditLogs/directoryAudits":
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "a-1",
                            "activityDateTime": "2026-12-14T08:05:00Z",
                            "category": "RoleManagement",
                            "activityDisplayName": "Add member to role",
                            "result": "success",
                            "initiatedBy": {
                                "user": {
                                    "id": "u-admin",
                                    "displayName": "Admin",
                                    "userPrincipalName": "admin@contoso.com",
                                }
                            },
                            "targetResources": [
                                {"type": "User", "id": "u-2", "displayName": "Bob"}
                            ],
                        }
                    ]
                },
            )
        return httpx.Response(404)

    client = _make_client(handler)
    try:
        bad = await logs.get_sign_in_logs(client, status="invalid")
        assert "error" in bad

        signins = await logs.get_sign_in_logs(client, status="failure", hours=24)
        assert signins["count"] == 1
        assert signins["failure_count"] == 1
        assert signins["sign_ins"][0]["error_code"] == 50126

        audits = await logs.get_directory_audit_logs(client, category="RoleManagement", hours=24)
        assert audits["count"] == 1
        assert audits["audit_events"][0]["initiated_by"]["user_principal_name"] == "admin@contoso.com"
    finally:
        await client._http.aclose()


async def test_mcp_server_registers_all_readonly_tools_and_prompts():
    tools = await mcp.list_tools()
    tool_names = {t.name for t in tools}
    expected = {
        "check_connection",
        "list_users",
        "search_users",
        "get_user_details",
        "list_directory_roles",
        "get_role_members",
        "list_privileged_admins",
        "get_user_auth_methods",
        "get_mfa_registration_report",
        "get_sign_in_logs",
        "get_directory_audit_logs",
    }
    assert tool_names == expected
    for tool in tools:
        assert tool.annotations is not None
        assert tool.annotations.read_only_hint is True
        assert tool.annotations.destructive_hint is False

    prompts = await mcp.list_prompts()
    prompt_names = {p.name for p in prompts}
    assert prompt_names == {
        "audit_privileged_access",
        "investigate_user_signins",
        "check_mfa_gaps",
    }
