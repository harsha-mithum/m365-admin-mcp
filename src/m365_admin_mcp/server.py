"""MCPServer (stdio) for read-only Microsoft 365 & Entra ID IT administration."""

from __future__ import annotations

import logging
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from . import __version__
from .config import ConfigurationError, GraphConfig
from .graph_client import GraphAPIError, GraphClient
from .tools import logs as log_tools
from .tools import mfa as mfa_tools
from .tools import roles as role_tools
from .tools import users as user_tools

# Always log to stderr; stdout is reserved strictly for MCP JSON-RPC frames.
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    stream=sys.stderr,
)
logger = logging.getLogger("m365_admin_mcp")

READ_ONLY_ANNOTATIONS = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=True,
)

_client: GraphClient | None = None


def _get_client() -> GraphClient:
    global _client
    if _client is None:
        config = GraphConfig.from_env()
        _client = GraphClient(config)
    return _client


async def _run_tool(coro_factory) -> dict[str, Any]:
    try:
        client = _get_client()
        return await coro_factory(client)
    except ConfigurationError as exc:
        return {"error": str(exc), "error_code": "CONFIGURATION_ERROR"}
    except GraphAPIError as exc:
        return exc.to_dict()


@asynccontextmanager
async def _lifespan(_server: MCPServer) -> AsyncIterator[None]:
    logger.info("Starting m365-admin-mcp server (read-only Entra ID & Users).")
    try:
        yield
    finally:
        global _client
        if _client is not None:
            await _client.aclose()
            _client = None
        logger.info("Stopped m365-admin-mcp server.")


mcp = MCPServer(
    name="m365-admin-mcp",
    title="Microsoft 365 IT Admin MCP Server",
    version=__version__,
    instructions=(
        "Read-only Microsoft 365 & Entra ID MCP server for IT administrators. "
        "Use these tools to inspect users, directory roles, MFA registration, "
        "sign-in logs, and directory audit logs. Start with check_connection "
        "if you need to verify tenant connectivity and permissions."
    ),
    lifespan=_lifespan,
)


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def check_connection() -> dict[str, Any]:
    """Verify Entra ID credentials, token acquisition, and Microsoft Graph connectivity."""
    return await _run_tool(lambda c: user_tools.check_connection(c))


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def list_users(
    limit: int = 25,
    account_enabled: bool | None = None,
    department: str | None = None,
    user_type: str | None = None,
    include_sign_in_activity: bool = False,
) -> dict[str, Any]:
    """List Entra ID users with optional filters.

    Args:
        limit: Max users to return (1-500, default 25).
        account_enabled: Filter by enabled (true) or disabled (false) accounts.
        department: Filter by exact department name.
        user_type: Filter by 'Member' or 'Guest'.
        include_sign_in_activity: Include last sign-in timestamps (requires AuditLog.Read.All).
    """
    return await _run_tool(
        lambda c: user_tools.list_users(
            c,
            limit=limit,
            account_enabled=account_enabled,
            department=department,
            user_type=user_type,
            include_sign_in_activity=include_sign_in_activity,
        )
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def search_users(query: str, limit: int = 25) -> dict[str, Any]:
    """Search Entra ID users by prefix match on display name, UPN, or email.

    Args:
        query: Search prefix (e.g. 'alice', 'john.doe@contoso.com').
        limit: Max users to return (1-500, default 25).
    """
    return await _run_tool(lambda c: user_tools.search_users(c, query=query, limit=limit))


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def get_user_details(user_id_or_upn: str) -> dict[str, Any]:
    """Get a user's full Entra ID profile, manager, direct groups, and directory roles.

    Args:
        user_id_or_upn: User object ID (GUID) or User Principal Name (e.g. user@domain.com).
    """
    return await _run_tool(
        lambda c: user_tools.get_user_details(c, user_id_or_upn=user_id_or_upn)
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def list_directory_roles() -> dict[str, Any]:
    """List all activated Entra ID directory roles in the tenant."""
    return await _run_tool(lambda c: role_tools.list_directory_roles(c))


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def get_role_members(role_id_or_name: str) -> dict[str, Any]:
    """List principals assigned to a specific Entra ID directory role.

    Args:
        role_id_or_name: Role object ID, roleTemplateId, or display name (e.g. 'Global Administrator').
    """
    return await _run_tool(
        lambda c: role_tools.get_role_members(c, role_id_or_name=role_id_or_name)
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def list_privileged_admins() -> dict[str, Any]:
    """Audit high-privilege Entra ID admin roles (Global Admin, Security Admin, etc.) and their members."""
    return await _run_tool(lambda c: role_tools.list_privileged_admins(c))


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def get_user_auth_methods(user_id_or_upn: str) -> dict[str, Any]:
    """List registered authentication and MFA methods for a specific user.

    Args:
        user_id_or_upn: User object ID (GUID) or User Principal Name.
    """
    return await _run_tool(
        lambda c: mfa_tools.get_user_auth_methods(c, user_id_or_upn=user_id_or_upn)
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def get_mfa_registration_report(
    mfa_registered: bool | None = None,
    is_admin: bool | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    """Fetch tenant-wide MFA and SSPR registration details.

    Args:
        mfa_registered: Filter by MFA registered status (false to find gaps).
        is_admin: Filter to admin accounts only (true) or non-admins (false).
        limit: Max user records to return (1-500, default 50).
    """
    return await _run_tool(
        lambda c: mfa_tools.get_mfa_registration_report(
            c,
            mfa_registered=mfa_registered,
            is_admin=is_admin,
            limit=limit,
        )
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def get_sign_in_logs(
    user_principal_name: str | None = None,
    status: str | None = None,
    hours: int = 24,
    limit: int = 25,
) -> dict[str, Any]:
    """Query recent Entra ID sign-in logs.

    Args:
        user_principal_name: Optional exact UPN to filter sign-ins for one user.
        status: Optional 'success' or 'failure'.
        hours: Lookback window in hours (1-720, default 24).
        limit: Max sign-in events to return (1-500, default 25).
    """
    return await _run_tool(
        lambda c: log_tools.get_sign_in_logs(
            c,
            user_principal_name=user_principal_name,
            status=status,
            hours=hours,
            limit=limit,
        )
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def get_directory_audit_logs(
    category: str | None = None,
    activity: str | None = None,
    initiated_by_upn: str | None = None,
    hours: int = 24,
    limit: int = 25,
) -> dict[str, Any]:
    """Query recent Entra ID directory audit logs (role assignments, password resets, user changes).

    Args:
        category: Optional category (e.g. 'UserManagement', 'RoleManagement').
        activity: Optional exact activityDisplayName (e.g. 'Add member to role').
        initiated_by_upn: Optional UPN of the admin/actor who initiated the change.
        hours: Lookback window in hours (1-720, default 24).
        limit: Max audit events to return (1-500, default 25).
    """
    return await _run_tool(
        lambda c: log_tools.get_directory_audit_logs(
            c,
            category=category,
            activity=activity,
            initiated_by_upn=initiated_by_upn,
            hours=hours,
            limit=limit,
        )
    )


@mcp.prompt()
def audit_privileged_access() -> str:
    """Guide a privileged access and admin MFA audit across Entra ID."""
    return (
        "Run a privileged access security audit for our Microsoft Entra ID tenant:\n"
        "1. Call list_privileged_admins to list all active high-privilege role holders.\n"
        "2. Call get_mfa_registration_report(is_admin=True) to check MFA status for admins.\n"
        "3. Call get_directory_audit_logs(category='RoleManagement', hours=168) to review role changes from the last 7 days.\n"
        "4. Summarize findings: total Global Admins, any admins lacking MFA, any disabled accounts still holding roles, and recent role changes."
    )


@mcp.prompt()
def investigate_user_signins(user_principal_name: str, hours: int = 72) -> str:
    """Guide a sign-in and account security investigation for a specific user."""
    return (
        f"Investigate account activity for {user_principal_name} over the last {hours} hours:\n"
        f"1. Call get_user_details(user_id_or_upn='{user_principal_name}').\n"
        f"2. Call get_user_auth_methods(user_id_or_upn='{user_principal_name}').\n"
        f"3. Call get_sign_in_logs(user_principal_name='{user_principal_name}', hours={hours}, limit=50).\n"
        "4. Highlight failed sign-ins, unusual IPs/locations, Conditional Access blocks, and missing MFA methods."
    )


@mcp.prompt()
def check_mfa_gaps() -> str:
    """Guide a tenant-wide MFA gap assessment."""
    return (
        "Assess MFA registration coverage across Entra ID:\n"
        "1. Call get_mfa_registration_report(mfa_registered=False, limit=100).\n"
        "2. Flag any admin accounts without MFA first, followed by enabled Member accounts.\n"
        "3. Recommend next steps to remediate MFA gaps."
    )


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
