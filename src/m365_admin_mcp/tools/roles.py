"""Entra ID directory role and privileged access auditing tools."""

from __future__ import annotations

from typing import Any

from ..graph_client import GraphClient, quote_segment

HIGH_PRIVILEGE_ROLE_NAMES = {
    "Global Administrator",
    "Privileged Role Administrator",
    "Privileged Authentication Administrator",
    "Security Administrator",
    "User Administrator",
    "Exchange Administrator",
    "SharePoint Administrator",
    "Intune Administrator",
    "Application Administrator",
    "Cloud Application Administrator",
    "Conditional Access Administrator",
    "Authentication Administrator",
    "Billing Administrator",
}


def _summarize_principal(raw: dict[str, Any]) -> dict[str, Any]:
    odata_type = str(raw.get("@odata.type", "")).removeprefix("#microsoft.graph.")
    return {
        "id": raw.get("id"),
        "type": odata_type or "directoryObject",
        "display_name": raw.get("displayName"),
        "user_principal_name": raw.get("userPrincipalName"),
        "mail": raw.get("mail"),
        "account_enabled": raw.get("accountEnabled"),
    }


async def list_directory_roles(client: GraphClient) -> dict[str, Any]:
    """List all activated Entra ID directory roles in the tenant."""
    page = await client.get_paginated(
        "/directoryRoles",
        params={"$select": "id,displayName,description,roleTemplateId"},
        limit=200,
        required_permission="RoleManagement.Read.Directory or Directory.Read.All",
    )
    roles = [
        {
            "id": r.get("id"),
            "display_name": r.get("displayName"),
            "role_template_id": r.get("roleTemplateId"),
            "description": r.get("description"),
        }
        for r in page["items"]
    ]
    roles.sort(key=lambda item: (item["display_name"] or "").lower())
    return {"count": len(roles), "roles": roles}


async def get_role_members(
    client: GraphClient,
    *,
    role_id_or_name: str,
) -> dict[str, Any]:
    """List principals assigned to a specific Entra ID directory role (by ID or name)."""
    lookup = role_id_or_name.strip()
    if not lookup:
        return {"error": "role_id_or_name must not be empty."}

    roles_data = await list_directory_roles(client)
    matched: dict[str, Any] | None = None
    lookup_lower = lookup.lower()
    for role in roles_data["roles"]:
        if (
            (role.get("id") or "").lower() == lookup_lower
            or (role.get("role_template_id") or "").lower() == lookup_lower
            or (role.get("display_name") or "").lower() == lookup_lower
        ):
            matched = role
            break

    if matched is None:
        return {
            "error": (
                f"No activated directory role matched {lookup!r}. "
                "Call list_directory_roles to see activated roles in this tenant."
            )
        }

    members_page = await client.get_paginated(
        f"/directoryRoles/{quote_segment(matched['id'])}/members",
        params={"$select": "id,displayName,userPrincipalName,mail,accountEnabled"},
        limit=200,
        required_permission="RoleManagement.Read.Directory or Directory.Read.All",
    )
    return {
        "role": matched,
        "member_count": members_page["count"],
        "has_more": members_page["has_more"],
        "members": [_summarize_principal(m) for m in members_page["items"]],
    }


async def list_privileged_admins(client: GraphClient) -> dict[str, Any]:
    """Audit key privileged Entra ID admin roles and return their active members."""
    roles_data = await list_directory_roles(client)
    target_roles = [
        role
        for role in roles_data["roles"]
        if role.get("display_name") in HIGH_PRIVILEGE_ROLE_NAMES
    ]

    assignments: list[dict[str, Any]] = []
    unique_admin_ids: set[str] = set()

    for role in target_roles:
        members_page = await client.get_paginated(
            f"/directoryRoles/{quote_segment(role['id'])}/members",
            params={"$select": "id,displayName,userPrincipalName,mail,accountEnabled"},
            limit=100,
            required_permission="RoleManagement.Read.Directory or Directory.Read.All",
        )
        members = [_summarize_principal(m) for m in members_page["items"]]
        if not members:
            continue
        for member in members:
            if member.get("id"):
                unique_admin_ids.add(member["id"])
        assignments.append(
            {
                "role_name": role["display_name"],
                "role_id": role["id"],
                "member_count": len(members),
                "members": members,
            }
        )

    return {
        "privileged_roles_with_members": len(assignments),
        "unique_privileged_principals": len(unique_admin_ids),
        "roles": assignments,
    }
