"""Users and tenant connectivity tools for Entra ID."""

from __future__ import annotations

from typing import Any

from ..graph_client import GraphAPIError, GraphClient, odata_escape, quote_segment

USER_SUMMARY_FIELDS = (
    "id,displayName,userPrincipalName,mail,jobTitle,department,"
    "accountEnabled,userType,createdDateTime"
)

USER_DETAIL_FIELDS = (
    "id,displayName,givenName,surname,userPrincipalName,mail,otherMails,"
    "jobTitle,department,companyName,officeLocation,usageLocation,"
    "accountEnabled,userType,createdDateTime,lastPasswordChangeDateTime,"
    "assignedLicenses,onPremisesSyncEnabled"
)


def _summarize_user(raw: dict[str, Any]) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "id": raw.get("id"),
        "display_name": raw.get("displayName"),
        "user_principal_name": raw.get("userPrincipalName"),
        "mail": raw.get("mail"),
        "job_title": raw.get("jobTitle"),
        "department": raw.get("department"),
        "account_enabled": raw.get("accountEnabled"),
        "user_type": raw.get("userType"),
        "created_at": raw.get("createdDateTime"),
    }
    if "signInActivity" in raw and isinstance(raw["signInActivity"], dict):
        activity = raw["signInActivity"]
        summary["sign_in_activity"] = {
            "last_sign_in": activity.get("lastSignInDateTime"),
            "last_non_interactive_sign_in": activity.get("lastNonInteractiveSignInDateTime"),
        }
    return summary


async def check_connection(client: GraphClient) -> dict[str, Any]:
    """Verify Entra ID token acquisition and basic Microsoft Graph connectivity."""
    await client.get_access_token()
    result: dict[str, Any] = {
        "connected": True,
        "tenant_id": client.config.tenant_id,
    }

    try:
        org_data = await client.get(
            "/organization",
            params={"$select": "id,displayName,verifiedDomains"},
            required_permission="Organization.Read.All",
        )
        orgs = org_data.get("value") or []
        if orgs:
            org = orgs[0]
            default_domain = next(
                (
                    d.get("name")
                    for d in (org.get("verifiedDomains") or [])
                    if d.get("isDefault")
                ),
                None,
            )
            result["organization"] = {
                "id": org.get("id"),
                "display_name": org.get("displayName"),
                "default_domain": default_domain,
            }
    except GraphAPIError as exc:
        result["organization_note"] = (
            f"Token valid, but /organization check skipped ({exc.status_code}): "
            "grant Organization.Read.All to include tenant name."
        )

    users_probe = await client.get(
        "/users",
        params={"$top": 1, "$select": "id"},
        required_permission="User.Read.All",
    )
    result["users_api_accessible"] = True
    result["sample_users_returned"] = len(users_probe.get("value") or [])
    return result


async def list_users(
    client: GraphClient,
    *,
    limit: int = 25,
    account_enabled: bool | None = None,
    department: str | None = None,
    user_type: str | None = None,
    include_sign_in_activity: bool = False,
) -> dict[str, Any]:
    """List Entra ID users with optional filters for status, department, and user type."""
    select = USER_SUMMARY_FIELDS
    required_permission = "User.Read.All"
    if include_sign_in_activity:
        select = f"{USER_SUMMARY_FIELDS},signInActivity"
        required_permission = "User.Read.All and AuditLog.Read.All"

    filters: list[str] = []
    if account_enabled is not None:
        filters.append(f"accountEnabled eq {'true' if account_enabled else 'false'}")
    if department and department.strip():
        filters.append(f"department eq '{odata_escape(department.strip())}'")
    if user_type and user_type.strip():
        normalized = user_type.strip().capitalize()
        if normalized not in ("Member", "Guest"):
            return {"error": "user_type must be 'Member' or 'Guest'."}
        filters.append(f"userType eq '{normalized}'")

    params: dict[str, Any] = {"$select": select}
    eventual = False
    if filters:
        params["$filter"] = " and ".join(filters)
        params["$count"] = "true"
        eventual = True

    page = await client.get_paginated(
        "/users",
        params=params,
        limit=limit,
        eventual_consistency=eventual,
        required_permission=required_permission,
    )
    return {
        "count": page["count"],
        "has_more": page["has_more"],
        **({"total_count": page["total_count"]} if "total_count" in page else {}),
        "users": [_summarize_user(u) for u in page["items"]],
    }


async def search_users(
    client: GraphClient,
    *,
    query: str,
    limit: int = 25,
) -> dict[str, Any]:
    """Search Entra ID users by prefix match on display name, UPN, or email."""
    cleaned = query.strip()
    if not cleaned:
        return {"error": "query must not be empty."}

    escaped = odata_escape(cleaned)
    odata_filter = (
        f"startswith(displayName,'{escaped}') or "
        f"startswith(userPrincipalName,'{escaped}') or "
        f"startswith(mail,'{escaped}')"
    )
    page = await client.get_paginated(
        "/users",
        params={
            "$select": USER_SUMMARY_FIELDS,
            "$filter": odata_filter,
            "$count": "true",
        },
        limit=limit,
        eventual_consistency=True,
        required_permission="User.Read.All",
    )
    return {
        "query": cleaned,
        "count": page["count"],
        "has_more": page["has_more"],
        **({"total_count": page["total_count"]} if "total_count" in page else {}),
        "users": [_summarize_user(u) for u in page["items"]],
    }


async def get_user_details(
    client: GraphClient,
    *,
    user_id_or_upn: str,
) -> dict[str, Any]:
    """Fetch a user's full profile, manager, direct groups, and directory roles."""
    target = user_id_or_upn.strip()
    if not target:
        return {"error": "user_id_or_upn must not be empty."}

    seg = quote_segment(target)
    user = await client.get(
        f"/users/{seg}",
        params={"$select": USER_DETAIL_FIELDS},
        required_permission="User.Read.All",
    )

    warnings: list[str] = []

    manager: dict[str, Any] | None = None
    try:
        mgr = await client.get(
            f"/users/{seg}/manager",
            params={"$select": "id,displayName,userPrincipalName,jobTitle"},
            required_permission="User.Read.All",
        )
        if mgr:
            manager = {
                "id": mgr.get("id"),
                "display_name": mgr.get("displayName"),
                "user_principal_name": mgr.get("userPrincipalName"),
                "job_title": mgr.get("jobTitle"),
            }
    except GraphAPIError as exc:
        if exc.status_code != 404:
            warnings.append(f"Could not fetch manager: {exc}")

    groups: list[dict[str, Any]] = []
    directory_roles: list[dict[str, Any]] = []
    try:
        memberships = await client.get_paginated(
            f"/users/{seg}/memberOf",
            params={"$select": "id,displayName,description"},
            limit=100,
            required_permission="Directory.Read.All",
        )
        for obj in memberships["items"]:
            odata_type = str(obj.get("@odata.type", ""))
            entry = {
                "id": obj.get("id"),
                "display_name": obj.get("displayName"),
            }
            if odata_type.endswith(".directoryRole"):
                directory_roles.append(entry)
            else:
                groups.append(entry)
    except GraphAPIError as exc:
        warnings.append(f"Could not fetch memberships: {exc}")

    result: dict[str, Any] = {
        "user": {
            "id": user.get("id"),
            "display_name": user.get("displayName"),
            "given_name": user.get("givenName"),
            "surname": user.get("surname"),
            "user_principal_name": user.get("userPrincipalName"),
            "mail": user.get("mail"),
            "other_mails": user.get("otherMails") or [],
            "job_title": user.get("jobTitle"),
            "department": user.get("department"),
            "company_name": user.get("companyName"),
            "office_location": user.get("officeLocation"),
            "usage_location": user.get("usageLocation"),
            "account_enabled": user.get("accountEnabled"),
            "user_type": user.get("userType"),
            "on_premises_sync_enabled": user.get("onPremisesSyncEnabled"),
            "created_at": user.get("createdDateTime"),
            "last_password_change": user.get("lastPasswordChangeDateTime"),
            "assigned_license_sku_ids": [
                lic.get("skuId")
                for lic in (user.get("assignedLicenses") or [])
                if lic.get("skuId")
            ],
        },
        "manager": manager,
        "directory_roles": directory_roles,
        "groups": groups,
    }
    if warnings:
        result["warnings"] = warnings
    return result
