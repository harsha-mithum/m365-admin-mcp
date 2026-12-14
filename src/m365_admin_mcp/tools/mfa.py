"""MFA and authentication methods auditing tools for Entra ID."""

from __future__ import annotations

from typing import Any

from ..graph_client import GraphClient, quote_segment

METHOD_TYPE_LABELS = {
    "#microsoft.graph.microsoftAuthenticatorAuthenticationMethod": "microsoft_authenticator",
    "#microsoft.graph.phoneAuthenticationMethod": "phone",
    "#microsoft.graph.fido2AuthenticationMethod": "fido2_security_key",
    "#microsoft.graph.emailAuthenticationMethod": "email",
    "#microsoft.graph.softwareOathAuthenticationMethod": "software_oath_totp",
    "#microsoft.graph.windowsHelloForBusinessAuthenticationMethod": "windows_hello_for_business",
    "#microsoft.graph.passwordAuthenticationMethod": "password",
    "#microsoft.graph.temporaryAccessPassAuthenticationMethod": "temporary_access_pass",
    "#microsoft.graph.passwordlessMicrosoftAuthenticatorAuthenticationMethod": "passwordless_authenticator",
}


def _summarize_auth_method(raw: dict[str, Any]) -> dict[str, Any]:
    odata_type = str(raw.get("@odata.type", ""))
    method_type = METHOD_TYPE_LABELS.get(
        odata_type,
        odata_type.removeprefix("#microsoft.graph.") or "unknown",
    )
    summary: dict[str, Any] = {
        "id": raw.get("id"),
        "method_type": method_type,
    }
    for src, dst in (
        ("displayName", "display_name"),
        ("deviceTag", "device_tag"),
        ("phoneNumber", "phone_number"),
        ("phoneType", "phone_type"),
        ("emailAddress", "email_address"),
        ("model", "model"),
        ("createdDateTime", "created_at"),
    ):
        if raw.get(src) is not None:
            summary[dst] = raw[src]
    return summary


async def get_user_auth_methods(
    client: GraphClient,
    *,
    user_id_or_upn: str,
) -> dict[str, Any]:
    """List registered authentication and MFA methods for a specific user."""
    target = user_id_or_upn.strip()
    if not target:
        return {"error": "user_id_or_upn must not be empty."}

    page = await client.get_paginated(
        f"/users/{quote_segment(target)}/authentication/methods",
        limit=50,
        required_permission="UserAuthenticationMethod.Read.All",
    )
    methods = [_summarize_auth_method(m) for m in page["items"]]
    strong_methods = [m["method_type"] for m in methods if m["method_type"] != "password"]
    return {
        "user_id_or_upn": target,
        "method_count": len(methods),
        "has_non_password_method": len(strong_methods) > 0,
        "methods": methods,
    }


async def get_mfa_registration_report(
    client: GraphClient,
    *,
    mfa_registered: bool | None = None,
    is_admin: bool | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    """Fetch tenant MFA & SSPR registration status report from Entra ID."""
    filters: list[str] = []
    if mfa_registered is not None:
        filters.append(f"isMfaRegistered eq {'true' if mfa_registered else 'false'}")
    if is_admin is not None:
        filters.append(f"isAdmin eq {'true' if is_admin else 'false'}")

    params: dict[str, Any] = {}
    if filters:
        params["$filter"] = " and ".join(filters)

    page = await client.get_paginated(
        "/reports/authenticationMethods/userRegistrationDetails",
        params=params,
        limit=limit,
        required_permission="UserAuthenticationMethod.Read.All or Reports.Read.All",
    )

    records: list[dict[str, Any]] = []
    mfa_yes = 0
    mfa_no = 0
    admins_without_mfa = 0

    for item in page["items"]:
        registered = bool(item.get("isMfaRegistered"))
        admin = bool(item.get("isAdmin"))
        if registered:
            mfa_yes += 1
        else:
            mfa_no += 1
            if admin:
                admins_without_mfa += 1

        records.append(
            {
                "id": item.get("id"),
                "user_principal_name": item.get("userPrincipalName"),
                "display_name": item.get("userDisplayName"),
                "is_admin": admin,
                "is_mfa_registered": registered,
                "is_mfa_capable": bool(item.get("isMfaCapable")),
                "is_sspr_registered": bool(item.get("isSsprRegistered")),
                "default_mfa_method": item.get("defaultMfaMethod"),
                "methods_registered": item.get("methodsRegistered") or [],
            }
        )

    return {
        "count": len(records),
        "has_more": page["has_more"],
        "summary": {
            "mfa_registered": mfa_yes,
            "mfa_not_registered": mfa_no,
            "admins_without_mfa": admins_without_mfa,
        },
        "users": records,
    }
