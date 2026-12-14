"""Entra ID sign-in and directory audit log tools."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from ..graph_client import GraphClient, odata_escape


def _utc_cutoff_iso(hours: int) -> str:
    clamped = max(1, min(hours, 720))
    cutoff = datetime.now(timezone.utc) - timedelta(hours=clamped)
    return cutoff.strftime("%Y-%m-%dT%H:%M:%SZ")


def _summarize_sign_in(raw: dict[str, Any]) -> dict[str, Any]:
    status = raw.get("status") or {}
    location = raw.get("location") or {}
    device = raw.get("deviceDetail") or {}
    error_code = status.get("errorCode")
    return {
        "id": raw.get("id"),
        "created_at": raw.get("createdDateTime"),
        "user_principal_name": raw.get("userPrincipalName"),
        "user_display_name": raw.get("userDisplayName"),
        "app_display_name": raw.get("appDisplayName"),
        "ip_address": raw.get("ipAddress"),
        "location": {
            "city": location.get("city"),
            "state": location.get("state"),
            "country": location.get("countryOrRegion"),
        },
        "client_app": raw.get("clientAppUsed"),
        "device_os": device.get("operatingSystem"),
        "conditional_access_status": raw.get("conditionalAccessStatus"),
        "risk_state": raw.get("riskState"),
        "risk_level_during_signin": raw.get("riskLevelDuringSignIn"),
        "status": "success" if error_code == 0 else "failure",
        "error_code": error_code,
        "failure_reason": status.get("failureReason"),
    }


def _summarize_audit_event(raw: dict[str, Any]) -> dict[str, Any]:
    initiated = raw.get("initiatedBy") or {}
    actor_user = initiated.get("user") or {}
    actor_app = initiated.get("app") or {}
    if actor_user:
        actor = {
            "type": "user",
            "id": actor_user.get("id"),
            "display_name": actor_user.get("displayName"),
            "user_principal_name": actor_user.get("userPrincipalName"),
        }
    elif actor_app:
        actor = {
            "type": "app",
            "id": actor_app.get("appId") or actor_app.get("servicePrincipalId"),
            "display_name": actor_app.get("displayName"),
        }
    else:
        actor = None

    targets = [
        {
            "type": t.get("type"),
            "id": t.get("id"),
            "display_name": t.get("displayName"),
            "user_principal_name": t.get("userPrincipalName"),
        }
        for t in (raw.get("targetResources") or [])
    ]

    return {
        "id": raw.get("id"),
        "activity_at": raw.get("activityDateTime"),
        "category": raw.get("category"),
        "activity": raw.get("activityDisplayName"),
        "result": raw.get("result"),
        "result_reason": raw.get("resultReason"),
        "initiated_by": actor,
        "targets": targets,
    }


async def get_sign_in_logs(
    client: GraphClient,
    *,
    user_principal_name: str | None = None,
    status: str | None = None,
    hours: int = 24,
    limit: int = 25,
) -> dict[str, Any]:
    """Query recent Entra ID sign-in logs (requires AuditLog.Read.All & Entra ID P1/P2)."""
    since = _utc_cutoff_iso(hours)
    filters = [f"createdDateTime ge {since}"]

    if user_principal_name and user_principal_name.strip():
        escaped_upn = odata_escape(user_principal_name.strip())
        filters.append(f"userPrincipalName eq '{escaped_upn}'")

    if status and status.strip():
        normalized = status.strip().lower()
        if normalized == "success":
            filters.append("status/errorCode eq 0")
        elif normalized == "failure":
            filters.append("status/errorCode ne 0")
        else:
            return {"error": "status must be 'success', 'failure', or omitted."}

    page = await client.get_paginated(
        "/auditLogs/signIns",
        params={
            "$filter": " and ".join(filters),
            "$orderby": "createdDateTime desc",
        },
        limit=limit,
        required_permission="AuditLog.Read.All (and Entra ID P1/P2 license)",
    )
    events = [_summarize_sign_in(item) for item in page["items"]]
    failures = sum(1 for e in events if e["status"] == "failure")
    return {
        "since_utc": since,
        "count": len(events),
        "failure_count": failures,
        "has_more": page["has_more"],
        "sign_ins": events,
    }


async def get_directory_audit_logs(
    client: GraphClient,
    *,
    category: str | None = None,
    activity: str | None = None,
    initiated_by_upn: str | None = None,
    hours: int = 24,
    limit: int = 25,
) -> dict[str, Any]:
    """Query recent Entra ID directory audit logs (role changes, user updates, password resets)."""
    since = _utc_cutoff_iso(hours)
    filters = [f"activityDateTime ge {since}"]

    if category and category.strip():
        filters.append(f"category eq '{odata_escape(category.strip())}'")
    if activity and activity.strip():
        filters.append(f"activityDisplayName eq '{odata_escape(activity.strip())}'")
    if initiated_by_upn and initiated_by_upn.strip():
        escaped_upn = odata_escape(initiated_by_upn.strip())
        filters.append(f"initiatedBy/user/userPrincipalName eq '{escaped_upn}'")

    page = await client.get_paginated(
        "/auditLogs/directoryAudits",
        params={
            "$filter": " and ".join(filters),
            "$orderby": "activityDateTime desc",
        },
        limit=limit,
        required_permission="AuditLog.Read.All",
    )
    events = [_summarize_audit_event(item) for item in page["items"]]
    return {
        "since_utc": since,
        "count": len(events),
        "has_more": page["has_more"],
        "audit_events": events,
    }
