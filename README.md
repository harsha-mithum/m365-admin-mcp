# Microsoft 365 IT Admin MCP Server (`m365-admin-mcp`)

A **read-only** Model Context Protocol (MCP) server built with Python and the official `mcp` v2 (`MCPServer`) SDK for **Microsoft Entra ID & Users** administration.

It uses **local `stdio` transport** and **Microsoft Entra ID app-only (`client_credentials`) authentication** (`MS_TENANT_ID`, `MS_CLIENT_ID`, `MS_CLIENT_SECRET`), with in-memory token caching, automatic `429`/`503`/`401` retry handling, and OData escaping.

---

## Included Read-Only Tools (11)

| Category | Tool | Purpose | Required Graph Application Permission |
|---|---|---|---|
| Connectivity | `check_connection` | Verify Entra ID token & Graph API access | `User.Read.All` (optional: `Organization.Read.All`) |
| Users | `list_users` | List users with filters (`account_enabled`, `department`, `user_type`, optional `signInActivity`) | `User.Read.All` (+ `AuditLog.Read.All` if `include_sign_in_activity=true`) |
| Users | `search_users` | Prefix search across `displayName`, `userPrincipalName`, and `mail` | `User.Read.All` |
| Users | `get_user_details` | Full user profile, manager, assigned license SKU IDs, direct groups & roles | `User.Read.All`, `Directory.Read.All` |
| Roles | `list_directory_roles` | List all activated Entra ID directory roles | `RoleManagement.Read.Directory` or `Directory.Read.All` |
| Roles | `get_role_members` | List members of a role by ID, template ID, or display name | `RoleManagement.Read.Directory` or `Directory.Read.All` |
| Roles | `list_privileged_admins` | Audit high-privilege admin roles (Global Admin, Security Admin, etc.) | `RoleManagement.Read.Directory` or `Directory.Read.All` |
| MFA | `get_user_auth_methods` | List registered MFA/auth methods for a user | `UserAuthenticationMethod.Read.All` |
| MFA | `get_mfa_registration_report` | Tenant-wide MFA & SSPR registration status (filterable by `is_admin`, `mfa_registered`) | `UserAuthenticationMethod.Read.All` or `Reports.Read.All` |
| Logs | `get_sign_in_logs` | Query sign-in logs by user, status (`success`/`failure`), and lookback hours | `AuditLog.Read.All` (+ Entra ID P1/P2) |
| Logs | `get_directory_audit_logs` | Query directory audit logs (role changes, user updates, password resets) | `AuditLog.Read.All` |

### Built-in Prompts (3)
- `audit_privileged_access` — Guided audit of Global/privileged admins, admin MFA gaps, and 7-day role changes.
- `investigate_user_signins` — Guided investigation of a user's profile, MFA methods, and recent sign-in activity.
- `check_mfa_gaps` — Tenant-wide assessment of users and admins missing MFA registration.

---

## Entra ID App Registration Setup

In **Microsoft Entra admin center → App registrations → Your App → API permissions → Add a permission → Microsoft Graph → Application permissions**:

Add the permissions you need (all read-only):
- `User.Read.All` *(minimum required for user tools)*
- `Directory.Read.All` *(user memberships, directory roles)*
- `Organization.Read.All` *(tenant name & default domain in `check_connection`)*
- `UserAuthenticationMethod.Read.All` *(MFA methods & registration report)*
- `AuditLog.Read.All` *(sign-in logs, directory audit logs, `signInActivity`)*

Then click **Grant admin consent for \<Your Tenant\>** so every permission has a green checkmark.

---

## Local Setup

```powershell
cd e:\GitHub\m365-admin-mcp
python -m venv .venv
.\.venv\Scripts\pip.exe install -e ".[dev]"
```

Configure credentials either via your MCP client's `env` block (recommended) or by copying `.env.example` to `.env`:

```powershell
Copy-Item .env.example .env
# Edit .env with MS_TENANT_ID, MS_CLIENT_ID, and MS_CLIENT_SECRET (the secret Value, not ID)
```

Run tests:

```powershell
.\.venv\Scripts\pytest.exe
```

---

## MCP Client Configuration (`stdio`)

Add this entry to your MCP client configuration (Antigravity `mcp_config.json`, Claude Desktop `claude_desktop_config.json`, Cursor, or VS Code MCP settings):

```json
{
  "mcpServers": {
    "m365-admin": {
      "command": "E:\\GitHub\\m365-admin-mcp\\.venv\\Scripts\\m365-admin-mcp.exe",
      "env": {
        "MS_TENANT_ID": "your-directory-tenant-id",
        "MS_CLIENT_ID": "your-application-client-id",
        "MS_CLIENT_SECRET": "your-client-secret-value"
      }
    }
  }
}
```

*(Alternatively, set `"command": "E:\\GitHub\\m365-admin-mcp\\.venv\\Scripts\\python.exe"` and `"args": ["-m", "m365_admin_mcp.server"]`.)*

---

## Security Notes
- **Read-only by design:** Every MCP tool only performs HTTP `GET` calls against Microsoft Graph and sets `readOnlyHint=True, destructiveHint=False`.
- **No secret leakage:** `MS_CLIENT_SECRET` is excluded from `repr()` and never logged. All server logs write strictly to `stderr` to keep `stdio` JSON-RPC clean.
- **Never commit `.env`:** `.gitignore` ignores `.env` and `.env.*` (keeping only `.env.example`).
