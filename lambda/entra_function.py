"""
Microsoft Entra ID audit - Lambda function

Reads users, MFA registration, and admin role assignments from Microsoft Graph
and returns an audit in the same shape the dashboard uses for AWS.

Checks:
  - Enabled member users with no MFA method registered
  - Users holding a privileged directory role
  - Enabled users with no sign-in for STALE_DAYS (needs Entra ID P1)
  - Guest accounts
  - Tenant: more than 5 Global Administrators

Environment variables:
  SECRET_ID       Secrets Manager secret holding {"tenant_id", "client_id", "client_secret"}  (required)
  API_KEY         Secret callers must send in the x-api-key header (required)
  STALE_DAYS      Days without sign-in before a user counts as inactive (default 90)
  ALLOWED_ORIGIN  Origin allowed by CORS (default *)

Graph application permissions (read-only, admin consent required):
  User.Read.All, AuditLog.Read.All, UserAuthenticationMethod.Read.All,
  RoleManagement.Read.Directory
"""

import hmac
import json
import logging
import os
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

import boto3

logger = logging.getLogger()
logger.setLevel(logging.INFO)

SECRET_ID = os.environ.get("SECRET_ID", "")
STALE_DAYS = int(os.environ.get("STALE_DAYS", "90"))
ALLOWED_ORIGIN = os.environ.get("ALLOWED_ORIGIN", "*")
API_KEY = os.environ.get("API_KEY", "")

GRAPH = "https://graph.microsoft.com/v1.0"
MAX_FALLBACK_USERS = 200
MAX_GLOBAL_ADMINS = 5

# Authentication methods that do not count as a second factor.
NON_MFA_METHODS = {
    "#microsoft.graph.passwordAuthenticationMethod",
    "#microsoft.graph.emailAuthenticationMethod",
    "#microsoft.graph.temporaryAccessPassAuthenticationMethod",
}

PRIVILEGED_ROLES = {
    "Global Administrator",
    "Privileged Role Administrator",
    "Privileged Authentication Administrator",
    "Security Administrator",
    "User Administrator",
    "Authentication Administrator",
    "Conditional Access Administrator",
    "Application Administrator",
    "Cloud Application Administrator",
    "Exchange Administrator",
    "SharePoint Administrator",
    "Helpdesk Administrator",
}

SEVERITY_ORDER = {"high": 0, "medium": 1}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

class GraphError(Exception):
    def __init__(self, status):
        super().__init__(f"HTTP {status}")
        self.status = status


def http_json(url, headers=None, data=None):
    request = urllib.request.Request(url, data=data, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=20) as reply:
            return json.loads(reply.read())
    except urllib.error.HTTPError as err:
        # Log the status only. Never log headers, bodies, or tokens.
        logger.warning("Request failed with HTTP %s", err.code)
        raise GraphError(err.code) from err


def get_token():
    secret = boto3.client("secretsmanager").get_secret_value(SecretId=SECRET_ID)
    creds = json.loads(secret["SecretString"])
    body = urllib.parse.urlencode({
        "client_id": creds["client_id"],
        "client_secret": creds["client_secret"],
        "scope": "https://graph.microsoft.com/.default",
        "grant_type": "client_credentials",
    }).encode()
    url = f"https://login.microsoftonline.com/{creds['tenant_id']}/oauth2/v2.0/token"
    reply = http_json(url, {"Content-Type": "application/x-www-form-urlencoded"}, body)
    return reply["access_token"]


def graph_get(url, token):
    """GET a Graph collection and follow paging links."""
    items = []
    while url:
        page = http_json(url, {"Authorization": f"Bearer {token}"})
        items.extend(page.get("value", []))
        url = page.get("@odata.nextLink")
    return items


def parse_time(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None


def days_since(moment, now):
    return None if moment is None else max((now - moment).days, 0)


def finding(code, severity, message):
    return {"code": code, "severity": severity, "message": message}


# ---------------------------------------------------------------------------
# Data collection
# ---------------------------------------------------------------------------

def fetch_users(token):
    """Returns (users, sign_in_available). Sign-in data needs an Entra ID P1 license."""
    fields = "id,displayName,userPrincipalName,userType,accountEnabled,createdDateTime"
    try:
        users = graph_get(f"{GRAPH}/users?$top=500&$select={fields},signInActivity", token)
        return users, True
    except GraphError as err:
        if err.status != 403:
            raise
    return graph_get(f"{GRAPH}/users?$top=500&$select={fields}", token), False


def fetch_mfa_registration(token, users):
    """Returns ({user_id: has_mfa}, source). Uses the registration report when the
    tenant allows it, otherwise checks each user's methods (capped)."""
    try:
        rows = graph_get(f"{GRAPH}/reports/authenticationMethods/userRegistrationDetails?$top=500", token)
        return {row["id"]: row["isMfaRegistered"] for row in rows}, "report"
    except GraphError as err:
        if err.status != 403:
            raise

    registered = {}
    for user in users[:MAX_FALLBACK_USERS]:
        methods = graph_get(f"{GRAPH}/users/{user['id']}/authentication/methods", token)
        registered[user["id"]] = any(m["@odata.type"] not in NON_MFA_METHODS for m in methods)
    return registered, "per-user"


def fetch_privileged_roles(token):
    """Returns {user_id: [role names]} for users in active privileged roles."""
    admins = {}
    for role in graph_get(f"{GRAPH}/directoryRoles", token):
        if role["displayName"] not in PRIVILEGED_ROLES:
            continue
        for member in graph_get(f"{GRAPH}/directoryRoles/{role['id']}/members", token):
            if member.get("@odata.type") == "#microsoft.graph.user":
                admins.setdefault(member["id"], []).append(role["displayName"])
    return admins


# ---------------------------------------------------------------------------
# Audit logic
# ---------------------------------------------------------------------------

def audit_user(user, mfa, admin_roles, sign_in_available, now):
    enabled = user.get("accountEnabled", True)
    is_guest = user.get("userType") == "Guest"
    roles = sorted(admin_roles.get(user["id"], []))

    activity = user.get("signInActivity") or {}
    last_sign_in = parse_time(
        activity.get("lastSuccessfulSignInDateTime") or activity.get("lastSignInDateTime")
    )
    last_days = days_since(last_sign_in, now)
    created_days = days_since(parse_time(user.get("createdDateTime")), now)

    # Guests register MFA in their home tenant, so it is not checked here.
    mfa_registered = None if is_guest else mfa.get(user["id"])

    findings = []
    if enabled:
        if mfa_registered is False:
            findings.append(finding("NO_MFA", "high", "Has no MFA method registered."))
        if roles:
            findings.append(finding("ADMIN_ROLE", "medium", f"Holds privileged role: {', '.join(roles)}."))
        if is_guest:
            findings.append(finding("GUEST", "medium", "Guest account from outside the organization. Confirm it is still needed."))
        if sign_in_available:
            never_used_but_old = last_days is None and (created_days or 0) > STALE_DAYS
            if never_used_but_old or (last_days is not None and last_days > STALE_DAYS):
                findings.append(finding("INACTIVE", "medium", f"No sign-in in the last {STALE_DAYS} days."))

    return {
        "username": user["userPrincipalName"],
        "display_name": user.get("displayName") or "",
        "user_type": "Guest" if is_guest else "Member",
        "enabled": enabled,
        "mfa_registered": mfa_registered,
        "roles": roles,
        "last_activity_days": last_days,
        "findings": findings,
    }


def run_audit():
    now = datetime.now(timezone.utc)
    token = get_token()

    raw_users, sign_in_available = fetch_users(token)
    mfa, mfa_source = fetch_mfa_registration(token, raw_users)
    admin_roles = fetch_privileged_roles(token)

    users = [audit_user(u, mfa, admin_roles, sign_in_available, now) for u in raw_users]
    users.sort(key=lambda u: (
        min((SEVERITY_ORDER[f["severity"]] for f in u["findings"]), default=2),
        -len(u["findings"]),
        u["username"].lower(),
    ))

    def count(code):
        return sum(1 for u in users for f in u["findings"] if f["code"] == code)

    tenant_findings = []
    global_admins = sum(1 for u in users if u["enabled"] and "Global Administrator" in u["roles"])
    if global_admins > MAX_GLOBAL_ADMINS:
        tenant_findings.append(finding(
            "TOO_MANY_GLOBAL_ADMINS", "medium",
            f"{global_admins} Global Administrators. Microsoft recommends fewer than {MAX_GLOBAL_ADMINS}.",
        ))

    notes = []
    if not sign_in_available:
        notes.append("Sign-in data needs an Entra ID P1 license, so inactive users were not checked.")
    if mfa_source == "per-user" and len(raw_users) > MAX_FALLBACK_USERS:
        notes.append(f"MFA was checked for the first {MAX_FALLBACK_USERS} users only.")

    return {
        "generated_at": now.isoformat(),
        "stale_days": STALE_DAYS,
        "sign_in_available": sign_in_available,
        "summary": {
            "users_audited": len(users),
            "users_with_findings": sum(1 for u in users if u["findings"]),
            "missing_mfa": count("NO_MFA"),
            "inactive": count("INACTIVE"),
            "guests": count("GUEST"),
            "admin_roles": count("ADMIN_ROLE"),
        },
        "tenant": {"findings": tenant_findings},
        "notes": notes,
        "users": users,
    }


# ---------------------------------------------------------------------------
# Lambda entry point
# ---------------------------------------------------------------------------

def response(status, body):
    return {
        "statusCode": status,
        "headers": {
            "Content-Type": "application/json",
            "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
            "Access-Control-Allow-Headers": "Content-Type,x-api-key",
            "Access-Control-Allow-Methods": "GET,OPTIONS",
        },
        "body": json.dumps(body),
    }


def authorized(event):
    """HTTP APIs have no built-in API keys, so the function checks the x-api-key header itself."""
    headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
    supplied = headers.get("x-api-key", "")
    # Fail closed: if API_KEY is not configured, nothing is allowed.
    return bool(API_KEY) and hmac.compare_digest(supplied.encode(), API_KEY.encode())


def lambda_handler(event, context):
    if not authorized(event):
        return response(403, {"error": "Forbidden"})
    try:
        return response(200, run_audit())
    except Exception:
        logger.exception("Entra audit failed")
        return response(500, {"error": "The audit failed. Check the Lambda logs."})
