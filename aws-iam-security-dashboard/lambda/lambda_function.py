"""
AWS IAM Security Audit - Lambda function

Builds an audit of every IAM user in the account from the IAM credential
report and returns it as JSON for the dashboard.

Checks:
  - Console access without MFA
  - Active access keys older than STALE_DAYS
  - No sign-in or key activity for STALE_DAYS
  - AdministratorAccess attached directly to the user
  - Root account: MFA missing, or access keys present

Environment variables (all optional):
  STALE_DAYS      Days before a key or account counts as stale (default 90)
  API_KEY         Secret callers must send in the x-api-key header (required)
  ALLOWED_ORIGIN  Origin allowed by CORS, e.g. https://your-site.example (default *)
"""

import csv
import hmac
import io
import json
import logging
import os
import time
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

iam = boto3.client("iam")

STALE_DAYS = int(os.environ.get("STALE_DAYS", "90"))
ALLOWED_ORIGIN = os.environ.get("ALLOWED_ORIGIN", "*")
API_KEY = os.environ.get("API_KEY", "")
ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
ROOT_USER = "<root_account>"
SEVERITY_ORDER = {"high": 0, "medium": 1}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def parse_time(value):
    """Credential report timestamps are ISO 8601, or a placeholder string."""
    if not value or value in ("N/A", "no_information", "not_supported"):
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def days_since(moment, now):
    return None if moment is None else max((now - moment).days, 0)


def finding(code, severity, message):
    return {"code": code, "severity": severity, "message": message}


def fetch_credential_report(max_attempts=15):
    """Request a credential report and wait until it is ready."""
    for _ in range(max_attempts):
        state = iam.generate_credential_report()["State"]
        if state == "COMPLETE":
            content = iam.get_credential_report()["Content"].decode("utf-8")
            return list(csv.DictReader(io.StringIO(content)))
        time.sleep(1)
    raise RuntimeError("Credential report was not ready in time")


def has_admin_policy(username):
    """True if AdministratorAccess is attached directly to the user."""
    paginator = iam.get_paginator("list_attached_user_policies")
    for page in paginator.paginate(UserName=username):
        for policy in page["AttachedPolicies"]:
            if policy["PolicyArn"] == ADMIN_POLICY_ARN:
                return True
    return False


# ---------------------------------------------------------------------------
# Audit logic
# ---------------------------------------------------------------------------

def audit_user(row, now):
    username = row["user"]
    console_access = row["password_enabled"] == "true"
    mfa_enabled = row["mfa_active"] == "true"

    access_keys = []
    activity_days = []

    for number in ("1", "2"):
        if row[f"access_key_{number}_active"] != "true":
            continue
        age = days_since(parse_time(row[f"access_key_{number}_last_rotated"]), now)
        last_used = days_since(parse_time(row[f"access_key_{number}_last_used_date"]), now)
        access_keys.append({"slot": int(number), "age_days": age, "last_used_days": last_used})
        if last_used is not None:
            activity_days.append(last_used)

    password_used = days_since(parse_time(row["password_last_used"]), now)
    if password_used is not None:
        activity_days.append(password_used)

    last_activity_days = min(activity_days) if activity_days else None
    created_days = days_since(parse_time(row["user_creation_time"]), now)

    findings = []

    if console_access and not mfa_enabled:
        findings.append(finding(
            "NO_MFA", "high",
            "Can sign in to the console but has no MFA device.",
        ))

    for key in access_keys:
        if key["age_days"] is not None and key["age_days"] > STALE_DAYS:
            findings.append(finding(
                "OLD_ACCESS_KEY", "medium",
                f"Access key {key['slot']} is {key['age_days']} days old. Rotate it.",
            ))

    # A brand-new user with no activity yet is not inactive.
    never_used_but_old = last_activity_days is None and (created_days or 0) > STALE_DAYS
    if never_used_but_old or (last_activity_days is not None and last_activity_days > STALE_DAYS):
        findings.append(finding(
            "INACTIVE", "medium",
            f"No sign-in or key use in the last {STALE_DAYS} days.",
        ))

    try:
        if has_admin_policy(username):
            findings.append(finding(
                "ADMIN_POLICY", "high",
                "AdministratorAccess is attached directly to this user.",
            ))
    except ClientError:
        logger.warning("Could not read attached policies for %s", username)

    return {
        "username": username,
        "console_access": console_access,
        "mfa_enabled": mfa_enabled,
        "access_keys": access_keys,
        "last_activity_days": last_activity_days,
        "findings": findings,
    }


def audit_root(row):
    """Check the root account using the account summary and the report row."""
    findings = []
    summary = iam.get_account_summary()["SummaryMap"]

    if summary.get("AccountMFAEnabled", 0) != 1:
        findings.append(finding("ROOT_NO_MFA", "high", "The root account has no MFA device."))

    if row and (row["access_key_1_active"] == "true" or row["access_key_2_active"] == "true"):
        findings.append(finding(
            "ROOT_ACCESS_KEY", "high",
            "The root account has an active access key. Delete it.",
        ))

    return {"findings": findings}


def run_audit():
    now = datetime.now(timezone.utc)
    rows = fetch_credential_report()

    root_row = next((r for r in rows if r["user"] == ROOT_USER), None)
    users = [audit_user(r, now) for r in rows if r["user"] != ROOT_USER]

    # Worst users first.
    users.sort(key=lambda u: (
        min((SEVERITY_ORDER[f["severity"]] for f in u["findings"]), default=2),
        -len(u["findings"]),
        u["username"].lower(),
    ))

    def count(code):
        return sum(1 for u in users for f in u["findings"] if f["code"] == code)

    return {
        "generated_at": now.isoformat(),
        "stale_days": STALE_DAYS,
        "summary": {
            "users_audited": len(users),
            "users_with_findings": sum(1 for u in users if u["findings"]),
            "missing_mfa": count("NO_MFA"),
            "old_access_keys": count("OLD_ACCESS_KEY"),
            "inactive": count("INACTIVE"),
            "admin_policy": count("ADMIN_POLICY"),
        },
        "root": audit_root(root_row),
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
        # Log the details for CloudWatch; return a generic message to the client.
        logger.exception("Audit failed")
        return response(500, {"error": "The audit failed. Check the Lambda logs."})
