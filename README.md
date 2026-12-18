# AWS IAM Security Audit Dashboard

A serverless tool that audits identities in AWS IAM and Microsoft Entra ID and shows the results in one web dashboard: who is missing MFA, whose access keys are old, which accounts are unused, and who has admin rights.

![Dashboard showing sample audit data](docs/dashboard-sample.png)

*The screenshot uses the built-in sample data. Open `dashboard/index.html` locally and click **Load sample data** to try it without an AWS account.*

## Why I built this

Missing MFA, long-lived access keys, and forgotten accounts are some of the most common and most preventable IAM problems. I wanted a quick way to see them without clicking through the IAM console, and I wanted to build a complete serverless application on AWS from scratch.

## What it checks

| Check | Severity | What it means |
|---|---|---|
| Console access without MFA | High | The user can sign in to the console with only a password. |
| Admin access | High | `AdministratorAccess` is attached directly to the user. |
| Old access key | Medium | An active access key has not been rotated in more than 90 days. |
| Inactive user | Medium | No sign-in or key use in more than 90 days. |
| Root account | High | Root has no MFA device, or has an active access key. |

### Entra ID checks

| Check | Severity | What it means |
|---|---|---|
| No MFA registered | High | An enabled member user has no second factor registered. |
| Privileged role | Medium | The user holds an active admin role such as Global Administrator. |
| Inactive user | Medium | No sign-in in more than 90 days (needs Entra ID P1). |
| Guest account | Medium | An external account that should be reviewed. |
| Too many Global Administrators | Medium | More than five Global Administrators in the tenant. |

The 90-day threshold is configurable with the `STALE_DAYS` environment variable. Users who only use access keys (no console password) are not flagged for missing MFA, since MFA does not apply to them.

## Architecture

```
S3 static site  -->  API Gateway  -->  Lambda (Python)  -->  IAM
  (dashboard)        (API key +         (credential report
                      throttling)        + policy checks)

                 -->  API Gateway  -->  Lambda (Python)  -->  Microsoft Graph
                      (/entra)           (Entra ID audit)       (Entra ID)
```

Each source is its own Lambda function behind its own route (`/audit` and `/entra`), and the dashboard shows them as tabs. The Entra function reads its Graph credentials from AWS Secrets Manager.

1. The browser loads the dashboard from S3.
2. The dashboard calls the API with an API key that you paste into the page.
3. API Gateway invokes the Lambda function, which checks the key.
4. Lambda builds the audit from the IAM credential report and returns JSON.

## Repo layout

```
.
├── lambda/
│   ├── lambda_function.py   # AWS IAM audit
│   └── entra_function.py    # Entra ID audit (Microsoft Graph)
├── dashboard/
│   └── index.html           # single-file dashboard (HTML, CSS, JS)
└── docs/
    └── dashboard-sample.png
```

## Setup

### 1. Lambda function

1. Create a Python 3.12 (or newer) Lambda function and paste in `lambda/lambda_function.py`.
2. Increase the timeout to **30 seconds**. Generating the credential report can take several seconds, and the default of 3 seconds is too short.
3. Attach this policy to the function's execution role, along with the basic Lambda logging permissions:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "iam:GenerateCredentialReport",
        "iam:GetCredentialReport",
        "iam:GetAccountSummary",
        "iam:ListAttachedUserPolicies"
      ],
      "Resource": "*"
    }
  ]
}
```

All of these are read-only, and the function cannot change anything in your account.

4. Optional environment variables:
   - `STALE_DAYS`: days before a key or user counts as stale (default `90`)
   - `ALLOWED_ORIGIN`: the dashboard's origin, for example `http://your-bucket.s3-website.us-east-2.amazonaws.com` (default `*`)

### 2. API Gateway (HTTP API)

HTTP APIs do not support API keys or usage plans, so the Lambda function checks the key itself.

1. Create an **HTTP API** with a `GET /audit` route that uses the Lambda function as its integration.
2. Set the Lambda environment variable `API_KEY` to a long random value, for example the output of `openssl rand -hex 24`. The function returns 403 for any request whose `x-api-key` header does not match, and it rejects everything if `API_KEY` is not set.
3. Configure **CORS** on the API: allowed origin is the dashboard's address, allowed headers are `content-type` and `x-api-key`, allowed methods are `GET` and `OPTIONS`.
4. Set **throttling** on the stage (for example 5 requests per second, burst 10).
5. Make sure the stage is deployed.

### 3. Dashboard

1. In `dashboard/index.html`, set `API_URL` to your invoke URL, including the `/audit` path.
2. Upload `index.html` to an S3 bucket with static website hosting enabled.
3. Open the site, paste your API key, and click **Run audit**.

### 4. Entra ID audit (optional)

1. Use an existing Entra ID tenant, or a free test tenant such as a Microsoft 365 Developer Program sandbox.
2. In the Entra admin center, go to **App registrations** and create a single-tenant app.
3. Under **API permissions**, add these Microsoft Graph **application** permissions, then grant admin consent: `User.Read.All`, `AuditLog.Read.All`, `UserAuthenticationMethod.Read.All`, `RoleManagement.Read.Directory`. All are read-only.
4. Under **Certificates & secrets**, create a client secret and copy its value.
5. In AWS Secrets Manager, store the credentials as a secret (for example `entra-audit-credentials`):

```json
{ "tenant_id": "...", "client_id": "...", "client_secret": "..." }
```

6. Create a second Python 3.12 Lambda function from `lambda/entra_function.py` with a **60 second** timeout. Set the environment variables `SECRET_ID` (the secret's name) and `API_KEY` (the same value as the other function), and give the execution role `secretsmanager:GetSecretValue` on that one secret.
7. In API Gateway, add a `GET /entra` route for this function with the same CORS and throttling settings as `/audit`.
8. In `dashboard/index.html`, set `API_URLS.entra`.

The function works without a P1 license, with reduced coverage: it checks MFA one user at a time (first 200 users) and skips the inactive-user check, and the dashboard says so.

## API response

`GET /audit` returns the following. `GET /entra` returns the same overall shape (`summary`, `tenant`, `notes`, and a `users` list).

```json
{
  "generated_at": "2026-12-18T00:51:20+00:00",
  "stale_days": 90,
  "summary": {
    "users_audited": 3,
    "users_with_findings": 2,
    "missing_mfa": 1,
    "old_access_keys": 1,
    "inactive": 0,
    "admin_policy": 1
  },
  "root": { "findings": [] },
  "users": [
    {
      "username": "audit-admin",
      "console_access": true,
      "mfa_enabled": false,
      "access_keys": [],
      "last_activity_days": 1,
      "findings": [
        { "code": "NO_MFA", "severity": "high", "message": "Can sign in to the console but has no MFA device." }
      ]
    }
  ]
}
```

## Security notes

This tool exposes information about who has access to an AWS account, so it is built to limit that exposure:

- **The API needs a key.** The Lambda checks it (constant-time comparison) and returns 403 otherwise. The key is not stored in the repo or the page. You paste it into the dashboard each time, and it stays in memory only.
- **Throttling** on the API stage limits abuse.
- **Least privilege.** The Lambda role is read-only and limited to four IAM actions.
- **Restricted CORS.** Set `ALLOWED_ORIGIN` to the dashboard's origin instead of `*`.
- **Generic errors.** Failures are logged to CloudWatch, and the client only sees a generic message.
- **No HTML injection.** The dashboard builds the page with DOM methods and `textContent`, never by inserting API data as HTML.

## Limitations

- The IAM credential report refreshes at most once every four hours, so results can lag slightly.
- Admin rights are checked only for policies attached directly to a user, not through groups or inline policies.
- It audits a single AWS account and a single Entra ID tenant.
- MFA status for Entra ID shows registration, not whether Conditional Access or security defaults require it.
- Entra role checks cover active assignments only, not eligible assignments in Privileged Identity Management.
- An API key is a basic control. For a team deployment I would use Cognito or IAM authentication instead.

## Roadmap

- [ ] Check group-based and inline admin permissions
- [x] Add an identity provider source (Entra ID)
- [ ] Add Okta as a third source
- [ ] Deploy with CloudFormation or Terraform
- [ ] Scheduled audits with SNS alerts
- [ ] Multi-account support through AWS Organizations

## What I learned

- Writing least-privilege IAM policies and execution roles
- Using the IAM credential report instead of many per-user API calls
- Building and testing Lambda functions with boto3
- Securing an API Gateway endpoint with API keys, throttling, and CORS
- Calling the Microsoft Graph API with the client credentials flow
- Keeping secrets out of code with AWS Secrets Manager
- Hosting a static site on S3
- Handling errors without leaking details to the client
