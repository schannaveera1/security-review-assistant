# TeamLedger — Engineering Requirements

## Overview
TeamLedger is a Flask web service backed by SQLite. Employees submit expenses with receipts,
managers approve them, finance staff run reports and exports, and an AI assistant summarises
receipts for managers. A payment provider calls a webhook when a reimbursement is paid.

## Components
- **Web API** (Flask blueprints): auth, expenses, receipts, reports, integrations, assistant, admin.
- **Database** (SQLite): users, teams, expenses, mileage claims, password reset tokens.
- **Receipt storage**: files on local disk under `UPLOAD_DIR`, outside the web root.
- **LLM service**: an internal chat-completions API reached over HTTPS with an API key.
- **Payment provider**: sends signed webhooks (HMAC-SHA256 in `X-Signature`).

## Authentication
- Users log in with email and password.
- Passwords MUST be hashed with bcrypt (cost 12 or higher).
- Login errors MUST NOT reveal whether an email is registered.
- After 5 failed logins in 15 minutes the account is locked for 15 minutes.
- Password reset tokens MUST be at least 32 random bytes from a cryptographically secure
  generator, expire after 30 minutes, work only once, and be delivered only by email.

## Sessions
- Signed session cookies. The signing key MUST come from the secret manager; the service MUST
  refuse to start without it.
- Cookies are `Secure`, `HttpOnly` and `SameSite=Lax`.

## Authorization
- Roles: `employee`, `manager`, `finance`, `admin`.
- Employees can read and edit only their own expenses, and edit only while in `draft`.
- Managers can read and approve expenses of their own team. Nobody may approve their own expense.
- Expenses above the approval limit (5,000 USD) need a `finance` approval.
- Finance can read all expenses and run exports.
- Admins manage user accounts and roles; they do not see expense data.
- Receipts can be downloaded only by the expense owner, a manager of the same team, or finance.

## Receipts
- Uploads: PDF, PNG or JPEG only, at most 10 MB.
- Import by link: the service fetches receipts only from the approved vendor portals
  (`receipts.vendor-a.example`, `billing.vendor-b.example`) over HTTPS.

## AI assistant
- Summarises receipts and flags possible policy problems for the approving manager.
- The assistant is advisory only. It MUST NOT change any data; approval is always a human action.
- Receipt text comes from outside the company and MUST be treated as untrusted input.
- Each user may make at most 20 assistant requests per hour; responses are capped at 500 tokens.

## Errors and logging
- Users see generic error messages. Stack traces and internal details go only to server logs.
- Every approval, role change and password reset is written to an audit log.

## Operations
- Debug endpoints exist for local development only and MUST NOT be enabled in production.
- Dependencies are scanned weekly and patched within 30 days of a high-severity advisory.
