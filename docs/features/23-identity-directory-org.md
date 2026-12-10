# Identity: directory sign-in, just-in-time access, organisation and branding

How people get in, how much they may do and for how long, how the workspace is organised,
and how it looks. This page covers what was added in December 2026; the full identity
pillar (roles, SSO, SCIM, sessions, break-glass) is
[10-identity-access-administration.md](10-identity-access-administration.md).

PRD items 15 and 16 (commit 73396305; migrations 0530 to 0534).

## Status

| Status | Items |
| --- | --- |
| Shipped | 7 |
| Partial | 1 |
| Not started | 0 |

## Shipped

### `[x]` LDAP and Active Directory sign-in
The workspace's own directory, over LDAPS (or `ldap://` with StartTLS; plain LDAP is
refused). The server binds as a service account (its password is sealed and never shown
again), finds one enabled person by UPN, sAMAccountName or mail (you choose), then binds as
that person to check the password. Empty passwords are refused before any bind, and a wrong
password and an unknown person get the same answer. Directory groups map to the admin,
analyst or auditor role. New people are created only if the workspace allows it, and a
mapping to Owner or Admin still waits for a second person. The department attribute fills
the organisation structure. Directory sign-in carries no second factor, so the workspace's
MFA rule applies on top. Wrong passwords count towards the account's lockout.

### `[x]` Sign-in history
Every session issued, every refusal, local and LDAP password failures and lockouts, with
whether a second factor followed. Owners, admins and auditors see everyone's; every person
sees their own.

### `[x]` Just-in-time access
Ask for a built-in role's permissions, or one permission, for 15 to 480 minutes, with a
reason. Another person approves it through the change-approval flow, and the access ends on
its own. The holder or an administrator can end it early. Governance acts and approving
requests can never be granted this way.

### `[x]` Organisation structure
Business units, departments (optionally inside a business unit) and locations, assignable
to devices and people. Departments also come from SCIM's enterprise extension and the LDAP
department attribute (found or created by name). Device and incident lists filter by them
once any exist.

### `[x]` Quotas
Per workspace: devices, API calls a day, and stored bytes. Set by the platform operator, or
by the owner on a private install. Enforced at enrolment, on API-token calls (429 with
Retry-After) and on evidence uploads and retrieved files (413). Each refusal names the
quota.

### `[x]` Branding
Your product name, colours and logo on the console sidebar and, through the signed policy
bundle, on the browser prompts people see (checked again by the agent and the extension).

### `[x]` OAuth client credentials
Register an OAuth client for a machine integration; it exchanges its id and secret for a
token of 1 to 60 minutes with the same scopes as an API key. Rotation with up to 24 hours'
overlap, revocation ends live tokens, and everything is audited. See
[12-integrations.md](12-integrations.md).

## Partial

### `[~]` Known gaps
Failures on the OIDC, SAML and email-code paths are recorded only when they reach the point
where a session would be issued. A change of LDAP group does not change an existing
member's role at sign-in (as with SAML). Just-in-time access, like break-glass, widens
permission-checked actions, not the few handlers that check a role by name. The sign-in
page and emails are not branded (the branding read needs a session). Reports are scoped
by the organisation structure only through the list filters. A re-identified VDI clone is
not counted against the device quota.

## Where in the console

- **Settings › Sign-in & SSO** (`/settings/sign-in`): the LDAP card (owner only), next to
  SSO. The sign-in page shows a "Directory" form when it is configured.
- **Settings › Sign-in history** (`/settings/sign-ins`).
- **Settings › Just-in-time access** (`/access`): ask, see time remaining, end early.
- **Settings › Organisation structure** (`/settings/structure`).
- **Settings › Branding and quotas** (`/settings/branding`).

## API

`GET/PUT/DELETE /api/v1/identity/ldap`, `POST /api/v1/identity/ldap/test`,
`POST /api/v1/auth/ldap/login`; `GET /api/v1/signins`, `GET /api/v1/me/signins`;
`GET /api/v1/jit`, `POST /api/v1/jit/requests`, `POST /api/v1/jit/grants/{id}/revoke`;
`/api/v1/org-units` (CRUD), `POST /api/v1/org-units/assign-devices`,
`PUT /api/v1/users/{id}/org`; `GET /api/v1/quotas`, `PUT /api/v1/quotas`,
`PUT /api/v1/platform/tenants/{slug}/quotas`; `GET/PUT /api/v1/branding`,
`PUT/DELETE /api/v1/branding/logo`.
