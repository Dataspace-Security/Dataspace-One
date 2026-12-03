# Account lifecycle

What happens when the account, not the fleet, is the problem: a trial that ended, a card
that was declined, a workspace Dataspace suspended, an identity provider that stopped
signing people in. Each state says what still works, what stopped, and the one action that
fixes it. Agents keep protecting throughout; only the console degrades.

The target screen is `design/console/boards/SaasStates.dc.html`.

## Status

| Status | Items |
| --- | --- |
| Shipped | 7 |
| Partial | 0 |
| Not started | 1 |

## The rule in one place

`internal/server/tenancy/account.go` holds the whole policy as a pure function:
`AccountState(t Tenant, now) State`. The tenant's billing facts go in (`plan`, `trial_ends_at`,
`payment_failed_at`, `dunning_step`, `suspended_at`, `suspended_reason`, `read_only_since`,
all on `tenants`, migration `0056_account_state.sql`) and a mode comes out with two
permissions and a banner:

| Mode | When | Console | Enrollment | Banner |
| --- | --- | --- | --- | --- |
| `active` | paid plan, nothing wrong | read/write | yes | none |
| `trial` | `plan = 'trial'`, before `trial_ends_at` | read/write | yes | countdown from 4 days out (day 11 of 15) |
| `trial_ended` | `trial_ends_at` passed | read-only | stopped | "Trial ended. Console is read-only." |
| `dunning` | `payment_failed_at` set, steps 1–3 (day 0, 3, 7) | read/write | yes | step 1–2 owners only, step 3 owners and admins |
| `read_only` | dunning step 4 (day 14), or `plan = 'cancelled'` (the billing sweep's period-end mark) | read-only | stopped | everyone; a cancelled subscription says "Subscription ended. Console is read-only." with the action "Choose a plan", and the console gate reads `plan` to word it like the trial-ended gate |
| `suspended` | `suspended_at` set, or dunning step 5 (day 30) | read-only, owners only | stopped | everyone |

A trial with no `trial_ends_at` never degrades; the sign-up flow is what sets the clock. The
dunning step is the later of what the maintenance sweep recorded and what the clock implies,
so the state is never softer than one already announced and never stale between sweeps. Data
is kept for 30 days after the console stops (`data_kept_until` in the response), and nothing in
this feature deletes anything.

Suspension is a platform act. `suspended_reason` is one of `non_payment`, `terms`,
`legal_hold`; the gate shows it to owners in words and the board's footnote for each.

## Shipped

### Enforcement on every console request
`internal/server/api/account.go`, applied from `authenticate` once the principal is known
(`serveAuthenticated`). The tenant's row is cached for 30 seconds per tenant; a platform
operation drops the cache on the replica that served it, and other replicas wait out the TTL.
With the state attached to the request context:

- a non-owner in a `suspended` workspace gets 403 on every request, and is refused at session
  creation (dev token, email-code verify, OIDC callback) with "This workspace is suspended.
  Only owners can sign in." The door out stays open to them (`suspensionExempt`):
  `GET /api/v1/session`, `GET /api/v1/account` (so the console can say what happened),
  `DELETE /api/v1/session`, and `POST /api/v1/workspaces/{slug}/switch` to leave for a
  workspace that is not suspended;
- when `write_allowed` is false, every non-GET call is refused with
  `423 Locked {"error": "...", "state": "read_only"}` unless it is on the explicit list
  (`writeExempt`): sign-out and the workspace switch, anything under `/api/v1/billing` and
  `/api/v1/account`, `POST /api/v1/dsar/export`, the break-glass fallback below, and the
  writes that record only the person's own console state (`POST /api/v1/me/notifications/read`,
  `POST /api/v1/me/releases/seen`, `POST /api/v1/onboarding/dismiss`). The compliance and
  usage exports are GETs and pass as reads. A path merely containing `/export` is not on the
  list: `DELETE /api/v1/datasets/export` is a write and is refused like one;
- when `enroll_allowed` is false, `POST /api/v1/enrollment-tokens` is refused the same way with
  its own message.

The agent path is untouched by design. Device check-in and ingest live in
`internal/server/agentapi` behind device certificates and never read these columns, so a
declined card does not stop enforcement.

`GET /api/v1/account` (every role) returns the state, the banner already narrowed to the
caller's role, the tenant name and slug. `GET /api/v1/session` carries the same state as
`account_state`, from what the middleware already loaded, so a reloaded console learns the
account's standing in the round trip it learns who it is.

### Platform operations
Four unauthenticated routes guarded by `-platform-admin-token` (`Options.PlatformAdminToken`),
sent as `X-Platform-Token`, compared constant-time behind a per-source throttle (20 per 5
minutes). Empty token: the endpoints answer 503, "platform operations are not configured". The
tenant is named by slug in the body, since the operator is not a user of it -- the one write path
that takes a tenant identifier from a request, and the platform secret is what justifies it.

| Endpoint | Body | Effect |
| --- | --- | --- |
| `POST /api/v1/account/suspend` | `{tenant, reason}` | sets `suspended_at` (idempotent, keeps the first timestamp) and the reason |
| `POST /api/v1/account/unsuspend` | `{tenant}` | clears the suspension; leaves the dunning clock alone |
| `POST /api/v1/account/payment-failed` | `{tenant}` | starts the dunning clock; a second failure does not restart it |
| `POST /api/v1/account/payment-recovered` | `{tenant}` | clears the clock, the step, the read-only mark and a `non_payment` suspension -- only that one |

Each is audited into the tenant's own log as actor `platform` (`account.suspend`,
`account.unsuspend`, `account.payment_failed`, `account.payment_recovered`), because the owner
reading the log needs to see "suspended by Dataspace on 1 Oct".

**Nothing else sets `payment_failed_at` today.** No payment processor is wired in; the
payment-failed endpoint is how a failed charge is recorded until one is.

### The superadmin plane
The four account operations above are one corner of a larger superadmin surface, all under
`/api/v1/platform/...` and all behind the same `-platform-admin-token` (`X-Platform-Token`,
constant-time, same per-source throttle). None is a tenant console role: a superadmin act is a
platform act, reached by the shared token, and every success is recorded on a deployment-wide
`platform_audit` chain (migration 0073) that is distinct from any tenant's own audit log --
separation of duty. The plane controls feature access, pricing, tenant lifecycle and a global
kill switch, for both products (`dlp`, `patcher`).

| Endpoint | Body / path | Effect |
| --- | --- | --- |
| `GET /api/v1/platform/features` | - | read the deployment-wide price catalogue (`feature_prices`, 0069) |
| `PUT /api/v1/platform/features/{product}/{feature}` | `{price_paise, is_default}` | define/update a feature's price and default-vs-paid flag |
| `DELETE /api/v1/platform/features/{product}/{feature}` | - | remove a feature from the catalogue |
| `POST /api/v1/platform/entitlements/grant` | `{tenant, product, feature}` | grant a tenant a paid feature (writes `tenant_entitlements`) |
| `POST /api/v1/platform/entitlements/revoke` | `{tenant, product, feature}` | revoke a paid feature |
| `PUT /api/v1/platform/entitlements/seats` | `{tenant, product, seats}` | set the per-product endpoint seat ceiling |
| `POST /api/v1/platform/tenants` | `{slug, name, edition}` | provision a tenant |
| `GET /api/v1/platform/kill-switch` | - | list active kill switches |
| `POST /api/v1/platform/kill-switch` | `{product, feature, reason}` | force-disable a feature (`feature:'*'` kills the whole product) |
| `DELETE /api/v1/platform/kill-switch` | `{product, feature}` | lift a kill switch |
| `GET /api/v1/platform/audit` | `?action=` | read the platform audit chain, newest first |

**Kill switch.** A killed feature or product is off everywhere, overriding every tenant's
entitlement and assignment -- it mirrors the enforcement kill switch (ADR-0004) but at
feature/product granularity. A tenant sees it reflected in `GET /api/v1/account`: a killed DLP
feature reads as off in the features map.

**SaaS vs on-prem.** In the multi-tenant service the authority is live: the catalogue a
superadmin edits and the entitlements a superadmin grants. On a licensed single-tenant
(on-prem) deployment the authority is the signed `dslic2` licence, not a live table, so the
catalogue and entitlement **writes** are refused with 409 "governed by licence"; reads reflect
the licence-derived values, and the kill switch (an operational override, not a commercial
fact) still works.

### The maintenance sweep
`internal/server/maintenance/account.go`, every 5 minutes on every replica, three idempotent
UPDATEs (`store.AdvanceAccountStates`): record the dunning step the clock implies, set
`read_only_since` when a trial ends, a subscription is cancelled or dunning reaches day 14,
suspend for `non_payment` at day 30. The request path does not depend on it having run; what
it persists is the record a transition happened once, which is what a future email per step
keys off. It runs whether or not an SMTP relay is configured: it records state and sends
nothing.

### SSO break-glass
When `PUT /api/v1/auth/oidc/config` or `PUT /api/v1/auth/saml/config` saves an identity
provider it mints a recovery code (`XXXX-XXXX-XXXX`, from an alphabet without 0/O and 1/I),
returns it once as `recovery_code`, and stores only its hash. Every save rotates it and is
audited as `oidc.configure` / `saml.configure`. The Settings page shows the code once with
"I have stored it".

Either save is owner-only (403 for anyone else): an administrator who could point sign-in
at an identity provider they control could assert the owner's email and, with
`accept_idp_mfa` on, get an owner session. The save owes a step-up (fresh second factor and a
reason), checked before anything is written: a refused step-up stores no configuration,
writes no audit row, and leaves the recovery code and any email-code fallback as they were.
A break-glass session is exempt from that step-up, so the owner can save the fix.

The code is a workspace sign-in setting (`tenant_signin_recovery`, 0116), not part of either
SSO configuration, so a SAML-only workspace has one too. `GET /api/v1/security/recovery-code`
(owners and admins) says whether an unused code exists and when it was minted, never the
code; `POST /api/v1/security/recovery-code` (owners only, audited
`signin.recovery_code_rotated`) mints a new one, shown once, under Security controls →
Sign-in security. Codes minted before 0116 were copied across by the migration, and the
store still reads (and spends) the old `tenant_oidc.recovery_code_hash` as a fallback during
an upgrade.

`POST /api/v1/auth/recovery {tenant, email, code}`: when the code matches and the email is an
owner in that tenant, issues a 60-minute session flagged `break_glass` (`sessions.break_glass`)
and audits `session.break_glass`. **The code is single-use.** The same transaction that
issues the session nulls `recovery_code_hash` (`store.RedeemRecoveryCode`), the response
carries `recovery_code_consumed: true` and `next: "Save the SSO fix, which mints a new
code"`, and the audit detail records `recovery_code_consumed`. A second use of the same code
is refused exactly like a wrong one, with no session; saving the SSO configuration again is
what mints the next code. Every failure -- unknown tenant, no SSO, no code minted, wrong
code, code already used, not an owner -- gets the same 401, with `attempts_left`. Three
attempts lock it for 15 minutes (429) on the same fixed-window counter the OTP endpoints
use, counted twice: per source (`clientIP`, see the trusted-proxies note in
[13-production-readiness-operations](13-production-readiness-operations.md)) and per
`(tenant, email)`, so rotating `X-Forwarded-For` does not buy more tries at one owner;
`attempts_left` is the smaller of the two.

`POST /api/v1/auth/oidc/fallback` (break-glass session only, 403 otherwise; 503 without SMTP)
sets `tenants.otp_fallback_until` seven days out and audits `auth.otp_fallback`.
`GET /api/v1/auth/methods` reports it while it is in the future, and the sign-in page then
leads with the email-code tab and says SSO is being repaired. Saving a fixed SSO configuration
clears it: the fix is what ends the fallback.

Honest note: email codes are available to every user whenever SMTP is configured, and were
before this. The fallback flag today changes what the sign-in page leads with and announces;
when email codes become gated per tenant, this flag is the override.

The sign-in page (`Login.tsx`) gains "Can't sign in with SSO? Owner recovery" under the SSO
tab, a form for the owner email and code (case, spaces and dashes forgiven), and after success
the three actions from the board: open Sign-in settings, fall back to email codes for everyone,
continue to the console.

### Console
`web/console/src/components/AccountState.tsx`, mounted in the Shell. `AccountBanner` sits above
the licence banner and polls `GET /api/v1/account` every minute while the tab is visible:
the trial countdown, the dunning message for the step, and -- read from the public
`GET /api/v1/status` every five minutes -- a strip when `overall` is `degraded` or `outage`,
naming the affected components in the status page's words and linking to `/status`. Dismissable
per day and per step, never per trial (`localStorage`, best effort). `AccountGate` replaces the
page content for `trial_ended`, `read_only` and `suspended` with the board's copy, the still
works / read-only / stopped table, the primary action to `/billing` (or support, when
suspended) and "Export my data instead" to the audit log; `/billing` and `/settings` stay
reachable through it, and "Continue read-only" lets a reader past it for the page load. The
wording is pure functions in `src/lib/accountState.ts`, tested in `accountState.test.ts`.

### Emails at each step
After the clocks move, the sweep claims one notice and sends it. A trial that
is still running gets the window it has entered: 7 days, 3 days, or 1 day.
A missed earlier window is not sent as well. A dunning step that has been
recorded gets one mail for that step, not for the steps the clock jumped
over. Owners receive both. A dunning mail also goes to `billing_details.invoice_email`
when that address is set and is not already an owner. With no mail relay
configured, nothing is claimed, so the notice is still waiting when a relay
is. A claimed notice is not sent again, including when the send fails.

## Not started

### Payment processor
`payment_failed_at` and `payment_recovered` are set by hand through the platform endpoints.
The board's card-ending-4242 detail and "Update card" leading to a real card form wait on a
billing integration and the `/billing` page.
