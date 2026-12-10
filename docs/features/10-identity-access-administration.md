# Identity, access & administration

Who can do what, on which tenant's data, and how a device proves who it is. The trust
boundary everything else in the product sits behind.

## Status

| Status | Items |
| --- | --- |
| Shipped | 12 |
| Partial | 0 |
| Not started | 0 |

## Shipped

### Per-tenant OIDC
`internal/server/oidc`. Authorization Code with PKCE, `state`, and `nonce`, ID token
verified against the issuer's JWKS with this product's client ID as required audience. The
tenant is fixed *before* the redirect and carried in a sealed cookie, so nothing the IdP
returns can move a sign-in between tenants — see
[docs/adr/0008-per-tenant-oidc.md](../adr/0008-per-tenant-oidc.md). Roles come from this
product's own records, never from a claim; an unknown user is refused unless the tenant
enables just-in-time provisioning.

There is no Dataspace-wide "Sign in with Google" — the architecture is, and stays,
per-tenant SSO: a bank's own Google Workspace, Entra ID, or Okta tenant is what it already
trusts, and a random Google account has no bearing on who is provisioned here. What moved
from raw API to something an admin can actually use: a console page
(`web/console/src/pages/Settings.tsx`, admin-only, `/settings`) with provider presets for
the three identity providers a customer is most likely to already run — picking one only
prefills the issuer URL, never changes how a sign-in is verified. `oidcProviderFor`
(`internal/server/api/oidc.go`) hints the provider from the issuer's hostname alone, so the
sign-in page can show "Continue with Google" with Google's own published mark instead of
a generic "Continue with single sign-on" button, and can equally show "Continue with
Microsoft" the moment a different tenant is typed in. The hint is exactly that: never
consulted by `Start` or `Complete`, which decide nothing differently for it.

### Device lifecycle
`internal/server/enrollment`, `internal/server/maintenance`. Enrollment, certificate
renewal, and — the notable design decision — revoke and retire as two distinct operations
rather than one. Revoking cuts off the current credential and the machine may re-enroll
(suspected key compromise); retiring also blocks the machine ID from re-enrolling
(the stolen-laptop case), because enrollment upserts on `(tenant, machine_id)` and anyone
holding a live token could otherwise walk a revoked device back in. A quarantine sweep
catches devices that have gone silent.

`store.Device.RetiredBy` has recorded who retired a machine since retirement itself
shipped, but nothing resolved it past a raw user id -- the Devices page showed *when* and
*why* a laptop was cut off, never *who* cut it off, which is the one detail "did we
actually retire that laptop" gets asked about under pressure. `RetiredByEmail` closes it
the same way `Incident`'s own `AssignedEmail`/`ResolvedEmail` already do: `ListDevices` and
`DeviceByID` both `left join users` on `retired_by` rather than making the console hold a
separate user directory just to answer one question, and the Devices page prints it
alongside the existing reason (`"retired 3d ago — hardware refresh — by
jane@bank.example"`). Empty, not an error, when the account that retired the device has
since been deleted -- the retirement stays on the row; only the name of who did it is
gone -- and the same when no actor was ever recorded (an automated sweep, or a caller that
passed `nil`). Live-verified against a real running server: retired a device through the
real `RetireDevice` path with a real user id and confirmed the console's own read renders
the resolved email, not a raw id.

`GET /api/v1/devices/{id}` (`handleGetDevice`, `internal/server/api/lifecycle.go`) has
returned a device alongside `live_certificates` -- its count of currently unrevoked
`device_certificates` rows -- since the endpoint was built, and has been fully tested that
whole time; nothing in the console ever called it. The retirement confirmation asked "why,"
never "what's this cutting off," so an admin retiring a machine had no way to tell a
fully-enrolled laptop from one whose agent never finished handshaking apart from checking a
different page first. `Devices.tsx`'s `retire()` now fetches the device by id before
raising `window.prompt`, and folds the count into the same confirmation text ("It currently
holds N live certificate(s)."); a failed fetch is swallowed rather than blocking the
retirement it was only meant to inform, since the read is advisory and the write is not.
Live-verified against a real running server with Playwright driving the actual retire
button: the confirmation dialog's text was captured and checked against the same
`live_certificates` value the network response carried, for a real device with none issued.

### Email one-time-code sign-in
A third way in, alongside SSO and the development token, for a user who already has an
account but whose organisation has not set up SSO yet, or cannot reach it: a 6-digit code
emailed on request (`internal/server/api/otp.go`, `internal/server/store/otp.go`,
`internal/server/mailer`). It never creates an account -- the address has to resolve to an
existing, enabled user in the named tenant, the same `FindUser` lookup the development
token uses.

Deliberately narrow. `login_otps` holds at most one outstanding code per user (a fresh
request retires the last one), hashed rather than stored in the clear, good for 10 minutes,
and spent -- consumed, not just checked -- on whichever attempt first gets it right or
exhausts `MaxOTPAttempts` (5), whichever comes first; a concurrency proof
(`TestConcurrentApprovalFilingsForOneKeyCollapseToOneRequest`'s sibling for this table,
`TestVerifyOTPAttemptsAreCountedExactlyOnceUnderConcurrentGuesses`) exists because the
first version of this got exactly that wrong: `VerifyOTP`'s attempt-increment was written
inside `InTenant`'s callback returning the "wrong code" error to its caller, which rolled
the whole transaction back and discarded the increment along with it -- a code with an
unenforced attempt cap. Two independent, purpose-specific rate limits on top (not the
console's general login throttle): five code requests per address per five minutes, ten
verify attempts per source per fifteen minutes. The request endpoint's response never
reveals whether the address has an account, the same discipline `handleAuthMethods`
applies to tenant existence -- an unauthenticated endpoint reachable by anyone must not
become an enumeration oracle.

SMTP is a deployment-wide setting (`-smtp-host`, `-smtp-port`, `-smtp-from`, and
`DLP_SMTP_USERNAME`/`DLP_SMTP_PASSWORD`), not per-tenant: `email_otp` in
`GET /api/v1/auth/methods` is true only once a relay is configured, and the console then
offers it as its own tab next to single sign-on. `mailer.SMTPSender` refuses to send over a
connection that does not upgrade with STARTTLS -- a one-time sign-in code is a credential,
and this package has no clear-text fallback.

### Service accounts / API tokens
The gap this closed had a concrete symptom, not a theoretical one:
`cmd/dssone-server/main.go`'s `buildVerifier` returns `auth.Disabled{}` — reject everything —
unless `-dev-principal` is set, so a production deployment with no identity provider yet
configured had *no* credential a script or integration could ever authenticate with. The
console's own `authenticate` middleware comment has named "a bearer token, used by scripts
and integrations" as a first-class credential type since it was written; nothing backed it.

A service account (`internal/server/store/service_accounts.go`) is a row in `users` with
`is_service_account = true`, not a parallel identity table — every place that already
resolves "who did this" from a user id (the audit log, RLS, incident assignment) keeps
working with no separate wiring, and it takes the same four-value role vocabulary a human
account does. `ListUsers` excludes it: the compliance probes that call `ListUsers`
(`internal/server/compliance/probes.go`) bound the *human* admin population and measure
evidence-access grants, and a service account minted with a broad role would skew both
silently.

One account can hold more than one token (`service_account_tokens`, tenant-scoped, RLS-forced,
hashed like every other bearer credential this codebase mints), so rotation is minting the
replacement before revoking the one it replaces — neither call touches the other's tokens.
Disabling the account instead is the kill switch: every token it has ever been issued stops
working in one call, for when nobody is sure how many are still out in the wild. Every token
carries a mandatory expiry (400 days max — `maxServiceAccountTokenLifetime`, long enough that
an annual rotation does not leave a one-day gap), and `last_used_at`, so an operator can tell
which integration is still using a credential before turning it off.

Checked directly against the database in `authenticate`
(`internal/server/api/middleware.go`), the same way a session cookie is, rather than through
the pluggable `TokenVerifier` the dev shim and a future OIDC-bearer flow use — both are
database-backed, individually revocable credentials, and `TokenVerifier` is for the schemes
that are not. `dsdlp_sat_` prefixed (scanner-detectable, distinct from `dsdlp_ent_`
enrollment tokens) and checked by prefix before any database round trip, so a token that is
clearly not one of ours costs nothing.

Admin-only, audited mint/list/disable/revoke endpoints
(`internal/server/api/service_accounts.go`) and a console section
(`web/console/src/pages/Settings.tsx`, "Service accounts") that mints one, shows the
plaintext exactly once, and manages tokens per account. Tested at the store layer (lookup,
expiry, revocation, disablement, a `-race` concurrency test proving concurrent revokes of one
token agree on exactly one winner — mutation-tested by dropping the `revoked_at is null`
guard and watching every racer report success), the API layer (the full round trip: mint,
authenticate as the minted token against an unrelated endpoint, role enforcement, revocation
and disablement actually denying, tenant isolation, no endpoint ever re-returning a
plaintext), and verified live against a real running server and Postgres instance — minted a
token through the console UI, authenticated with it over HTTP, watched `last_used_at` move,
revoked it, watched the same token get refused.

Found and fixed along the way, by that live verification rather than by any existing test:
`GET /api/v1/auth/oidc/config` returned `allowed_domains: null` for a tenant that had never
configured SSO — the default state for every fresh tenant — and the console's own `SSOCard`
read it as `data.allowed_domains.join(", ")` with no guard, crashing the entire settings page
with an uncaught exception the moment an admin opened it for the first time. Fixed on both
sides: the handler now always returns `[]`, and the client no longer trusts it not to
regress.

#### API keys and scopes
A service-account token carried exactly what its account's role carried, and the role
vocabulary is shaped for people: an analyst-role token behind a SIEM pull could read every
incident and resolve them, when all the script ever does is page through events. Migration
`0048_service_account_token_scopes.sql` adds `scopes text[]` and a display `prefix` to
`service_account_tokens` so a token can say what it is for. The vocabulary is six scopes —
`events:read`, `incidents:read`, `incidents:write`, `devices:read`, `policies:read`,
`policies:write` — and `requiredScope(method, path)` in `internal/server/api/api_keys.go`
maps a request to the one it needs by path segment and verb (`/api/v1/events*` → `events:read`
on GET only; `/api/v1/incidents*` GET → `incidents:read`, otherwise `incidents:write`;
`/api/v1/devices*` GET → `devices:read`; `/api/v1/policies*` and `/api/v1/bundles*` GET →
`policies:read`, otherwise `policies:write`; anything else, `/api/v1/tenant` and the audit log
included, has no scope at all). `authenticate` refuses a scoped token with 403 "token scope
does not allow this" before the handler runs, after the rate-limit check so a key probing for
what it can reach spends its own budget. A scope only ever subtracts: the handler's own role
check still runs after it, so `policies:write` on an analyst-role account creates nothing.
Empty scopes is every token minted before the migration, and means everything the role
allows — they keep working unchanged, and the keys list labels them "all (analyst role)"
rather than pretending they are scoped.

"API keys" (`POST`/`GET /api/v1/api-keys`, `DELETE /api/v1/api-keys/{id}`, all admin-only,
audited `api_key.create` with the scopes and `api_key.revoke`) are built on those rows, not
beside them: one service account per key *name* (`<name>@api-keys.invalid`, created on first
use and reused after, refused with 409 if the name's account holds a different role or was
disabled — widening it silently would widen every other key it holds), one token with the
scopes asked for, the smallest role that covers them (`admin` only when `policies:write` is
among them, `analyst` otherwise), and the plaintext returned once. `expires_in_days` is capped
at the same 400 days every service-account token is; `0` means never and is refused with 403
for anyone but an owner, which is why `expires_at` is nullable from 0048 on and
`LookupServiceAccountToken` treats null as never expiring. `GET /api/v1/api-keys/limits`
reports `checkAPIRateLimit`'s configured ceiling (600 per rolling minute) and an honest
`observed: null`: the limiter's fixed-window counter is per calling principal and exposes no
read that does not also count, so the page shows the ceiling and says the live figure is not
kept rather than showing the admin's own bucket as the workspace's.

The Developers page (`web/console/src/pages/Developers.tsx`, `/developers`, Organization
group) is the board's left column: a flush keys card with the create form (name, expiry
select with "Never (owners only)" disabled for non-owners, scopes as checkboxes with the
board's notes), the one-time secret panel with a clipboard Copy that says "Could not copy"
when the browser refuses rather than claiming it did, the table (prefix as `dsdlp_sat_7f3a91bc…`,
scopes, last used, expiry badge — amber inside 30 days or never, critical once past, neutral
when revoked) with an inline "Scripts using it fail at once." Revoke/Keep confirm, and a
Limits card with the one tile the server can back. The right column is a `#webhooks-slot`
placeholder for the webhooks half. Pure helpers in `src/lib/apiKeys.ts` with vitest. Tested at
the store layer (scopes travel with the lookup, null expiry never expires and the legacy token
list still reads, account reuse and the role-change refusal, cross-tenant separation) and the
API layer (plaintext once, audit detail carries the scopes and a redacted token, input
validation, owner-only never, role gating, tenant isolation on revoke, and the end-to-end
statement: an `events:read` key gets 200 on `GET /api/v1/events` and 403 with that exact
message on `POST /api/v1/incidents/{id}/resolve`, `GET /api/v1/incidents`, `/devices`,
`/policies`, `/tenant` and `/api-keys`, while an `incidents:write` key reaches the handler).

### Console user list
`GET /api/v1/users` (`internal/server/api/users.go`), the Settings page's "Users" card.
Every human console account on the tenant and the role each holds — `ListUsers` itself has
excluded service accounts since that gap closed, and always ordered by email, but nothing
rendered the result: the endpoint had been wired on the server with no console page and no
test since it was written, found the same way the compliance snapshot detail gap below was,
by auditing every registered route against what the console actually calls. Read-only
because the API behind it is: there is no create or edit-role endpoint yet, so the page
offers no button that API cannot back. Fixed a real, separately-shipped-but-broken wire
format while giving this endpoint its first console caller — `store.User` carries no json
tags, so returning it directly (as this handler did) shipped bare Go field names
(`"MayViewEvidence"`) instead of this codebase's snake_case convention; a `userRow` DTO
now gives it one, shared with the DSAR export's account field, which already needed the
same shape for the same reason. Mutation-tested by reverting to the raw struct and
watching the new test's key-presence assertions fail.

`GET /api/v1/tenant` (`handleGetTenant`) shipped alongside this, tested, and named its own
purpose in its own doc comment -- "the one fact every console page implicitly assumes and
none of them had asked for directly until the Users page below needed it for its own
heading" -- but the console never actually asked for it: no client method in
`web/console/src/lib/api.ts`, so the heading it was written for stayed just "Users" with
no tenant identity beside it. Closed the same way `RetiredByEmail` was: a client method
and a call site, nothing new on the server. The Users card now reads "Users · Policy Demo
Co (SaaS)" -- name and edition, not a slug an admin would have to translate -- fetched once
at the Settings page level (`useAsync`, the same pattern every other page-level fetch here
already uses) and threaded down as a prop rather than the card re-fetching what its parent
already has. Live-verified against a real running server and a real seeded tenant.

### Members and roles
The write side the user list never had, and the page it now lives on: `/members`
(`web/console/src/pages/Members.tsx`, Organization group, owner/admin). The Settings card
is reduced to a count and a link there. Rules the page enforces are plain functions in
`web/console/src/lib/members.ts` (tab filtering, outside-domain warning, who may grant
which role) with vitest coverage; the server enforces every one of them again in
`internal/server/api/members.go`, whose header states the four rules that recur: only an
owner grants or removes the owner role; nobody acts on their own account; the last owner
who can still sign in is never demoted, suspended or removed (409); service accounts are
not members (404 -- they have their own page).

- `GET /api/v1/users` (unchanged gate) now carries `removed_at`, `last_seen_at` (the newest
  `sessions.last_seen_at` for the account, revoked sessions included -- the question is
  when the person was last here) and `auth` (`sso` when `tenant_oidc` is configured,
  `email_code` otherwise). Removed accounts are left out unless `?include_removed=1`.
  Backed by `store.ListMembers`, deliberately separate from `ListUsers`, which the
  compliance probes read and must keep answering the same way.
- `PATCH /api/v1/users/{id}` `{role}` (admin) -- audit `user.role_change` with `old`/`new`.
  Takes effect on the target's next request; `LookupSession` reads the role every time.
- `POST /api/v1/users/{id}/suspend` `{reason}` (required) -- `disabled = true` and every
  live session ended (`store.RevokeUserSessions`), audit `user.suspend`.
  `POST /api/v1/users/{id}/reinstate` -- audit `user.reinstate`.
- `DELETE /api/v1/users/{id}` `{reason}` (required) -- `disabled = true` plus
  `users.removed_at` (0047_invitations.sql). The row stays: `audit_log.actor_id`,
  incident assignment and everything else that resolves "who did this" from a user id
  keeps resolving. Sessions ended, audit `user.remove`. A removed address can be invited
  back, and acceptance reinstates that same row rather than failing on the per-tenant
  email uniqueness.
- `POST /api/v1/users/{id}/sessions/revoke` (admin) -- ends every session without
  touching the account; audit `user.sessions_revoke`. The owner rule applies here as to
  suspend and remove: an admin ending an owner's sessions gets 403, an owner may (their
  own included).

Invitations (`internal/server/api/invitations.go`, `store/invitations.go`, table
`invitations`, tenant-scoped with RLS) are how a tenant without an identity provider gets
its second administrator. `POST /api/v1/invitations` `{emails, role}` (admin; only an
owner invites an owner) validates each address with `net/mail`, skips addresses that
already have an account (named in `skipped`), creates one row per address -- a second
invite for an address with an open invitation refreshes it (role, inviter, expiry; same
id) via the partial unique index on `(tenant_id, lower(email))` -- emails each invitee
through `s.mailer` ("You're invited to <tenant> on Dataspace DLP": who invited them, the
role, that they sign in with their email code at the console URL, that it expires in 7
days), audits `invitation.create` per row, and answers `"mail": "not configured"` when
there is no mailer, with the rows still created. `GET /api/v1/invitations` lists open
ones, expired included and marked; `POST .../{id}/resend` extends the expiry by 7 days and
re-mails (`invitation.resend`); `DELETE .../{id}` revokes (`invitation.revoke`).

Acceptance is the email-code sign-in: `sendOTPIfEligible` treats an open, unexpired
invitation as eligible alongside an existing user, and `handleVerifyOTP`, finding no user
but an invitation, verifies the code against the invitation's own code columns
(`login_otps` keys on a user id that does not exist yet, so the four columns are mirrored
on the invitation row with the same consume-on-success-or-exhaustion contract), then
`AcceptInvitation` creates the user at the invited role with no display name and marks
the invitation accepted in one transaction, audited as `invitation.accept` with the new
account as actor. The request and verify responses are byte-for-byte what an unknown
address gets: inviting someone does not make the endpoint say so.

What the board shows and this does not: an MFA column and "Reset MFA" (no MFA exists);
seats-left on a plan (no plan); "outside members can only be auditors
unless an owner approves" (the warning is shown, the rule is not enforced -- there is no
tenant domain to enforce it against beyond SSO's allowed-domains list).

### SCIM 2.0 user provisioning

How Okta, Azure AD / Entra ID and OneLogin create an account the day someone joins and
suspend it the day they leave, so a leaver does not keep console access until someone
remembers to remove them. `internal/server/api/scim.go`, `internal/server/store/scim.go`.

- **Credential.** An API key scoped `scim` (Developers > New key), sent as a bearer token.
  A key without the scope, an unscoped legacy key, and a human's own token all get 403:
  provisioning is a machine credential's job and is audited as that key's service account.
  Ticking `scim` on the create form shows the base URL to paste into the identity provider
  (`<console origin>/scim/v2`; Entra calls it the Tenant URL).
- **Endpoints.** `ServiceProviderConfig`, `ResourceTypes`, `Schemas`, and `Users` with
  GET (list, `filter=userName eq "..."` case-insensitive, `startIndex`/`count`), POST,
  GET/PUT/PATCH/DELETE by id. Responses are `application/scim+json`; errors are SCIM
  error objects (`uniqueness` on a duplicate, `invalidFilter`, `invalidValue`). PATCH
  accepts Azure's spellings: `"op": "Replace"`, `"value": "False"` as a string, and
  path-less operations whose value is an attribute object.
- **What maps.** `userName` (or the primary email) is the address; `displayName`, else
  `name.formatted`, else given + family name; `active`; the primary `roles` value. A user
  created without a role is an **analyst**. Other attributes are accepted and ignored.
- **Rules are the Members page's.** `active: false` suspends and ends every session at
  once (`scim.user.deactivate`, with the count); DELETE removes the account (the row stays
  for the audit log) and ends its sessions; provisioning the same address again brings a
  removed account back. SCIM cannot grant **owner** (400 -- owners are made in the console
  by an owner), cannot change an owner's role, and cannot suspend or remove the **last
  owner** (409). An identity provider vouches for the address, so it is marked verified.
- **Members page.** The Sign-in card shows "Directory sync: SCIM, key okta-scim" while a
  usable SCIM key exists, and says a change made in the console to a synced person may be
  undone at the next sync.
- **Same origin.** The server routes `/api/`, `/scim/` and the probes to the API and the
  rest to the console (`api.WithConsole`); a missing prefix would answer an identity
  provider with the page shell and a 200, which is what the routing test pins.

#### SCIM hardening and Groups (Stage 5 FEAT-003; now covered by unit and database tests)

- **The key must hold `scim.manage`.** The scope still decides what the key may reach; the
  service-account's role now also has to carry `scim.manage` (owner and admin do; an
  analyst-role key gets a SCIM 403 and an `authz.denied` audit entry). A `scim` key is minted
  as admin, so nothing changes unless that account is later demoted.
- **Deprovision is one transaction.** `active: false` and `DELETE` call
  `store.DeprovisionUser`: the account is suspended (or removed), every live session ends,
  and every service-account token the person **created** is revoked, together or not at all.
  `scim.user.deactivate` / `scim.user.delete` record `sessions_ended` and `tokens_revoked`.
  A key someone else created, such as the SCIM key itself, keeps working.
- **Groups.** `GET/POST /scim/v2/Groups`, `GET/PUT/PATCH/DELETE /scim/v2/Groups/{id}`,
  `filter=displayName eq "..."`, members as `[{"value": "<user id>"}]`. PATCH accepts
  `add`/`remove`/`replace` on `members` (a list, or the Entra form
  `members[value eq "<id>"]`), `displayName`, `externalId`, and the extension below, with or
  without a path. Audited as `scim.group.create|replace|update|delete`.
- **Role by group membership.** Role mapping is not in the standard Group schema, so it
  lives in the extension `urn:dssone:params:scim:schemas:extension:2.0:Group`:
  `{"role": "admin|analyst|auditor", "rbacRole": "<custom role name>"}`. A member's console
  role becomes the **highest-ranking** `role` among their groups (auditor < analyst <
  admin). It never touches an **owner**, never promotes to owner (the column refuses
  `owner`), and does nothing for a person whose groups carry no role, so deleting a group
  leaves its members with the role they hold. `rbacRole` gives members that custom role
  (below) on top of their built-in role. An identity provider that does not send the
  extension never wipes a mapping an administrator set.

### Fine-grained RBAC (Stage 5 FEAT-003; now covered by unit and database tests)

`internal/server/rbac`, `internal/server/api/authz.go`, `internal/server/api/rbac.go`,
migration `0082_rbac_roles.sql`. Deny by default: an unknown permission, an unknown role, or
a missing assignment all resolve to no access.

- **Catalogue.** `patch.approve`, `patch.deploy`, `patch.install_now`, `patch.intake`,
  `patch.key.manage`, `policy.publish`, `incident.triage`, `export.read`,
  `enforcement.kill_switch`, `retention.change`, `billing.change`, `scim.manage`,
  `rbac.manage`, `rollout.manage`, `approval.decide`, `approval.configure`,
  `breakglass.request`, `breakglass.view`, `breakglass.revoke`.
  `GET /api/v1/rbac/permissions` returns it with the built-in matrix.
- **Built-in roles reproduce the old guards exactly.**

  | Permission | owner | admin | analyst | auditor |
  |---|---|---|---|---|
  | patch.approve / deploy / install_now / intake / key.manage | yes | yes | no | no |
  | policy.publish, enforcement.kill_switch, retention.change, rollout.manage, scim.manage, approval.configure | yes | yes | no | no |
  | incident.triage, approval.decide | yes | yes | yes | no |
  | export.read | yes | yes | no | yes |
  | breakglass.view | yes | yes | no | yes |
  | billing.change (plan change, cancel, keep) | yes | no | no | no |
  | rbac.manage, breakglass.revoke | yes | no | no | no |
  | breakglass.request | no | no | yes | no |

- **Custom roles only add.** A tenant-defined role (name `^[a-z][a-z0-9_-]{1,39}$`, never
  `owner`, `admin`, `analyst` or `auditor`) adds permissions to a person's built-in role; it
  can never remove access, so a custom role cannot silently lift an existing guard.
  Separation of duties (a patch approver who cannot deploy, and the reverse) is an analyst
  plus a custom role holding one permission.
- **API.** `GET/POST /api/v1/rbac/roles`, `PUT/DELETE /api/v1/rbac/roles/{name}`,
  `GET/PUT /api/v1/rbac/users/{id}/roles`. Mutations need `rbac.manage` (owner only), a
  caller can grant only permissions it holds itself, permission strings are checked against
  the catalogue (not in SQL, so a catalogue change needs no migration), and every change is
  audited (`rbac.role.create|update|delete`, `rbac.assign`). Reads are open to owner/admin.
- **Effective immediately.** Nothing is cached across requests: removing an assignment or
  deleting a role applies on the person's very next request. Denials write an
  `authz.denied` audit entry naming only the permission.
- **Converted guards.** Patch package/deployment approve, reject, revoke; deployment create
  and pause/resume/cancel/advance; install-now; bundle intake; trusted keys; policy
  create/update/delete/enable and bundle publish; incident assign/status/note/resolve; the
  log lake (`export.read`); enforcement kill switch; retention; plan change, cancel and
  keep; rollout promote/halt and device ring pin/unpin; SCIM. Every other handler still
  uses its previous role check (`adminOr403` / built-in role) — conversion backlog, not a
  missing RBAC product surface. Built-in owner/admin/analyst/auditor enforcement (including
  `users.may_view_evidence`) is shipped; custom roles only add permissions on top.
- **Elevation hook.** `Server.SetElevation` accepts an active-grant checker; a caller under
  a grant gets the admin set minus `rbac.manage`, `approval.configure` and `breakglass.*`,
  and every audit entry it writes carries `elevation_grant`. FEAT-004 now supplies the
  checker (below).

### Two-person change approval and break-glass (Stage 5 FEAT-004; now covered by unit and database tests)

`internal/server/changeapproval`, `internal/server/breakglass`, `internal/server/api/changeapprovals.go`,
`internal/server/api/breakglass.go`, migrations `0083_change_approvals.sql` and
`0084_break_glass.sql`.

**Change approval.** A tenant can require a second person for three actions:
`enforcement.disable`, `retention.change` and `billing.change` (plan change). The mode is
per action (`direct` or `two_person`), set with `PUT /api/v1/change-approvals/settings`
(`approval.configure`). The default is `direct`: no row means direct, the covered handlers
behave exactly as before, and nothing changes until a tenant opts in. In `two_person` mode
the handler validates the input and the caller's own permission as usual, then answers
`202 {approval_id, status:"pending"}` and applies nothing. A different person holding
`approval.decide` approves (`POST /api/v1/change-approvals/{id}/approve`) or denies it; the
requester can cancel. Self-approval is refused in Go and by a CHECK constraint, a request
expires after 24 hours, and the decision, the change and the audit entry commit in one
transaction (retention and enforcement). Billing calls the payment provider, so it applies
right after the commit and a failure is recorded as `approved_apply_failed`. The audit entry
names both requester and approver and carries a hash of the parameters. Webhooks:
`change_approval.requested` and `change_approval.decided`.

Two things to know. `enforcement.disable` is the panic button (ADR-0004 control 4); putting it
behind two people delays the panic path by one approver, so the console and the runbook warn
before it is switched on, and re-enabling enforcement is never gated. The superadmin plane
changes entitlements with one shared platform token and no user identity, so it cannot be
two-person; it stays covered by `platform_audit`.

**Break-glass.** `POST /api/v1/break-glass {reason, minutes}` gives a user with
`breakglass.request` the admin permission set, minus `rbac.manage`, `approval.configure` and
break-glass administration, for at most 120 minutes (default 30). The reason must be at least
15 characters; there is no extension and only one live grant per user; an auditor is refused.
The grant row and its `break_glass.activate` audit entry are written in one transaction.
Expiry is a SQL comparison on every request, so a stopped sweeper cannot leave a grant alive;
the sweep (`breakglass_expiry` worker, every minute, every replica) only writes the
`break_glass.expire` audit entry and the alert, once. Every audit entry written under a grant
carries `elevation_grant`. An activation is never silent: webhook `breakglass.activated`,
an in-app notification and email to every owner (`breakglass.activated`, locked on), a Warn
log line, and the `breakglass_activations_total` counter. Ending a grant alerts with
`breakglass.ended`. This is separate from the SSO recovery session.

### End-user transparency / self-service (narrow slice)
`GET /api/v1/me/events` (`internal/server/api/myactivity.go`), the "My activity" page —
reached from the sidebar's own identity block, not a pillar nav entry, because it is about
that signed-in person, not the fleet. Answers "what does this console show me about my own
actions, and why" in plain language rather than the analyst vocabulary the Events page
uses (a verdict reads as "Blocked", not `block`; "Encrypted before it left", not `encrypt`).

Self-scoped by construction, not by a filter a request could widen: the actor is always the
caller's own email pulled from the authenticated session, never a query parameter, so there
is no way to ask this endpoint for anyone else's history — proven by a test that tries to
pass `?actor=` for a different address and confirms it changes nothing, and mutation-tested
by actually reading that parameter and watching the isolation test catch it.

Deliberately a narrower slice than the gap this entry replaces, and says so on the page
itself. "The person whose USB copy was blocked" is usually an employee with no console
account at all — `actor_user` is an OS username the agent reports, not a login — so this
delivers self-service only for whoever is *already* signed in here (an admin or analyst is,
on their own laptop, someone a policy can flag too). Genuine self-service for a monitored
workforce that has never had a console account needs its own, lower-privilege
authentication path tied to the identity the agent reports, not an extension of the
admin/analyst/auditor login this reuses — a distinct, larger design, not attempted here, the
same way DSAR punted erasure rather than build it alongside export.

### Active sessions
`GET /api/v1/sessions` and `DELETE /api/v1/sessions/{id}`
(`internal/server/api/session.go`), a "Active sessions" card on the Settings page —
everywhere the signed-in user's own account is currently signed in, and the ability to end
one that is not the session making the request. `DELETE /api/v1/session` (no id) already
covered ending the current one and clearing its cookie; this closes the gap for "I see a
sign-in I don't recognise on the list" without forcing a sign-out-everywhere.

`sessions.user_agent` and `sessions.ip` have been recorded at login since sessions shipped
(`CreateSession`), and `sessions_user_idx (tenant_id, user_id, created_at desc)` has existed
just as long — nothing had ever queried either. `ListSessions`
(`internal/server/store/sessions.go`) is the first read against both: a user's own
still-valid sessions, most recent first.

Ending a session the caller does not own needed its own function rather than reusing
`RevokeSession` — that one is the sign-out path for a session acting on itself
(`handleDeleteSession`, given the caller's own session id from the authenticated context,
never from a request), so it was never scoped by `user_id`. `RevokeUserSession` takes a
session id chosen from the request path, which could belong to any user in the tenant
without that extra check; without it, one user could end a colleague's session by guessing
or copying its id. `ErrSessionInvalid` covers "no such session," "already ended," and
"somebody else's session" identically — the same account-enumeration-safe shape
`ErrApprovalNotFound` already gives a forged or repeated approval id — and the API layer
returns 404 for all three. Ending the session actually making the request is refused
(400, "use sign-out") rather than silently accepted, since that would need to clear the
caller's own cookie too and this endpoint has no way to do that.

Caught by review before this shipped: the revoke handler's first draft audited through
`s.audit`, the policy-only shorthand that hardcodes `target_type = "policy"` — every
`session.revoke` row would have filed under policy changes rather than session activity,
invisible to anyone auditing sessions and noise to anyone auditing policy. Fixed to call
`s.auditOn(r, p, "session.revoke", "session", id.String(), nil)` directly, the same way
every other non-policy action in this codebase already does (`incident.note`,
`ticketing.configure`), with a test asserting the row's own `target_type` rather than just
that some row exists.

Deliberately gated by plain authentication, no role check — the mistake caught and fixed on
the decided-approvals history below applies here from the start: a user's own sign-in
history is something to read about themselves, not an action `investigatorOr403` style
guards exist for. Tested at the store layer (ordering, exclusion of revoked/expired
sessions, that the list and the revoke are both scoped to the calling user) and the API
layer (multi-session listing, the current-session marker, refusing to end the current
session, refusing to end another user's session, malformed and unknown ids), all
mutation-tested. Live-verified against a real running server: two separate browser
contexts signed in as the same user produced two real session rows, the console showed
both with exactly one marked "this session," ending the other left the session that issued
the revoke working and made the ended session's own cookie stop authenticating.

### Workspaces and the switcher
`GET /api/v1/workspaces` and `POST /api/v1/workspaces/{slug}/switch`
(`internal/server/api/workspaces.go`), the All workspaces page at `/workspaces` and the
switcher behind the top bar's workspace chip (`web/console/src/components/Topbar.tsx`).

There is no cross-tenant principal and this does not add one. Identity is per tenant
(`users.email` is unique per tenant, ADR-0003), so a person who administers one tenant and
audits another is two unrelated users that share an address. "My workspaces" is the one
question the console asks by email across tenants: `ListMemberships`
(`internal/server/store/workspaces.go`) is system-scoped, like `FindUser` on the login
path, and returns only what the address proves -- which tenants, which role in each, with
disabled users and service accounts excluded. Every number on a row is then computed
inside that tenant under its own RLS (`WorkspaceCounts`, and `EnforcementState` reused
from the capability endpoint): seats are devices not retired, reporting is devices seen in
the last fifteen minutes, open and overdue incidents use the Summary's own predicates. The
caller's current tenant takes no special path. `seats.max` is the deployment licence's cap
where there is one and null on the multi-tenant service. Any role may call it: an auditor
here may be an owner elsewhere.

Switching is not a change of tenant on a session; it is a new session for the other user
(`CreateSession`, exactly as OTP verification issues one), the cookie replaced and the
session the request came in on revoked. A switch is audited twice because the audit chain
is per tenant: `session.switch` with `direction: leave` in the tenant being left, as the
principal leaving, and `direction: arrive` in the tenant joined, as the principal just
issued. A slug the caller's email has no enabled user in is a 404 whether or not the
tenant exists. The console reloads the app after a switch rather than swapping state
under every open page.

The tenant row gained `region` and `plan` (`0054_tenant_region_plan.sql`, with defaults,
`add column if not exists` so a sibling migration adding the same columns applies
cleanly): which of these is the European one, and which is still a trial, are the two
questions a list of workspaces exists to answer.

The page has no nav item: the switcher is how it is reached, and with a single workspace
the chip is a plain link to it. Tabs All / I own / Needs attention, where attention means
an overdue incident, within ten seats of the cap, or more than ten devices quiet -- the
rule, the filters and the tiles are pure functions in `web/console/src/lib/workspaces.ts`
with tests. Tested at the API layer: a user present in both fixture tenants sees both with
the role held in each, a disabled account does not count, counts seeded in one tenant
show on that row only, a switch yields a cookie that resolves to the other tenant while
the old cookie stops authenticating, with one audit row on each side, and a non-member
switch is a 404 that changes nothing.

### People who are leaving
`internal/server/hr`, migration `0382_hr_leavers.sql`, Settings → People leaving.
The workspace names a host. The only read is `GET /v1/leavers?limit=100`, which
returns `{"emails":[...],"next":"<cursor>"}`. While `next` is set the read asks again with `&cursor=<next>` on the same path, up to 10,000 addresses; a failed page fails the whole read. A failed read keeps
the previous list. The token is sealed and is not returned.

When an event's actor is that exact address, the risk score adds a `leaving`
factor of 15. With no list imported, the factor is absent: leaving is unknown,
not a count of people still employed. Role changes and performance plans are
not fields of the response, so they are not read. This is not an Okta, Entra,
or Workday client, and it does not write back to a directory.

### LDAP and Active Directory sign-in
Added December 2026 (PRD 16, migration 0530). LDAPS or StartTLS only; group-to-role mapping;
Owner/Admin mappings wait for a second person; the workspace's MFA rule applies on top. See
[23-identity-directory-org.md](23-identity-directory-org.md).

### Sign-in history
Added December 2026 (migration 0531). Every session issued and every refusal, with method,
result, second factor, address and browser. Settings › Sign-in history.

### Just-in-time access
Added December 2026 (migration 0532). A built-in role's permissions, or one permission, for
15 to 480 minutes, approved by a second person, ending on its own. Settings › Just-in-time
access.

### Organisation structure, quotas and branding
Added December 2026 (migrations 0533, 0534). Business units, departments and locations for
devices and people; device, API-call and storage quotas; your name, colours and logo on the
console and the browser prompts. See [23-identity-directory-org.md](23-identity-directory-org.md).

## Related pillars

- [11-platform-deployment.md](11-platform-deployment.md) — the tenant isolation this
  pillar's authentication ultimately protects
- [05-incident-response-risk.md](05-incident-response-risk.md) — the risk model the HR/IAM
  feed would feed into
