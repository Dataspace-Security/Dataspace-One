# Identity, access & administration

Who can do what, on which tenant's data, and how a device proves who it is. The trust
boundary everything else in the product sits behind.

## Status

| Status | Items |
| --- | --- |
| Shipped | 3 |
| Partial | 1 |
| Not started | 3 |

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

## Partial

### Role-based access control
Admin, auditor, and analyst roles exist and are enforced — an auditor role's whole purpose
is deliberately separate from an analyst's, so triaging an incident and reading the
evidence fragments that caused it are different permissions
(`users.may_view_evidence` is its own grant, see
[09-compliance-governance.md](09-compliance-governance.md)). `[~]` because there is no
fine-grained custom-role support: the three roles are fixed, not composable.

## Not started

### HR/IAM risk-context feed
Okta, Entra, Workday. Leavers, PIPs, role changes as a risk-scoring input for
[05-incident-response-risk.md](05-incident-response-risk.md) — the single biggest
predictor of intentional exfiltration that pure content-matching never sees on its own. No
code.

### API tokens / service accounts distinct from human sessions
The dev-token shim (`internal/server/auth/dev.go`) exists for scripts and local
development; there is no first-class, scoped, rotatable service-account model for a
production integration to authenticate with, distinct from a human's session cookie or
bearer token.

### End-user transparency / self-service
Every decision in this product today is administrator-facing. Nothing lets the person
whose USB copy was blocked see their own history or understand why, beyond the
on-screen message at the moment it happened. Needs a scoped, read-only view — "here is what
was flagged for you and why" — bounded to that person's own events. Increasingly an RFP
question in its own right: a visible, bounded view is what keeps a monitored workforce
trusting the tool instead of treating it as silent surveillance, not just a nicety.

## Related pillars

- [11-platform-deployment.md](11-platform-deployment.md) — the tenant isolation this
  pillar's authentication ultimately protects
- [05-incident-response-risk.md](05-incident-response-risk.md) — the risk model the HR/IAM
  feed would feed into
