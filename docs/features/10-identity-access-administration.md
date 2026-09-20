# Identity, access & administration

Who can do what, on which tenant's data, and how a device proves who it is. The trust
boundary everything else in the product sits behind.

## Status

| Status | Items |
| --- | --- |
| Shipped | 2 |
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

### Device lifecycle
`internal/server/enrollment`, `internal/server/maintenance`. Enrollment, certificate
renewal, and — the notable design decision — revoke and retire as two distinct operations
rather than one. Revoking cuts off the current credential and the machine may re-enroll
(suspected key compromise); retiring also blocks the machine ID from re-enrolling
(the stolen-laptop case), because enrollment upserts on `(tenant, machine_id)` and anyone
holding a live token could otherwise walk a revoked device back in. A quarantine sweep
catches devices that have gone silent.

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
