# ADR-0019: MSSP and MSP partner hierarchy (PRD 45)

Status: accepted, core delivered (migration 0411) with its console: Settings
→ Partner access for the customer, Settings → Partner customers for the
partner. Templates, branding and billing metering are designed below and not
built yet.

## Context

PRD 45 asks for platform → partner → customer organisation → workspace, with
partner roles reaching all or selected customers, cross-customer views that
never mix one customer's data into another's, partner-published templates,
per-customer branding and metering, and a customer who can revoke a partner at
any time with every partner action in the customer's own audit trail.

The platform already has two relevant shapes:

- **Identity is per tenant.** A user row belongs to one tenant; the same
  person in two tenants is two principals linked only by email (workspace
  switching). Row-level security is forced on every tenant table.
- **Vendor support access** (0127): a marked support user inside the tenant,
  entry only under an owner's grant, and the grant re-checked by
  `LookupSession` on every request so revocation is immediate.

## Decision

**A partner is a tenant marked `partner`.** Its staff are that tenant's own
users, so sign-in, SSO, MFA, sessions, audit and rate limits are the ones
every workspace already has. No second identity system.

**Staff carry a partner role** (`partner_staff`): `partner_admin`,
`partner_analyst` or `partner_readonly`, and either every customer or a named
list (`partner_staff_customers`). Who is staff is managed by the partner
workspace's own owners and admins.

**A customer link** (`partner_customers`) joins partner and customer, with the
most the customer allows (`max_role`: admin, analyst or auditor; never owner).
It is made one of two ways:

1. the partner provisions the customer (a new tenant, linked as admin), or
2. the customer's administrator issues a one-time code (`partner_link_codes`,
   at most 7 days, hashed at rest) and a partner admin redeems it.

**Entering a customer** creates or updates a *partner user* inside the
customer tenant — `users.partner_tenant_id` and `partner_staff_id` set, role
`min(staff role, max_role)`, and an address that cannot receive mail
(`partner-<id>@<partner>.partner.invalid`) so nobody can sign in to it with a
code — and opens a normal session there. Consequences:

- Row-level security, roles, step-up and every handler work unchanged: the
  partner is, mechanically, a user of the customer with a capped role.
- Every action is in **the customer's own audit trail** under that user. The
  `partner.entered` row names the real person and the partner.
- The partner's second factor carries onto the session. Entering refuses a
  partner session without one, and refuses API keys.

**Revocation is immediate from either side.** `LookupSession` admits a
partner user's session only while the link is live, the partner tenant is
still a partner, and the staff member is active and still reaches that
customer. Revoking the link also disables the partner users and ends their
sessions in the same transaction; narrowing a staff member's role or reach,
or lowering `max_role`, ends their sessions so the next entry takes the new
limit.

**Acts that would outlive the partner's access are refused to partner users**
whatever the role (`api.partnerRefused`): invitations, API keys, service
accounts, SSO and identity settings, recovery codes, enrolling a factor of
their own, role changes (their own included), privileged users, SCIM,
break-glass, support access, and the customer's partner-access controls.

**Cross-customer views** (`GET /api/v1/partner/customers`) are a list of
per-customer rows — devices, reporting, open and overdue incidents, patch
compliance — each computed inside that customer's tenant under its own RLS
context. Nothing is aggregated across customers in one query or report.

## Not built yet (P1 delivery)

- **Templates.** A partner publishes policy and workflow templates; a
  customer adopts a version and may override fields the template marks
  overridable. Design: `partner_templates (partner, kind, version, body,
  overridable[])` and `customer_template_adoptions (customer, template,
  version, overrides)`, applied through the existing policy import path, so
  the customer's policy store stays the single source of truth.
- **Branding.** Partner name and logo shown to the customer's users ("managed
  by …"), from the partner tenant's settings.
- **Metering for partner billing.** A daily per-customer snapshot (live
  devices, by module) written by a sweep, exported per partner per month.
- **Console polish.** A "managed by" banner while a partner user is signed
  in to a customer, and a partner badge on the customer's Members page
  (partner users show there today with "(Partner name)" in their name).
- Platform → partner → customer → *workspace*: a customer organisation with
  several workspaces maps onto device groups today; first-class workspaces
  under one customer are a separate change.

## Alternatives rejected

- **A partner identity outside tenants** (global partner users with
  cross-tenant grants): a second authentication path, and every tenant-scoped
  handler would need to understand a principal from nowhere. RLS would have to
  admit it, which widens the blast radius of any bug.
- **Copying staff as ordinary customer users**: revocation would depend on
  someone deleting them, and nothing would stop them signing in directly.
