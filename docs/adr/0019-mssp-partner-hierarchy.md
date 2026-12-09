# ADR-0019: MSSP and MSP partner hierarchy (PRD 45)

Status: accepted, core delivered (migration 0411) with its console: Settings
→ Partner access for the customer, Settings → Partner customers for the
partner. Policy templates delivered in 0412; branding and billing metering in
0413.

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

- ~~Templates~~ **delivered (0412)**, see "Templates" below. Workflow
  templates (automation rules) are not: only `kind = 'policies'` exists.
- ~~Branding, metering, console polish~~ **delivered (0413)**, see
  "Branding and metering" below.
- ~~Platform → partner → customer → *workspace*~~ **delivered (0421)**: a
  customer organisation groups several workspaces, each still its own tenant.
  See "Customer organisations" below.

## Templates (0412)

A partner admin creates a template and publishes **immutable, numbered
versions**. A version is a policies document in the `dssone.policies/v1`
format Policies → Export writes, plus the fields customers may set
themselves: `enabled`, `severity`, `stage`, `eval_order`. It is validated when
published (shape, device-control compile, stage); references to datasets are
checked when a customer adopts it, against that customer's own.

A customer sees the live templates of every partner it is actively linked
to (revoking the partner withdraws them). Adopting a version goes through
the policy import path (`planPolicies`, `applyPolicies`): the same validation,
and step-up when the apply weakens a policy that is on. Plan first, then
apply, like an import. The adoption row records the version, the customer's
overrides and the policy names the template manages. Then:

- An override for a field the version does not allow is refused.
- Upgrading keeps the customer's overrides where the new version still
  allows them.
- A policy a newer version drops is kept, turned off, never deleted.
- A template never takes over a policy the customer wrote, or one another
  template manages: the plan is invalid and names the clash.
- Stopping following leaves the policies as the customer's own.

API: `/api/v1/partner/templates` (partner), `/api/v1/partner-templates`
(customer; `/api/v1/policy-templates` is the built-in template library).
Console: Settings → Partner customers → Policy templates (partner), and
Settings → Partner access → Templates from your partners (customer).

## Branding and metering (0413)

**Branding.** A partner admin sets the name customers see, support email,
an https support page and a phone number, and a logo. The logo is uploaded
and served by this server: PNG or JPEG by magic bytes (never SVG, never a file
name's say-so), at most 64 KB, served with its stored type, `nosniff` and a
`sandbox` CSP, and only to the partner and its actively linked customers. A
customer's browser therefore never fetches anything from the partner's hosts.
Customers see a "Managed by" line with the support contacts; a partner's
staff working in a customer see a banner saying so (the session reports
`partner`), and the customer's Members page badges partner users and lists
their sign-in as "Through partner".

**Metering.** An hourly sweep reads every active link and keeps each day's
peak per customer (devices, reporting, patch endpoints) in
`partner_usage_daily`: a restart, or a fleet that grows in the afternoon, is
still counted, and a reading never lowers the day. The partner's admins get a
month per customer -- days metered, peak and average devices, device-days,
peak patch endpoints -- as JSON or CSV; the customer's admins see the same
figures about themselves. Revoking a link stops metering it.

## Alternatives rejected

- **A partner identity outside tenants** (global partner users with
  cross-tenant grants): a second authentication path, and every tenant-scoped
  handler would need to understand a principal from nowhere. RLS would have to
  admit it, which widens the blast radius of any bug.
- **Copying staff as ordinary customer users**: revocation would depend on
  someone deleting them, and nothing would stop them signing in directly.

## Customer organisations (0421)

An organisation (`organizations`, with `tenants.organization_id`) groups one
customer's workspaces under one name. Each workspace stays a tenant with its
own row-level security, people, policies and audit trail; the organisation
holds nothing but the grouping.

- An **owner** creates one for their workspace, then adds other workspaces
  they also own. Ownership of the other workspace is proven the way
  workspace switching proves it: the same email, owner there, and a session
  whose email was proven with a code. A workspace belongs to at most one
  organisation; one left with no workspaces is removed.
- Anyone in a member workspace sees the organisation's name and its
  workspaces. **Figures** (devices, reporting, open incidents) are shown only
  for workspaces the person is a member of, read inside that tenant.
- Partner users may read but not change the grouping (`partnerRefused`).
- A partner's customer list carries each workspace's organisation and is
  ordered by it, so one customer's workspaces sit together. Links stay per
  workspace: a partner is linked, and revoked, workspace by workspace.
- Attaching and detaching are audited in both workspaces.
