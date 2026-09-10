# ADR-0008: Per-tenant OIDC, with the tenant fixed before the redirect

**Status:** accepted · **Date:** 2026-09-10

## Context

Console users authenticate through their own organisation's identity provider. Something
has to decide which tenant a completed sign-in belongs to — and that decision is the tenant
boundary for every console request that follows.

The identity provider is outside our trust boundary in a specific way: it is trusted to say
*who* someone is, and not trusted to say *what they may see here*. A large customer's IdP
often authenticates a much wider population than the customer means to give a security
console to — contractors, partners, service accounts, the whole directory.

## Decision

Each tenant configures its own issuer, client ID, and client secret. The tenant is chosen
when the flow **starts**, from the slug in the sign-in URL, and is carried through the round
trip inside a sealed cookie. Nothing the IdP returns can change it.

Authorization Code flow with PKCE, `state`, and `nonce`. The ID token must verify against
the issuer's published JWKS, and its audience must be our client ID.

## Consequences

The important one: **a claim cannot move a sign-in between tenants.** With one shared IdP
registration and a tenant claim inside the token, the application would have to parse and
check that claim correctly on every sign-in, and a mistake there is a cross-tenant
authentication bypass. Which configuration ran is structural — the same reasoning as
per-tenant issuing CAs in [ADR-0006](0006-per-tenant-issuing-ca.md) and RLS in
[ADR-0003](0003-multi-tenancy.md).

Follow-on decisions, each of which is a test in `internal/server/oidc`:

- **Roles come from our records, never from the token.** An administrator of the customer's
  IdP can put whatever they like in a claim; they must not be able to grant themselves
  console privileges by doing so.
- **Provisioning is off by default.** An unknown but validly authenticated user is refused
  unless the tenant explicitly turned on just-in-time provisioning and chose a default role.
  Optional domain restrictions narrow it further, for the shared-directory case.
- **An access token is not an identity.** A response with no `id_token` is refused. Treating
  a successful OAuth2 exchange as authentication is the classic mistake in this area.
- **`email_verified` is checked only when present.** Several major providers omit the claim;
  treating absent as unverified would lock out their customers, and treating `false` as
  acceptable would take an address the IdP itself does not vouch for.
- **PKCE despite being a confidential client.** It costs nothing and closes code
  interception if the redirect ever leaks — through a browser extension, a proxy, or a
  logged `Referer`.

Costs, accepted:

- Each tenant must register a redirect URI at their own IdP, and it must match ours
  exactly. This is normal enterprise onboarding work but it is work.
- We hold a client secret per tenant. They are sealed with the same key encryption key as
  the CA and bundle signing keys, and there is no endpoint that reads one back — the
  configuration API accepts a secret and reports only whether one is set.
- The sign-in URL carries a tenant slug, so the console asks for an organisation
  identifier. Single-tenant deployments resolve it automatically and never show the field.

## Alternatives rejected

**One shared IdP registration with a tenant claim.** Simpler onboarding — one redirect URI,
one client. Rejected on the parsing argument above.

**Email-domain routing** (type an address, look up the tenant that claims the domain).
Better UX, and worth revisiting. Rejected for now because it makes the sign-in page an
enumeration oracle for which organisations are customers, and that list is itself
commercially sensitive.

**Storing the in-flight sign-in in the database** rather than a sealed cookie. It would
allow single-use enforcement of `state`. Rejected because the endpoint is unauthenticated,
so a row per attempt is a write amplifier anyone on the internet can pull; the nonce check
and the IdP's own single-use handling of the authorization code cover replay.
