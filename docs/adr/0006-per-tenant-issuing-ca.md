# ADR-0006: One issuing CA per tenant

**Status:** accepted · **Date:** 2026-09-10

## Context

Agents authenticate to the control plane with mutual TLS. Something has to decide, from a
presented client certificate, which tenant the agent belongs to — and that decision is the
tenant boundary for every agent request: policy bundles, event ingest, commands.

## Decision

Each tenant gets its own issuing CA, generated on first use. Device certificates are signed
by that tenant's CA. The control plane's client-CA pool holds every tenant CA, and the
tenant is derived from **which CA signed the chain**, never from a field inside the
certificate.

## Consequences

The important one: a certificate issued by tenant A's CA is *structurally* incapable of
authenticating as tenant B. There is no field to misparse and no claim to validate.

With a single platform CA, the tenant would have to live inside the certificate — a
subject field, an OU, a custom extension, a SPIFFE-style URI. All of those are data the
application must parse and check correctly on every request. Certificate field parsing has
a long history of confusable encodings, embedded NULs, and duplicate attributes, and any
mistake there is a cross-tenant authentication bypass rather than a display bug. This is
the same reasoning as ADR-0003: put the boundary somewhere a careless line of code cannot
step over it.

Costs, accepted:

- The client-CA pool holds one CA per tenant and must refresh as tenants are created.
  At the 500-tenant target this is a few hundred kilobytes, rebuilt on a timer and on
  demand. It is not free, but it is bounded and cheap.
- Each tenant CA is a private key we hold. They are sealed with AES-256-GCM under a key
  encryption key (`DLP_CA_KEK`, a KMS key in the SaaS edition, customer-held in the
  private edition) and never leave the process in plaintext.
- CA rotation is per tenant, which is more moving parts than rotating one root — but it
  is also blast-radius containment: rotating one tenant's CA cannot disturb another's
  fleet. The schema carries `retired_at` so a superseded CA stays in the trust pool until
  its last device certificate expires.

## Alternatives rejected

**Single platform CA, tenant in the certificate.** Simpler TLS configuration and one key to
protect. Rejected on the parsing argument above: it converts a structural boundary into an
application-logic boundary.

**Per-tenant CA under a shared platform root.** Would let the pool hold one root instead of
many. Rejected because Go's verification would then accept any chain to that root, so the
tenant would again have to be read out of the chain's intermediate rather than being the
trust anchor itself — most of the risk of the single-CA design, with most of the complexity
of this one.

## Amendment: the pool is an index, not a `ClientCAs`

The "few hundred kilobytes" cost above was right about memory and wrong about the wire.
Handing the pool to `tls.Config.ClientCAs` makes crypto/tls name every CA in it inside the
CertificateRequest, a field the TLS protocol caps at 65535 bytes; at roughly 700 tenant CAs
every handshake failed. The listener now keeps the tenant CAs in an in-memory index keyed
by subject, advertises nothing, and verifies in `VerifyPeerCertificate` against the one
CA the presented certificate's issuer names. The decision stands: the issuer name only
selects the candidate, the chain must verify against it, and the tenant is still the CA
that verified the chain, never a field in the leaf. See `docs/AGENT_PROTOCOL.md` §1 and
`internal/server/agentapi/capool.go`.
