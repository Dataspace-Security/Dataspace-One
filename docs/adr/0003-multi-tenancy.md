# ADR-0003: Shared schema with PostgreSQL row-level security

**Status:** accepted · **Date:** 2026-09-09

## Context

The SaaS edition is multi-tenant from day one; the private edition is the same software
with one tenant. A cross-tenant data leak in a *data protection* product is an
extinction-level event for the company, so the isolation boundary needs to be somewhere
stronger than "every developer remembers the WHERE clause".

## Decision

Shared schema, `tenant_id` on every tenant-scoped table, PostgreSQL **row-level security**
enforced for the application role. The tenant is set as a session variable by the
connection pool, derived **only** from the authenticated principal. No handler ever reads a
tenant identifier from a request path, query parameter, or body.

OpenSearch isolation uses per-tenant aliases with filtered roles.

## Consequences

- A forgotten `WHERE tenant_id = ?` returns zero rows instead of another customer's data.
  The failure mode becomes a visible bug rather than a silent breach.
- One schema, one migration run, regardless of tenant count.
- The private edition runs the identical code path with one tenant row, so the
  multi-tenant path is the one under continuous test.
- Cost: RLS adds a predicate to every query; index every `tenant_id` as a leading column.
  Measurable, and cheap at our target scale.
- Cost: a noisy tenant shares a database. Mitigated with per-tenant ingest rate limits and,
  for the largest customers, the option of a dedicated instance — which the design already
  supports because it is just the private edition.
- The connection pool is now security-critical. A pooled connection that leaks its session
  variable across checkouts breaks isolation. Reset it explicitly on checkout and test that
  path directly.

## Alternatives rejected

**Database or schema per tenant.** Stronger isolation, genuinely. Rejected on migration
cost across 500 schemas and connection-pool fragmentation. Reconsider if a regulator or a
specific banking customer requires physical separation — at which point the answer is a
dedicated private-edition deployment, which we are building anyway.

**Application-layer filtering only.** Rejected. It relies on every query being correct
forever, and the blast radius of one mistake is the company.
