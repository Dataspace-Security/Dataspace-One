# Platform & deployment

The infrastructure every other pillar runs on: multi-tenancy, encryption at rest, release
integrity, and the two deployment models (SaaS and customer-hosted private edition) from
one codebase. This is the pillar with the strongest engineering discipline already behind
it in this repository.

## Status

| Status | Items |
| --- | --- |
| Shipped | 5 |
| Partial | 1 |
| Not started | 1 |

## Shipped

### Forced row-level security
`internal/server/store`, `make test-isolation`. Every tenant-scoped table has
`FORCE ROW LEVEL SECURITY`. `TestEveryTenantScopedTableForcesRLS` reads the database
catalogue rather than a hand-maintained list, so a new table without a forced policy fails
the build — it has caught a real omission on four separate commits per
[docs/ROADMAP.md](../ROADMAP.md). CI turns the local "skip without Docker" behaviour into
a hard failure, so an unverified tenant boundary can never pass as a green build.

### SaaS and customer-hosted private edition, one image
`deploy/`, `deploy/airgap`. The private edition runs the identical containers with
`TENANCY_MODE=single` — not a fork. Air-gapped install is a real, complete path: images
pinned by digest with `pull_policy: never`, secrets as files rather than environment
variables (`docker inspect` prints environment to anyone in the docker group), migrations
as their own container running under a role the long-running server does not hold. `go test
./deploy` checks the manifests textually against what the binary actually accepts, since
there is no container runtime in CI to check them by running.

### Per-tenant envelope encryption
`internal/server/kms`, `internal/server/pki`. A local AES key encryption key or
HashiCorp Vault Transit (BYOK). Envelope, not direct: each value gets a fresh data key, the
key manager only wraps and unwraps it, so a CA private key's plaintext never leaves the
process and the customer's own KMS audit log never becomes a transcript of every secret
this product holds. The deployment key is verified at startup and refuses to run under a
mismatched key rather than silently sealing new data half-openable — see README.md's
"Agent enrollment" section for the full reasoning.

### Reproducible, signed release builds
`scripts/`, `.github/workflows/release.yml`. Byte-identical from any directory
(`-trimpath` is what makes that a meaningful claim, not just a coincidence), checked on
every change via `verify-reproducible.sh`, not only at tag time. Tagged releases carry a
signed SLSA provenance attestation. The Windows agent itself is not yet Authenticode-signed
— blocked on EV certificate procurement, an M0 item with a months-long lead time, not an
engineering gap; see [docs/adr/0009-build-integrity.md](../adr/0009-build-integrity.md).

### Stateless, horizontally-scaled replicas
`internal/server/store`. No leader election, no special replica — proven rather than
assumed: `concurrency_test.go` starts workers on a barrier so they collide on purpose and
asserts the invariant, not merely the absence of an error. Audit append uses a per-tenant
advisory lock plus a unique constraint; removing the lock does not corrupt the chain (the
constraint catches it) but most concurrent appends then simply fail, which the test found
by deliberately breaking it.

## Partial

### Disaster recovery beyond backup verification
`-verify` proves a restored database is actually openable — a real, uncommon feature (see
[09-compliance-governance.md](../features/09-compliance-governance.md)) — and stateless
replicas make single-node loss a non-event by construction. `[~]` because the documented
other half is missing: a stated RTO/RPO, and a runbook for the ingest tier itself failing
over, not only the database being restorable.

## Not started

### AWS KMS / Azure Key Vault / PKCS#11 as key-manager backends
`pki.Wrapper` is a two-method interface, and each additional backend is described in the
README as about a day's work — the reason only HashiCorp Vault Transit is implemented is
that claiming a backend before running it against the real service is the kind of
half-support this codebase deliberately avoids, not that the others are hard.

### Helm charts
Compose is the supported deployment path today; there is no cluster available to test a
chart against, and an unrun chart is the kind of half-support that becomes an escalation in
the second week of a real deployment, per README.md's own reasoning for why this is not
built yet.

## Related pillars

- [10-identity-access-administration.md](10-identity-access-administration.md) — the
  tenant boundary this pillar's RLS and encryption protect
- [13-production-readiness-operations.md](13-production-readiness-operations.md) — the
  load-testing and failure-mode gaps this pillar's strong concurrency testing does not yet
  cover
