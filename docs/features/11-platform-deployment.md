# Platform & deployment

The infrastructure every other pillar runs on: multi-tenancy, encryption at rest, release
integrity, and the two deployment models (SaaS and customer-hosted private edition) from
one codebase. This is the pillar with the strongest engineering discipline already behind
it in this repository.

## Status

| Status | Items |
| --- | --- |
| Shipped | 10 |
| Partial | 1 |
| Not started | 0 |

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
`-tenancy single` (a `dssone-server` flag) — not a fork. The single image and the single
agent also carry Endpoint, DLP and the Patcher: one install, three modules, with the patch repo
directory (`-patch-repo-dir` / `DLP_PATCH_REPO_DIR`) as the enable switch and patch off
when it is empty ([ADR-0010](../adr/0010-patch-domain-on-postgres-rls.md),
[ADR-0013](../adr/0013-dssone-naming.md)). The merged deploy manifests and the MSI are
UNVERIFIED on real infrastructure and awaiting CI. Air-gapped install is a real, complete path: images
pinned by digest with `pull_policy: never`, secrets as files rather than environment
variables (`docker inspect` prints environment to anyone in the docker group), migrations
as their own container running under a role the long-running server does not hold. `go test
./deploy` checks the manifests textually against what the binary actually accepts, since
there is no container runtime in CI to check them by running.

That check caught a real gap in this claim, not a hypothetical one:
`airgap/.env.example` did not exist in the repository at all -- swallowed by `.gitignore`'s
own `.env.*` pattern, so it could never survive a commit even after being created -- which
meant INSTALL.md §4's own `cp .env.example .env` step had never worked. Writing the file
surfaced a second gap behind the first: `deploy/bootstrap.sql` created the three application
database roles with the literal password `change-me-in-production` unconditionally, so an
operator's own `DLP_APP_PASSWORD`/`DLP_MIGRATE_PASSWORD`/`DLP_SYSTEM_PASSWORD` in `.env` --
already required by `compose.yml`'s own `${VAR:?set it in .env}` -- never reached the
database the migrate and server containers then tried to authenticate against. Both fixed:
`deploy/bootstrap.sh` (the air-gap manifest's actual `docker-entrypoint-initdb.d` entrypoint
now, `bootstrap.sql` mounted a level down where Postgres's own init-script scanner will not
also run it directly) reads the operator's passwords and hands them to `bootstrap.sql` via
psql's `-v`, which falls back to the same published literal only when nothing supplies one
-- exactly the case `deploy/docker-compose.yml`'s local-dev database and README's manual
`psql -f deploy/bootstrap.sql` walkthrough are in, unchanged and on purpose. Verified end to
end against a real Postgres instance in both configurations, not just by `go test ./deploy`'s
textual checks: a fresh bootstrap with no override still authenticates at the published
default, one given `-v` overrides authenticates only at those values, and the old default no
longer works against it.

That fix carried a third gap of its own, caught only by later actually running the
database-backed suite rather than trusting the manual verification above: `\if`/`\set` and
`:'var'` substitution are psql meta-commands and script-text substitution, performed before
anything reaches the server, and `internal/server/storetest` was bootstrapping every test's
database with a raw `pgx` connection speaking the wire protocol directly -- which cannot
interpret them, so every database-backed test in the repository, `test-isolation` included,
silently skipped locally and would have failed outright under `CI=1`. Fixed by having
`storetest.runBootstrap` shell out to `psql` itself, the same way `bootstrap.sh` and
README's manual walkthrough already invoke this file, rather than re-implementing a second,
partial reader of it.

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
engineering gap; the Phase-6 acquisition-zone Authenticode re-homing is likewise DEFERRED.
See [docs/adr/0009-build-integrity.md](../adr/0009-build-integrity.md).

### Stateless, horizontally-scaled replicas
`internal/server/store`. No leader election, no special replica — proven rather than
assumed: `concurrency_test.go` starts workers on a barrier so they collide on purpose and
asserts the invariant, not merely the absence of an error. Audit append uses a per-tenant
advisory lock plus a unique constraint; removing the lock does not corrupt the chain (the
constraint catches it) but most concurrent appends then simply fail, which the test found
by deliberately breaking it.

### Agent mTLS listener that scales with the tenant count
`internal/server/agentapi/server.go`, `capool.go`. The listener used to hand crypto/tls a
`ClientCAs` pool holding every tenant's issuing CA, and crypto/tls named each of them in
the handshake's CertificateRequest. That list is capped at 65535 bytes by the protocol
itself, so at roughly 700 tenant CAs every handshake failed with `cryptobyte: pending child
length 65596 exceeds 2-byte length prefix` — on a shared control plane, every agent of
every tenant losing the server at once. Found because the agentapi suite failed on a
database that many test runs had filled with tenants, and passed on a fresh one. The
listener now runs `ClientAuth: RequestClientCert` with `ClientCAs` nil, advertises no CA
names, and verifies in `VerifyPeerCertificate` against the one tenant CA whose subject is
the presented leaf's issuer, found in an in-memory index of the trusted CAs (two-minute
refresh, invalidated when a CA is minted, a bounded extra refresh on an unknown issuer so a
tenant created on another replica is not kept waiting). The issuer name only selects the
candidate: the chain must verify against that CA, and the tenant still comes from the CA
that verified it, never from the leaf (ADR-0006). Requests re-verify the presented
certificate against the same index because crypto/tls records no `VerifiedChains` for a
verification it did not run and skips the callback on resumed sessions. The semantics are
unchanged: no certificate still completes the handshake so `/enroll` can run, and a
certificate that does not verify is refused at the handshake. The suite now builds a
listener with 700 tenant CAs and handshakes through it, and asserts that the
CertificateRequest names no acceptable CAs.

### First-run onboarding
`internal/server/api/onboarding.go`, `internal/server/store/onboarding.go`,
`web/console/src/pages/Onboarding.tsx`, `web/console/src/lib/onboarding.ts`. A new
workspace's first checklist is derived from what it has actually done. There is no
progress table.

`GET /api/v1/onboarding` returns the six welcome rows, then two facts shown inside
them. The five that hold completion back are: a verified email domain, a second
console user or an open invitation, a device that has checked in, a published policy
bundle, and one workspace notification route. Connecting a SIEM or a ticketing
destination is optional. The first event and the enforcement mode are reported and
do not hold completion back. `complete` is those five rows done.

`POST /api/v1/onboarding/dismiss` records "not now" for the caller only and keeps
the first timestamp. `POST /api/v1/onboarding/restore` clears it. Both write an
audit row. The `/welcome` page polls every five seconds while it is waiting on a
device, and every thirty otherwise. An owner or admin is sent there from `/` once
per browser session until the checklist is complete or dismissed. The step order,
the poll interval and that redirect are functions in `lib/onboarding.ts` with tests.

### Disaster recovery beyond backup verification
`-verify` proves a restored database is actually openable — a real, uncommon feature (see
[09-compliance-governance.md](../features/09-compliance-governance.md)) — and stateless
replicas make single-node loss a non-event by construction.
[docs/runbooks/disaster-recovery.md](../runbooks/disaster-recovery.md) now writes that down
as an actual procedure: what is and is not at risk, the `/healthz` vs `/readyz` distinction
and what to alert on, restart steps, and the restore-from-backup sequence
(`-verify`, then `-accept-kek-change` only for a permanently lost key). It also corrects a
premature assumption in this entry's own earlier wording: a runbook "for the ingest tier
itself failing over" presupposes a separately deployed ingest tier. `-role ingest` is now
implemented (`cmd/dssone-server/main.go`, `role.go`) and the deploy manifests ship it as an
optional, off-by-default service, so that tier can be run and failed over — but the default
deployment, air-gap bundle included, is still a single `-role=combined` process that does
everything. The runbook is written for that process, and notes that its failure modes apply
unchanged to a separately deployed ingest replica.

The runbook's "A drill has actually been run" section is no longer hypothetical: backup,
total loss (a real `DROP DATABASE`, not a simulation), restore, `-verify`, and the process
serving real restored data back over the real console API were all exercised for real once,
plus a second run confirming `-verify` genuinely catches a wrong `DLP_CA_KEK` rather than
just claiming to. This is what the procedure being *correct*, not merely written down, looks
like verified.

`[x]` for the procedure and the verified drill. RTO and RPO stay operator-measured on
their own hardware and data volume — the sandbox drill deliberately refuses to mint a
timed promise from a handful of rows on shared hardware, which is the same discipline
this catalogue uses elsewhere. The runbook states what the drill does and does not
establish rather than inventing a figure.

### Key managers: Vault, AWS KMS, Azure Key Vault, Google Cloud KMS
Vault Transit remains the default (`DLP_KMS_*` with `_BACKEND` unset or `vault`).
**AWS KMS** is implemented (`internal/server/kms/aws.go`): pure HTTP + SigV4, no SDK,
`DLP_KMS_BACKEND=aws` with `_REGION`, `_KEY`, `_ACCESS_KEY_ID` / `_SECRET_ACCESS_KEY`
(or `_*_FILE`), optional `_ENDPOINT` for LocalStack. httptest-tested round-trip, denied vs
unavailable, and Name() leaks no credential. Wire-up is `kmsSealer` in
`cmd/dssone-server/main.go`. Azure Key Vault and Managed HSM (`DLP_KMS_BACKEND=azure`)
and Google Cloud KMS (`gcp`) followed in December 2026 (5961855a), each over REST and behind
a circuit breaker. There is deliberately no in-process PKCS#11 provider (it needs cgo); a
PKCS#11-only HSM is reached through Vault. See [deploy/HSM.md](../deploy/HSM.md).

### Helm chart and appliance
Added December 2026 (36). `deploy/helm/dssone` (combined or split, migrate Job as a hook,
default-deny NetworkPolicy, values for small to 100k+) and the one-VM appliance. See
[24-self-hosting.md](24-self-hosting.md), [deploy/helm.md](../deploy/helm.md) and
[deploy/appliance.md](../deploy/appliance.md).

## Partial

### Run against live services
The Helm chart is linted and rendered in CI but has not been installed on a live cluster by
the project, and no key-manager backend has had a live wrap and unwrap against a customer's
key. Treat the first install as the test.

## Related pillars

- [10-identity-access-administration.md](10-identity-access-administration.md) — the
  tenant boundary this pillar's RLS and encryption protect
- [13-production-readiness-operations.md](13-production-readiness-operations.md) — the
  load-testing and failure-mode gaps this pillar's strong concurrency testing does not yet
  cover
