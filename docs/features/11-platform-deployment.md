# Platform & deployment

The infrastructure every other pillar runs on: multi-tenancy, encryption at rest, release
integrity, and the two deployment models (SaaS and customer-hosted private edition) from
one codebase. This is the pillar with the strongest engineering discipline already behind
it in this repository.

## Status

| Status | Items |
| --- | --- |
| Shipped | 6 |
| Partial | 2 |
| Not started | 2 |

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

## Partial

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

Still `[~]`, not `[x]`: no stated RTO or RPO. That drill ran against a toy database on
shared sandbox hardware — a handful of rows, milliseconds end to end — deliberately not the
representative data volume and hardware a real timed-recovery promise needs. Writing a
number from it would be exactly the kind of unverified claim this project's compliance
philosophy disciplines against elsewhere, so the runbook says explicitly what this drill
does and does not establish rather than inventing a plausible-sounding figure from it.

### First-run onboarding
`internal/server/api/onboarding.go`, `internal/server/store/onboarding.go`,
`web/console/src/pages/Onboarding.tsx`, `web/console/src/lib/onboarding.ts`. A new
tenant's first ten minutes, as a checklist the console derives rather than stores.

`GET /api/v1/onboarding` (every role) returns `{complete, dismissed, mode, steps}`. Each
step is `{id, done, detail, optional?}`, in the order the console walks them:
`install_agent` (a live device has heartbeated), `publish_bundle` (a policy bundle row
exists), `first_event` (an event has been ingested; the count is capped at 10,000),
`enforcement_mode` (optional: any live device in enforce with the kill switch off; `mode`
is `monitor` otherwise), `invite_team` (two or more enabled human users, or a pending row
in an `invitations` table when one exists — probed through `information_schema` so the
query is correct whether or not that feature is present), `siem_or_ticketing` (optional:
any destination). `complete` is every non-optional step done. Every count is one
transaction over the tables that already hold the fact; there is no progress table.

`POST /api/v1/onboarding/dismiss` (every role) sets `users.onboarding_dismissed_at`
(0057_onboarding.sql, `add column if not exists`) for the caller only, keeps the first
timestamp on a repeat, and writes `onboarding.dismiss` to the audit log.

The console's `/welcome` page shows the four non-optional steps as a stepper and polls
every five seconds while the step in view is waiting on the fleet (the first heartbeat
after a token was minted there, the first event once the bundle is out) and every thirty
otherwise; `App.tsx` sends an owner or admin from `/` to it once per browser session (a
`sessionStorage` flag) when the server says the tenant is neither complete nor dismissed
by that person, and the same one `GET /api/v1/onboarding` answer tells the sidebar whether
to list "Get started" at all (`lib/nav.ts`'s `showsItem`: gone once complete or dismissed).
The rules — step order, next-step selection, locking, the poll interval, the redirect — are
plain functions in `lib/onboarding.ts` with vitest coverage, as are the three starter
policies the page creates through the ordinary policies API.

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
