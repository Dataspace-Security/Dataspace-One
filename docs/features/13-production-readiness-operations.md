# Production readiness & operations

"One-stop" and "solid" are different claims from "feature exists." This pillar is the gap
between a capability being coded and it being something a bank runs unsupervised. Every
item here is verified against the actual code, not assumed — each one names exactly where
the claim was checked.

## Status

| Status | Items |
| --- | --- |
| Shipped | 0 |
| Partial | 1 |
| Not started | 6 |

## Partial

### Rate limiting
Verified absent where the architecture diagram and an ADR both claim it exists.
`docs/ARCHITECTURE.md` draws "rate limit" as an API Gateway function, and
`docs/adr/0003-multi-tenancy.md` states "per-tenant ingest rate limits" as a mitigation for
a noisy tenant sharing a database. Neither exists in code.
`internal/server/agentapi/server.go`'s own comment says the agent listener "is not a
substitute for rate limiting at the edge" — meaning there is none in-process, by design,
deferred to infrastructure outside this repository. The console API
(`internal/server/api`) has no rate limiting at all: `POST /api/v1/session` and `/enroll`
have no brute-force protection. `[~]` rather than `[ ]` because the agent side at least
documents the gap and names where it expects the mitigation to live; the console side does
not even do that.

## Not started

### Dependency and supply-chain scanning
Eight direct dependencies is a real, deliberate discipline, stated repeatedly across ADRs
and the air-gap install docs — fewer things to vendor, scan, and get change-board approval
for in a bank's private edition. But nothing in `.github/workflows/` runs `govulncheck`, a
Dependabot equivalent, or generates an SBOM against those eight dependencies or their
transitive closure. A small dependency surface and a continuously scanned one are different
claims, and only the first is currently true.

### Documented capacity and load-test results
`docs/ARCHITECTURE.md` states scaling targets and deliberately splits the control plane
into two independently-scaled tiers (API and ingest) for exactly this reason. No benchmark
suite or load-test result backs a specific number today. The concurrency suite
(`internal/server/store/concurrency_test.go`,
[11-platform-deployment.md](11-platform-deployment.md)) proves correctness under
contention — a different and already well-covered claim from throughput at scale.

### Failure-mode testing beyond concurrency
The concurrency suite is genuinely strong: real, mutation-tested proof that specific race
conditions are handled correctly, not merely untested. Not tested by the same rigor: a
network partition between the API and ingest tiers, the database running out of disk
mid-write, or clock skew across replicas. `greatest(clock_high_water, $1)` in
`internal/server/store/deployment.go` is the one place a skew mitigation is visible in
code — a stale replica cannot wind the licence clock backwards — but nothing exercises it
against a deliberately skewed replica the way the concurrency suite deliberately collides
workers on a barrier.

### Data residency / multi-region hosting
The private edition already solves this by letting a customer host anywhere they choose;
the SaaS edition has no per-region deployment story for a customer whose regulator
requires data to stay in a specific jurisdiction.

### Independent security audit and a disclosed vulnerability-reporting process
No `SECURITY.md` in the repository, no stated penetration-test cadence, no public
disclosure policy. The kind of evidence a bank's own procurement security review asks for
before this product's own Compliance Center
([09-compliance-governance.md](09-compliance-governance.md)) becomes relevant to them at
all — a prerequisite gap, not a peer of the others in this pillar.

### SLA, support tiers, and an incident-communication process
A status page, a defined response time by severity, a postmortem practice, for the SaaS
edition specifically. Entirely an operational and commercial commitment, not code, and
listed here rather than silently assumed so it is a known gap instead of a discovered one.

## Related pillars

Every other pillar in this catalogue. This one is deliberately cross-cutting rather than
about one capability — it asks "is the rest of this actually production-grade," which is a
question about all thirteen, not a fourteenth feature alongside them.
