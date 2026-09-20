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
deferred to infrastructure outside this repository, and unchanged by what follows: agent
enrollment is still exactly that.

Still `[~]`, not `[x]`: the ADR's per-tenant ingest limit and API-Gateway-wide protection
are not built, and this only ever covered one endpoint. What moved is the sharper half of
the console gap -- `POST /api/v1/session` previously had no brute-force protection at all,
which the earlier text on this line called out by name.

- **`internal/server/store/ratelimit.go` + `internal/server/api/ratelimit.go`.** A fixed
  window per key, one atomic upsert (`insert ... on conflict do update`, the same
  atomicity `EstablishDeployment`'s insert-if-absent and `PutComplianceSnapshot`'s unique
  constraint already lean on), keyed on `clientIP` and applied to `handleCreateSession`
  before the body is even decoded. 20 attempts per 5 minutes by default, generous on
  purpose -- this throttles brute force, not ordinary use, and a limit an analyst can trip
  by mistyping a token twice is a limit that gets disabled at the first support ticket.
  Refused past the limit with 429 and a `Retry-After` header.
- **Fails open on a store error.** A rate limiter that fails closed on a database hiccup
  turns a transient outage into a lockout for every legitimate sign-in, which is a worse
  outcome than a few unthrottled requests during that same outage.
- **The honest limit, stated rather than hidden: `clientIP` is `X-Forwarded-For` when
  present**, and that header is client-controlled unless a trusted proxy rewrites it. Run
  behind nothing, a caller can spoof a fresh key on every request and this throttle does
  not see them; run behind the edge layer `docs/ARCHITECTURE.md` already draws rate
  limiting as belonging to, it is a real per-source bound. Either way it is one more
  layer, not a claim that credential guessing against this endpoint is solved.
- **Not covered:** the enrollment-token exchange (`/enroll`, agent-side, deferred to
  infrastructure by design as above), every other console endpoint, and the ADR's
  per-tenant ingest limit -- this is one endpoint's brute-force protection, not the
  gateway-level control the architecture diagram draws.
- Tested end to end: role- and store-level tests for the fixed-window counter including
  the window-boundary edge and independence between keys, a dedicated concurrency test
  (`internal/server/store/concurrency_test.go`) proving concurrent attempts against one
  key are counted without a lost update, and API-level tests proving the throttle actually
  refuses past the limit, sets `Retry-After`, and does not let one throttled source block
  a different one.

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
