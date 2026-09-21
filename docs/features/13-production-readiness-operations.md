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
Verified partially present where the architecture diagram and an ADR both claim it exists.
`docs/ARCHITECTURE.md` draws "rate limit" as an API Gateway function, which still does not
exist in this repository -- that half is deferred to infrastructure outside it, by design.
`docs/adr/0003-multi-tenancy.md`'s "per-tenant ingest rate limits", the mitigation named for
a noisy tenant sharing a database with everyone else, now does: see the ingest bullet below.
`internal/server/agentapi/server.go`'s own comment says the agent listener "is not a
substitute for rate limiting at the edge" — the per-tenant ingest throttle does not change
that; it bounds one tenant's aggregate load on shared infrastructure, not the gateway-level
protection the architecture diagram draws. Agent enrollment is still exactly that gap.

Still `[~]`, not `[x]`: API-Gateway-wide protection is not built, and the enrollment-token
exchange remains uncovered. What has moved since the line above was first written is both
`POST /api/v1/session` gaining brute-force protection where it had none, and the ADR's
per-tenant ingest limit going from a stated mitigation to enforced code.

- **`internal/server/store/ratelimit.go` + `internal/server/api/ratelimit.go`.** A fixed
  window per key, one atomic upsert (`insert ... on conflict do update`, the same
  atomicity `EstablishDeployment`'s insert-if-absent and `PutComplianceSnapshot`'s unique
  constraint already lean on), keyed on `clientIP` and applied to `handleCreateSession`
  before the body is even decoded. 20 attempts per 5 minutes by default, generous on
  purpose -- this throttles brute force, not ordinary use, and a limit an analyst can trip
  by mistyping a token twice is a limit that gets disabled at the first support ticket.
  Refused past the limit with 429 and a `Retry-After` header.
- **The same counter, generalised to bound work instead of tries:
  `internal/server/store/ratelimit.go`'s `RecordIngestVolume` and
  `internal/server/ingest/service.go`'s `checkIngestRateLimit`.** Login counts *attempts*
  -- one call is one unit, whatever it contains -- but a noisy tenant's risk is *events*,
  so a batch of a hundred spends a hundred units of the same per-tenant rolling window
  (`login_rate_limits`, keyed `ingest:<tenant id>`). 250,000 events per minute by default,
  deliberately generous against agents that already batch at 100 events / 1 MB every 30
  seconds per `docs/AGENT_PROTOCOL.md` §2 -- this bounds a compromised, misconfigured, or
  retry-storming fleet, not a fleet that is simply large. A batch over budget is refused
  with 429 and `Retry-After` (`internal/server/agentapi/events.go`) but, unlike a rejected
  event, never acknowledged: the whole batch stays spooled on the agent and is retried once
  the window rolls over, the same as a storage failure, and is counted on its own metric
  (`dlp_ingest_throttled_total`) rather than folded into `dlp_events_rejected_total`, which
  means permanently dropped.
- **Fails open on a store error.** A rate limiter that fails closed on a database hiccup
  turns a transient outage into a lockout or an ingest loss for every legitimate
  caller/tenant, which is a worse outcome than a few unthrottled requests during that same
  outage. True of both the login and the ingest throttle.
- **The honest limit, stated rather than hidden: `clientIP` is `X-Forwarded-For` when
  present**, and that header is client-controlled unless a trusted proxy rewrites it. Run
  behind nothing, a caller can spoof a fresh key on every request and this throttle does
  not see them; run behind the edge layer `docs/ARCHITECTURE.md` already draws rate
  limiting as belonging to, it is a real per-source bound. Either way it is one more
  layer, not a claim that credential guessing against this endpoint is solved. The ingest
  throttle has no equivalent weakness -- its key is the tenant id from the client
  certificate, not a header a caller controls.
- **Not covered:** the enrollment-token exchange (`/enroll`, agent-side, deferred to
  infrastructure by design as above) and every other console endpoint -- these two
  throttles are brute-force and noisy-neighbour protection for specific paths, not the
  gateway-level control the architecture diagram draws.
- Tested end to end: role- and store-level tests for the fixed-window counter including
  the window-boundary edge and independence between keys, dedicated concurrency tests
  (`internal/server/store/concurrency_test.go`) proving concurrent attempts against one
  key -- and concurrent ingest volume against one tenant -- are counted without a lost
  update, and API-level tests proving each throttle actually refuses past the limit, sets
  `Retry-After`, and does not let one throttled source (or tenant) block a different one.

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
