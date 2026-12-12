# Production readiness & operations

"One-stop" and "solid" are different claims from "feature exists." This pillar is the gap
between a capability being coded and it being something a bank runs unsupervised. Every
item here is verified against the actual code, not assumed — each one names exactly where
the claim was checked.

## Status

| Status | Items |
| --- | --- |
| Shipped | 15 |
| Partial | 1 |
| Not started | 0 |

## Shipped

### Agent doctor

`dssone-agent doctor [-data-dir] [-fix]` (`cmd/dssone-agent/main.go`,
`internal/doctor`). An operator on the machine checks the agent service, the
clock against a reference, and the device certificate. `-fix` re-enables a
disabled or stopped service and turns automatic time on when no time service
is running. It does not set the clock by hand and it does not issue a
certificate. Lines that stay `attention` or `failed` exit 1. Download-site
probes stay off for this command. Queue item 2 in
[ENTERPRISE_PLATFORM.md](../ENTERPRISE_PLATFORM.md).

### Usage and quotas
What a workspace consumes against what the server allows, on one page, with every limit
read from the constant that enforces it rather than restated by hand.

- **`GET /api/v1/usage?days=7|30|90`** (`internal/server/api/usage.go`, any authenticated
  role, auditors included -- the same reasoning `GET /api/v1/license` gives for seats).
  `seats` is live devices against the licence's `seats_max`, or against `tenants.seat_limit`
  when that column exists (checked through `information_schema`, since this schema does not
  carry it), else null. `retention` is the configured event window with the same `is_default`
  flag `GET /api/v1/retention` carries, next to the measured age of the oldest event held.
  `edm` is dataset and fingerprint counts and rows, with a null limit because none exists
  beyond `dataset.MaxRows` per upload. `events_per_day` buckets the window in UTC with a row
  for every calendar day, quiet or not, and counts `would_block` by the dashboard's own rule
  (`verdict in ('block','quarantine')`, enforced or not). `by_channel` is counts per channel.
  `api` is the per-caller throttle `checkAPIRateLimit` applies, with a null peak: the counter
  behind it keeps one window per user and no history. `quotas` is the table below.
- **Which quota limits are real.** Evidence bytes per event (`ingest.MaxEvidenceLen`, 16 KiB),
  events per workspace per minute (`ingest.IngestRateLimitMaxEvents`, 250,000), policy
  bundle size (`bundle.MaxBundleBytes`, 5 MiB) and webhook deliveries per minute per
  destination (`siem.MaxBatchesPerPass` batches every `siem.Interval`, 48/min) are enforced
  and reported from their constants. Events per device per hour, concurrent event cursors
  (one per enabled SIEM destination) and members have no server-side limit; they are
  measured and shown with `limit: null`, `real: false` and state `ok` rather than given a
  number an operator would plan against. A row is `near` from 80 % of its limit and `over`
  at it.
- **What a limit does.** The response says so (`ingest.throttle_drops_events: false`) so the
  page states the true sentence rather than assuming one: a throttled batch is refused with
  `Retry-After` and stays spooled on the endpoint (`internal/server/agentapi/events.go`);
  nothing is acknowledged, so nothing is dropped on the server. The one place events are
  lost is an endpoint whose spool overflows, which Devices reports per machine.
- **`GET /api/v1/usage/export?days=`** returns `events_per_day` as `text/csv`
  (`day,total,would_block`), filename `usage-<N>d.csv`.
- **Store:** `store.UsageFor` (`internal/server/store/usage.go`) is one `InTenant` call over
  tables ingest, enrollment, the indexers and the bundle compiler already write; nothing new
  is collected and there is no migration.
- **Console:** `web/console/src/pages/Usage.tsx` at `/usage`, in the Organization group.
  Range tabs (7 d / 30 d / 90 d), four meters whose bar and border turn amber at 80 % and
  red at 95 %, a stacked daily chart (blue total, red would-block share, axis labels and a
  dashed midline, a title per bar), channel bars on the ordinal ramp, the quota table with
  state badges, and a "Usage report" link to the CSV. Thresholds, axis rounding, bar
  scaling, ramp steps and the filename live in `web/console/src/lib/usage.ts` with tests.
- **Tests:** `internal/server/api/usage_test.go` seeds events across days in both tenants and
  asserts the window, the per-channel counts, the quota limits against the server's
  constants, every role's access, 400 on other ranges, 401 without credentials, and the CSV;
  `internal/server/store/usage_test.go` covers day filling, the per-minute and per-device-
  hour peaks, and tenant isolation.

### Postmortem
`POST /api/v1/status/incidents/{id}/postmortem`, migration `0391_status_postmortem.sql`.
After a status incident is resolved, the platform operator writes what
happened and what changed. The text is at most 4000 characters. An incident
that is still open is refused. The public status page shows the text under
that incident. Response times and support tiers live in
[SUPPORT.md](../SUPPORT.md); the postmortem is the record after resolve, not the SLA.

### Rate limiting
In-process throttles cover the surfaces this binary owns. `docs/ARCHITECTURE.md` still
draws "rate limit" as an API Gateway function deferred outside the repository;
`docs/adr/0003-multi-tenancy.md`'s per-tenant ingest mitigation is enforced here (see
ingest bullet). `POST /api/agent/v1/enroll` is covered (enrollment bullet).

`[x]`. Everything this process can enforce in-process is enforced: login/OTP brute-force,
per-tenant ingest volume, enrollment, OIDC start/callback, every authenticated console
endpoint via `authenticate`, and status-admin writes. API-gateway-wide edge protection
remains infrastructure outside this repository, by design — the same line
`docs/ARCHITECTURE.md` already draws, and `internal/server/agentapi/server.go`'s comment
that the agent listener is not a substitute for rate limiting at the edge. That deferred
half is not a product gap inside this tree; the item ships on the in-process surface.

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
  (`dssone_ingest_throttled_total`) rather than folded into `dssone_events_rejected_total`, which
  means permanently dropped.
- **The same counter, reused for a third caller: `internal/server/agentapi/ratelimit.go`'s
  `checkEnrollRateLimit`, applied to `POST /api/agent/v1/enroll` before the body is
  decoded.** `server.go`'s own comment used to argue this endpoint could not be throttled
  in-process because "an in-process limiter across N replicas gives a number that means
  nothing" -- true of process memory, and stale the moment the login throttle proved a
  Postgres row gives every replica the same count for the same key. Nothing about that
  argument was specific to login; it applies just as well here, so this reuses
  `RecordLoginAttempt` under a new key prefix (`enroll:<client ip>`) rather than inventing
  a fourth counter. 30 attempts per 5 minutes by default -- generous against a real
  bulk-enrollment rollout, tight against a caller guessing enrollment tokens. Refused past
  the limit with 429 and `Retry-After`, the same as login.
- **The same counter again, for the two unauthenticated OIDC endpoints:
  `internal/server/api/oidc.go`'s `checkOIDCRateLimit`, applied to
  `GET /api/v1/auth/oidc/start` and `GET /api/v1/auth/oidc/callback` before either does
  anything else.** Callback always calls `Service.Complete`, which exchanges whatever `code`
  and `state` the caller hands it for a token at the tenant's own identity provider --
  genuine or not, that is a real outbound call this process makes on the caller's say-so, and
  an unthrottled caller could use this endpoint to hammer a customer's IdP with bogus
  exchanges. Start is cheaper once a discovery document is cached
  (`providerCacheTTL` in `internal/server/oidc`) but not free on a cache miss. 20 attempts
  per 5 minutes by default, each -- the same budget login gets, generous against a real
  sign-in's retries. One difference from the other three throttles: refused past the limit
  with a redirect back to the console carrying a readable message
  (`failSignIn`), not a JSON body -- both endpoints are mid-navigation from the identity
  provider when they run, where a raw 429 response is a dead end with no way back, the same
  reasoning `failSignIn`'s own comment already states for every other failure on this path.
- **The same counter again, shared by every other authenticated console endpoint:
  `internal/server/api/ratelimit.go`'s `checkAPIRateLimit`, called from
  `authenticate` (`internal/server/api/middleware.go`) itself, after a session, a
  service-account token, or a bearer credential has already resolved to a principal and
  before `next` runs.** The gap this entry used to name explicitly -- events, incidents,
  policies, devices, users, audit, and everything else `authenticate` guards had no
  throttle of their own. Reuses `RecordLoginAttempt` under a third key prefix
  (`api:<user id>`), keyed on the principal's user id rather than a client IP: every
  session or service-account token one caller holds draws from the same budget, the way a
  user's various tabs or a service account's several tokens are still one caller for this
  purpose. 600 calls per minute by default -- the busiest page polls every 10 seconds
  (`Approvals.tsx`), and opening several pages or tabs at once fires a burst, so this bounds
  a runaway client or a stolen credential being hammered through the API, not interactive
  use. Unlike the other four, this one is wired into the middleware rather than any one
  handler, so a new authenticated endpoint is covered automatically rather than needing its
  own opt-in call.
- **Fails open on a store error.** A rate limiter that fails closed on a database hiccup
  turns a transient outage into a lockout, an ingest loss, or every agent in the fleet
  failing to enroll for every legitimate caller/tenant, which is a worse outcome than a few
  unthrottled requests during that same outage. True of the login, ingest, enrollment,
  OIDC, and general API throttles alike.
- **The same counter once more, for the status page's incident writes:
  `statusAdminOr401` (`internal/server/api/status.go`) throttles `POST /api/v1/status/incidents`
  and `POST /api/v1/status/incidents/{id}/updates` per source (`status:<client ip>`) on the
  budget `platformAuthorized` gives the account operations, 20 per 5 minutes, before the
  constant-time compare of the bearer token against `-status-admin-token`.** Past it, 429
  with `Retry-After` even for the right token; another source is unaffected. A
  platform-level secret that could be guessed at line rate was weaker than the one that
  was generated.
- **Where a request comes from is decided once, by `-trusted-proxies`
  (`Options.TrustedProxies`, `internal/server/api/clientip.go`).** Comma-separated CIDRs
  naming the load balancers and reverse proxies in front of this process; a bare address
  counts as a /32 or /128, a typo fails startup. `clientIP` is resolved in middleware for
  every request: when the direct peer is not in a trusted range, the peer *is* the client
  and `X-Forwarded-For` is ignored entirely; when it is, the header's hops are walked from
  the right and the first that is not itself a trusted proxy is the client -- whatever the
  client wrote to its left is not believed. Unset, nothing is trusted and the peer is
  always the client, which is right for a process exposed directly and the safe default
  for one whose operator has not said otherwise; the server logs that at startup. Still
  never an authorisation signal: it keys the per-source throttles and labels the session
  list, nothing more. Two of those throttles no longer rest on it alone: the break-glass
  recovery lockout is also counted per `(tenant, email)`, and the sign-up code verify is
  also counted per sign-up id, so a caller who can rotate the header -- or who is behind
  a proxy that has not been named -- gets the same three or ten tries at one target, not
  three or ten per address. The enroll and OIDC throttles, unauthenticated by definition,
  have only `clientIP`; the ingest throttle's key is the tenant id from the client
  certificate and the general API throttle's a principal id, so neither depends on it.
- **The IP allow-list's save path flags that same configuration.** An allow-list
  save that arrives with `X-Forwarded-For` from a peer that is not in
  `-trusted-proxies` means the server is seeing the load balancer's address, not
  the users' behind it: the self-lockout check would have passed against the
  balancer, so a list that excludes it admits or blocks the balancer -- and
  through it, everyone. `PUT /api/v1/security/identity` therefore refuses such a
  list outright (`400 untrusted_forwarded_peer`, `internal/server/api/identity.go`)
  and answers every read and save on that path with `untrusted_forwarded_peer`,
  which the console's Sign-in security card turns into a warning banner: set
  `-trusted-proxies` to the proxy's addresses (repository variable
  `DSSONE_TRUSTED_PROXIES` on the hosted service) to manage real client IPs.
- **Not covered:** the enrollment-token exchange (`/enroll`, agent-side, deferred to
  infrastructure by design as above) and the device-facing agent API in
  `internal/server/agentapi` beyond ingest and enroll (each covered individually, above) --
  these six throttles are brute-force, noisy-neighbour, and now general-abuse protection for
  what runs in this process, not the gateway-level control the architecture diagram draws.
- Tested end to end: role- and store-level tests for the fixed-window counter including
  the window-boundary edge and independence between keys, dedicated concurrency tests
  (`internal/server/store/concurrency_test.go`) proving concurrent attempts against one
  key -- and concurrent ingest volume against one tenant -- are counted without a lost
  update, and API-level tests proving each throttle actually refuses past the limit, sets
  `Retry-After`, and does not let one throttled source (or tenant, or caller) block a
  different one -- `internal/server/api/oidc_test.go`'s own pair check the redirect-based
  refusal rather than a JSON body, since Start and Callback are navigations, not XHR calls,
  and `internal/server/api/apiratelimit_test.go` checks the general throttle shares one
  budget across different endpoints and applies to a service-account token the same way it
  does a session.

### Disclosed vulnerability-reporting process
[SECURITY.md](../../SECURITY.md). Points a reporter at GitHub's private advisory flow
rather than a public issue, states a 5-business-day acknowledgement target and a 90-day
coordinated-disclosure window, and names tenant isolation
(`internal/server/store/isolation_test.go`'s own assertions) as the one class of finding
this project treats as most severe regardless of how it is reached.

`[x]` for the disclosure process. Independent third-party audit remains a separate
partial under
[09-compliance-governance.md](09-compliance-governance.md#independent-security-audit-and-a-disclosed-vulnerability-reporting-process);
SECURITY.md says so in its closing section rather than letting the file's existence imply
an audit has happened. Support severity for a live isolation break is cross-linked from
[SUPPORT.md](../SUPPORT.md).

### End-to-end smoke test
`make e2e` (`e2e/run.sh`, documented in `e2e/README.md`) runs the real `dssone-server` against
a local PostgreSQL seeded through the store package, serves the real console build, and
drives it in a headless Chromium: sign-in through the development token, every sidebar
route in both colour schemes with a screenshot each, and three write-through flows
(resolve an incident with a note, retire a device and find it in the audit log, create and
disable a service account), each confirmed against the API afterwards. A 404 from the API
is reported as a warning rather than a failure, so a page merged ahead of its endpoint is
visible without blocking the run. This is the check the unit suites cannot make -- that
`web/console/src/lib/api.ts` and `internal/server/api/server.go` agree -- and it is the
step to run before and after merging a wave of branches.

`[x]`. `.github/workflows/e2e.yml` runs `make e2e` as its own workflow (Postgres 18
service, Playwright Chromium, console `npm ci`) on push to `main`, pull requests, a weekly
schedule, and `workflow_dispatch`. Deliberately not part of `make test-ci`: a Chromium
failure must not read as a tenant-isolation miss. A run still takes several minutes,
mostly pacing under the per-user API rate limit.

### SLA, support tiers, and an incident-communication process
[SUPPORT.md](../SUPPORT.md). SaaS response targets by severity (Sev-1 through Sev-4),
Community / Standard / Priority tiers, and the platform incident-communication path:
detect via live `/api/v1/status` probes, declare and update with the status-admin API,
resolve, then postmortem (`POST /api/v1/status/incidents/{id}/postmortem`, shipped above).
Customer-tenant DLP case SLAs remain the in-product timers in
[05-incident-response-risk.md](05-incident-response-risk.md). Vulnerability reporting stays
in [SECURITY.md](../../SECURITY.md), cross-linked from SUPPORT so an isolation break is
both a Sev-1 ops event and a coordinated-disclosure clock.

### Dependency and supply-chain scanning
Eight direct Go dependencies is a real, deliberate discipline, stated repeatedly across ADRs
and the air-gap install docs — fewer things to vendor, scan, and get change-board approval
for in a bank's private edition. ADR-0009's "What is still missing" named the gap by name:
"no dependency review or SBOM... no scheduled vulnerability scan." All three are now real.

- **`.github/workflows/vulnerabilities.yml`.** A `govulncheck` job against the Go module
  graph (call-graph based: a vulnerable function nothing in this binary calls does not fail
  the build) and one `npm audit --audit-level=high` job each for the console and extension's
  independent npm trees -- three dependency surfaces, three jobs, rather than one job that
  only ever looked at whichever tree came first. Runs on every push and pull request like
  the rest of CI, plus a weekly schedule of its own: a CVE can be published against a
  dependency this repo pinned months ago, with nothing in any diff to trigger a run, so
  `vulnerabilities.yml` is a separate file from `ci.yml` specifically so that weekly run
  does not also re-run the Postgres suite, the Windows cross-build, and the console and
  extension builds for no reason connected to a dependency scan.
- **`make vulncheck`.** The same command the CI job runs, so a red run is reproducible on a
  laptop. Installs `govulncheck` with the toolchain `go.mod` pins, read from `go.mod` rather
  than hardcoded a second time -- the same reasoning `go-version-file: go.mod` exists for
  elsewhere in this repo's CI. Left to its own default toolchain selection, `go install`
  resolves an external tool's *own* minimum Go version against whatever toolchain is already
  on the machine, which can be older than what this module is pinned to and unable to parse
  this module's stdlib-version-gated syntax -- found by running the scan locally in a
  toolchain-mismatched environment and watching package loading fail before any scan ran.
- **`.github/dependabot.yml`: removed 2026-11-28** at the owner's request. It used to open a
  reviewable PR for each version bump across `gomod`, both npm lockfiles and the third-party
  Actions. Bumps are now made by hand, and the `vulnerabilities.yml` scans above still catch
  disclosed CVEs in pinned dependencies.
- **`make sbom` and `scripts/build-release.sh`.** CycloneDX 1.6 over the Go module graph
  (`cyclonedx-gomod`, installed with the same toolchain-pinning reasoning as `vulncheck`
  above), written to `dist/sbom.json` on every release build and shipped with it —
  `release.yml` already publishes everything under `dist/*` and now also attests it under
  SLSA provenance alongside the binaries. Generated *after* `SHA256SUMS` is written and
  excluded by name from `scripts/verify-reproducible.sh`'s byte-for-byte comparison: a
  CycloneDX document legitimately carries its own generation timestamp and a per-invocation
  `serialNumber` (a UUID with no meaning beyond uniqueness), and forcing those to match
  across two independent builds would mean faking them, not making the build more
  reproducible.
- **`make console-sbom`, the same idea for the console's npm tree.** CycloneDX 1.6 via
  `@cyclonedx/cyclonedx-npm`, run against the exact `npm ci` install the console build step
  in `release.yml` already resolves — no separate resolve step to drift from what actually
  ships — and written to `dist/console-sbom.json`, published and attested the same way as
  the Go one. Not part of the reproducibility gate: the console bundle itself already isn't
  (see [11-platform-deployment.md](11-platform-deployment.md)), so neither is its SBOM.
  **`make extension-sbom`** closes the third tree: CycloneDX 1.6 over `web/extension`'s
  npm install, written to `dist/extension-sbom.json`, published and attested on every
  release the same way as the console SBOM — even when `DSSONE_EXTENSION_KEY` is unset and
  no CRX ships, so the dependency claim does not depend on the signing secret. A combined
  SBOM across all three ecosystems in one document remains future work; three of three now
  ship one each.
- **Confirmed against real output, not just assumed to work:** `govulncheck` ran for real in
  CI against this dependency graph during this work (not merely against a hypothetical), and
  found two real, then-unpatched CVEs in indirect dependencies
  (`golang.org/x/crypto`, `github.com/moby/go-archive`), which were fixed with a targeted
  version bump. An earlier version of this entry called that "not independently verified in
  this environment" because `vuln.go.dev` was unreachable from the sandbox this work was
  originally drafted in; that caveat is now stale, not the scanner — the claim has since been
  checked against a real CI run with real findings, not only reasoned about.

### Failure-mode testing beyond concurrency
The concurrency suite is genuinely strong: real, mutation-tested proof that specific race
conditions are handled correctly, not merely untested. Two of the three failure modes this
entry originally named as untested turned out, on inspection, to already have coverage or
to be straightforward to add honestly:

- **Clock skew across replicas** was already tested, not merely mitigated: this entry's
  own earlier text claimed nothing exercised `greatest(clock_high_water, $1)` in
  `internal/server/store/deployment.go` against a deliberately skewed replica, but
  `TestTheClockHighWaterSurvivesConcurrentStamps`
  (`internal/server/store/concurrency_test.go`) already does exactly that — eight
  concurrent replicas stamping wildly different times, asserting the furthest-forward one
  wins — and `TestTheClockHighWaterOnlyMovesForward`
  (`internal/server/licensing/licensing_test.go`) covers the same property sequentially.
  The claim of a gap here was stale, not the code.
- **A lost connection to the database mid-write** — the closest a single test binary gets
  to either "the API/ingest tiers partitioned from Postgres" or "the disk it runs on fills
  up" without faking a filesystem or a network, since from `ingest.Service`'s own
  perspective both failures look identical: a write that does not return.
  `TestIngestFailsClosedWhenStorageIsUnreachable`
  (`internal/server/ingest/ingest_test.go`) opens a second, throwaway connection pool onto
  the same test database, confirms it works, closes it out from under a running
  `ingest.Service`, and asserts the batch is refused with an error and no acknowledgement
  -- proving the intent `Service.Ingest`'s own comment already stated ("a storage failure
  is ours, not the agent's... the agent keeps the event spooled and tries again") actually
  holds, not merely reads well. Mutation-tested: swallowing the storage error and
  acknowledging the event anyway makes the test fail, confirming it depends on the real
  failure-closed behaviour rather than passing regardless.
- **The same loss on the other tier's read path, not just the ingest tier's write path.**
  `TestConsoleAPIFailsClosedWhenStorageIsUnreachable`
  (`internal/server/api/failure_test.go`) opens the same kind of throwaway pool onto a
  live `*api.Server`, confirms `GET /api/v1/events` works, closes the pool out from under
  it, and asserts the request now fails with 500 and an error body — not a 200 with an
  empty `events` array, which is what a database outage silently degrading to "there is no
  history" would look like to an analyst's dashboard. `handleListEvents`'s existing
  `s.fail(w, r, err)` path already did this correctly; this proves it, the same way the
  ingest test proves `Service.Ingest`'s comment rather than trusting it. Mutation-tested:
  swallowing the storage error and returning an empty slice instead makes the test fail
  with exactly the failure it exists to catch (`status 200, want 500`, body
  `{"events":[]}`).

`[x]`. From this process's perspective, a lost DB connection, a mid-write storage
error, and a disk-full refusal are the same failure class: the write or query does not
return success, ingest refuses acknowledgement (agent keeps the spool), and the console
API returns 500 rather than an empty success body — proven by
`TestIngestFailsClosedWhenStorageIsUnreachable` and
`TestConsoleAPIFailsClosedWhenStorageIsUnreachable`. An actual multi-process network
partition or a physical ENOSPC injected below Postgres is infrastructure/chaos testing
outside this binary; inventing a fake filesystem here would not prove more than the closed
pool already does.

### Documented capacity and load-test results
`docs/ARCHITECTURE.md` states scaling targets and deliberately splits the control plane
into two independently-scaled tiers (API and ingest) for exactly this reason, but nothing
measured either tier until now. Two benchmarks, one per tier, both run with `make loadtest`:

- `BenchmarkIngestThroughput` (`internal/server/ingest/loadtest_test.go`) drives concurrent
  100-event batches — the same batch size `docs/AGENT_PROTOCOL.md` §2 has every real agent
  use, not a synthetic one-event rate no agent sends — straight into `ingest.Service`
  against a real Postgres, and reports events/sec. Two runs on this repository's own
  4-vCPU, default-configuration development sandbox landed at 3,755 and 4,150 events/sec.
  In-process: no HTTP handler, no mTLS handshake, no network in the measured path.
- `BenchmarkConsoleEventsList` (`internal/server/api/loadtest_test.go`) closes that gap for
  the other tier: concurrent `GET /api/v1/events` requests through the real `*api.Server`,
  its real bearer-token middleware, and its real JSON response, against a tenant seeded
  with 500 events — a page an analyst's dashboard would actually read, not an empty table.
  Two runs landed at 1,577 and 1,613 requests/sec on the same sandbox.

`[x]` for the reproducible benchmark suite (`make loadtest`). The sandbox rates above are
a floor measured on untuned shared hardware — not repeated elsewhere as a capacity
promise, and not validated on production-shaped hardware. Operators compare their own
tuned runs against that floor; inventing a bank-sized ceiling from this sandbox would be
the same overclaim the DR entry refuses for RTO/RPO.
The concurrency suite (`internal/server/store/concurrency_test.go`,
[11-platform-deployment.md](11-platform-deployment.md)) remains the answer to a different
question, correctness under contention, not throughput.

### Point-in-time recovery with a measured drill
Added December 2026 (PRD 25, 28). WAL archiving to S3, GCS or a separate disk, a restore
script, and a CI drill that measures RPO and RTO and fails above the SLO
([runbooks/pitr.md](../runbooks/pitr.md)). Replication and HA failover are documented, not
automated; there is no region failover.

### Two-person release and migration approval, release channels
Added December 2026 (PRD 26, 31). Releases publish only after a protected environment's
approval; deploys with migrations need a second environment and show the migration diff
first (an edited existing migration fails the job). Stable and beta channels per workspace;
API deprecations announced in headers and `GET /api/v1/deprecations`.
[runbooks/release-approval.md](../runbooks/release-approval.md).

### Idempotency, circuit breakers, feature flags, job queue
Added December 2026 (PRD 23, 24). `Idempotency-Key` on every state-changing request;
breakers around every outbound integration and key manager; operator feature flags; a
durable job queue with leases, priorities, per-workspace fairness and dead letters, with
queue alerts.

### SLOs and agent budgets gated in CI
Added December 2026 (Part L). Availability 99.9%, RPO 15 minutes, RTO 4 hours, policy
propagation under 5 minutes at p95 ([SLO.md](../SLO.md)); inline decision p95 under 100 ms
per inline channel, and agent CPU and memory budgets, gated in CI. A 100,000-endpoint load
test, soak and chaos tests are not done.

### Self-hosting: sizing, upgrades, support bundles
Added December 2026 (PRD 36, 46). [24-self-hosting.md](24-self-hosting.md).

## Partial

### Data residency / multi-region hosting
The private edition already solves this by letting a customer host anywhere they choose;
the SaaS edition has no per-region deployment story for a customer whose regulator
requires data to stay in a specific jurisdiction.


## Status page

`GET /api/v1/status` is served without sign-in and carries no tenant data: six components,
each probed live and cached for 30 seconds (`internal/server/status`), with 90 days of
history and the incidents an operator has written. The console renders it at `/status`,
reachable signed out, and links to it from the sidebar footer. The same footer shows the
build's version, from `docs/RELEASES.md` embedded in the binary (`GET /api/v1/releases`);
clicking it opens the "What changed" panel, and the unread dot is driven by
`users.last_seen_release` (`GET`/`POST /api/v1/me/releases/seen`).

| Component | Probe | Degraded / outage |
| --- | --- | --- |
| Console | `index.html` under `-console-dir` is readable | missing build is an outage; an API-only replica reports ok with a note |
| Agent API | database ping | > 250 ms degraded, > 2 s or error outage |
| Event ingestion | an insert into `status_samples`, rolled back | same bands as the ping |
| Bundle signing | the bundle service is configured (a sealer is loaded) | not loaded is an outage: nothing can be published |
| Webhooks & SIEM | enabled SIEM and ticketing destinations whose last error is newer than their last success, across every tenant | some failing degraded, all failing outage |
| Sign-in | each configured OIDC issuer's discovery document, through sign-in's own hourly cache | some unreachable degraded, all unreachable outage; email codes keep working either way |

History comes from `status_samples`, written every five minutes by the status service's own
tick (safe on every replica: the key is the minute) and kept 90 days. A day with no samples
is drawn as unknown, never as healthy, and uptime is null until the first sample exists.
Overall is the worst component. One deployment serves one region; `-region "India ·
ap-south-1"` sets the label the page prints, and the page says so rather than offering
tabs for regions this deployment does not run.

**Posting an incident.** Incidents are written by people and are platform-level -- an
incident is a message to every tenant -- so the write endpoints are guarded by
`-status-admin-token` (or `DLP_STATUS_ADMIN_TOKEN`), not by a console role. Unset, they
answer 503 and the server logs that posting is off at start-up. States are
`investigating`, `identified`, `monitoring`, `resolved`; the incident's own state is its
latest update's. Writes are logged at Info with the request id; there is no tenant audit
row because there is no tenant.

```sh
# Open an incident. region defaults to -region; state defaults to investigating.
curl -sS -X POST https://dlp.example.com/api/v1/status/incidents \
  -H "Authorization: Bearer $DLP_STATUS_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"title":"Delayed event writes","state":"investigating",
       "text":"Elevated write latency on the event path. Console may show stale counts."}'
# -> 201 {"id":"<incident id>", ...}

# Add to its timeline and move its state.
curl -sS -X POST https://dlp.example.com/api/v1/status/incidents/<incident id>/updates \
  -H "Authorization: Bearer $DLP_STATUS_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"state":"resolved","text":"Backlog drained. Every delivery was retried in order; no event was dropped."}'
```

Incidents are kept two years and then pruned by the same tick. Email subscriptions are not
built; the page's Subscribe button is disabled and says so.

**Release notes.** Add entries at the top of `docs/RELEASES.md` in the format its own header
documents; `internal/server/releases` refuses an unknown kind or a malformed heading at
test time, so a typo fails `go test ./internal/server/releases/` rather than hiding an
entry from the panel.

## Related pillars

Every other pillar in this catalogue. This one is deliberately cross-cutting rather than
about one capability — it asks "is the rest of this actually production-grade," which is a
question about all thirteen, not a fourteenth feature alongside them.

The operator-facing version of this pillar -- what to check, set and watch before the
service takes real tenants -- is [docs/PRODUCTION_CHECKLIST.md](../PRODUCTION_CHECKLIST.md).
