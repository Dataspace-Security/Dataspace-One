# Implementation Plan — Stage 2: ingest as a real, independently-runnable role

Branch: `phase1-rename-unify` (stacks on Stage 1; no new branch/worktree).
Environment: locked-down Windows, NO Go toolchain / make / Docker; source edits via
file tools + Python only. **Nothing here can be built or tested locally — every
verification is deferred to CI** (`make test-ci` = `CI=1 go test -race -count=1 ./...`,
`go vet ./...`, `make vet-windows`, and `go test ./deploy` for the manifest invariants).
A clean diff is not a green build.

## Design decisions (made here, grounded in the code)

1. **Role split by construction, not by a new package.** `run()` in
   `cmd/dssone-server/main.go` is one ~450-line function that builds every service and
   today refuses any role but `api` (`if cfg.role != "api" { return ...not implemented
   yet }`, line ~237). Decision: keep one `run()` that resolves the role once, then gate
   each construction/goroutine block by role, rather than splitting into three entrypoints.
   Rationale: the api and combined roles must stay byte-for-byte behaviourally identical to
   today (combined == current everything-in-one), so the safest change is to add
   `role.ServesConsole()` / `role.RunsIngest()` guards around the existing blocks, not to
   move code into new packages where a subtle reordering could change startup semantics.
   The three roles are: `api` (console/admin/superadmin/read + the background workers that
   serve them), `ingest` (agent mTLS listener + ingest pipeline + the workers ingest needs),
   `combined` (today's behaviour; the default). We keep `-role` default as `combined` only
   if docs/manifests say `api`; see decision 7.

2. **The agent listener is the ingest role's whole data surface.** `agentapi.New`
   (`internal/server/agentapi/server.go`) already bundles the entire agent-facing surface as
   one unit: enroll, certificate/renew, heartbeat, policy (long-poll), events upload,
   findings, software, commands, approvals — all on one mTLS listener with per-tenant-CA
   verification. Decision: the ingest role runs this listener as-is. It is not sub-split per
   route, because (a) the task names "the agent event-upload endpoint over mTLS + the agent
   mTLS/heartbeat endpoints needed for ingest" and every one of those lives here, and (b)
   splitting the mux would duplicate the TLS/issuer-cache machinery for no benefit. The api
   role does NOT run the agent listener (it serves console only); the combined role runs both,
   as today. Note: enrollment/bundle/policy distribution require a sealer (`DLP_CA_KEK`); the
   ingest role therefore needs the same sealer the agent listener needs today — this is an
   existing precondition (`buildAgentListener` errors without it), not new.

3. **Reuse the existing per-tenant counter for quota + backpressure.** The counter exists:
   `store.RecordIngestVolume` (`internal/server/store/ratelimit.go`) is a fixed-window upsert,
   and `ingest.Service.checkIngestRateLimit` already enforces a per-tenant cap, emits
   `dlp_ingest_throttled_total`, and the HTTP layer (`agentapi/events.go`) already returns
   429 + `Retry-After` on `ErrIngestRateLimited`, which the agent spool respects (it does not
   ack, keeps events spooled). Decision: "harden into enforceable quota + backpressure" =
   make the single hard cap a configurable per-tenant quota with a soft/backpressure
   threshold below the hard reject, surfaced as a clear signal (`Retry-After` plus a distinct
   metric), driven by one new flag/env that is declared+read by the binary. Do NOT invent a
   parallel counter — extend `IngestRateLimitWindow`/`IngestRateLimitMaxEvents` and the
   `SetIngestRateLimit` override that already exist. Keep the default numbers unchanged so no
   existing deployment's behaviour shifts.

4. **Health + metrics for the ingest role via a shared probe handler.** `/healthz`/`/readyz`
   live only on the console `api` package today (`api/handlers.go`, `api/server.go` routes);
   the agent listener has none. Decision: add a tiny role-agnostic health mux (liveness =
   200 always; readiness = `db.AppPool().Ping`, mirroring `handleReadyz`) and serve it from
   the ingest process on its own listener, alongside the existing metrics listener
   (`cfg.metricsAddr`, loopback, no tenant label — unchanged). Rationale: readiness must mean
   "can reach Postgres", which is exactly what the console probe already does; reusing that
   predicate keeps one definition of ready. The metrics registry and `metrics.Middleware`
   already carry no tenant label (asserted by `metrics/declared_test.go`), so nothing new is
   needed for "no tenant in any label".

5. **Replica-safety is preserved, not re-earned.** Every ingest-path invariant the
   `store` concurrency suite asserts (`internal/server/store/concurrency_test.go`:
   `TestConcurrentIngestOfOneEventStoresItOnce` dedupe, correlation window bucket in
   `ingest.dedupeKey`, `RecordIngestVolume` fixed-window counter, retention `skip locked`,
   quarantine sweep) lives in `store`/`ingest` and is unchanged by the role split — the split
   only decides *which process constructs the service*, not how it writes. Decision: do not
   touch `store.IngestEvent`, `dedupeKey`, or the counter SQL. The plan adds a concurrency
   test asserting N ingest services sharing one DB still dedupe/quota correctly, to pin that
   the role split did not regress the invariant.

6. **Which workers run where.** The background workers in `run()` are each commented "safe
   on every replica". Decision by role:
   - ingest role needs: the ingest service, the agent listener, and `notify`/`webhooks`
     because `ingest.Service` emits incident notifications/webhooks (see `ingest.New().
     WithNotifier`/`SetWebhooks` wiring and `announceIncident`). It also needs enrollment +
     bundle services (the agent listener requires them for enroll/renew/policy).
   - api role needs: everything that serves the console and the console-driven sweeps
     (retention, compliance snapshot, escalation, account/billing sweeps, rollout promoter,
     status page, SIEM forwarder, quarantine sweep). These do not belong on an ingest-only
     replica.
   - combined runs all of them (today's behaviour).
   Where a worker is genuinely shared-safe and cheap and simplest to leave on both (e.g.
   `commandsSvc.Run` feeds agent command long-poll, which the ingest role serves), it runs in
   both api and ingest. The plan's step for FEAT-001 lists the exact placement.

7. **Flag/default and manifest posture.** Keep `-role` default `api` is wrong for the
   "combined must remain the single-box default" requirement, but changing the default would
   change every existing manifest's behaviour. Decision: introduce the value `combined` and
   make it the behaviour of the current default, but keep the literal default string `api`
   mapping to the combined/everything behaviour **only** by making `api` the full-serving
   role when run alone is unchanged — NO. To avoid ambiguity: set the default to `combined`
   and update the two manifests that pass `-role=api` to pass `-role=combined` explicitly,
   and document that `api` now means console-only. This is a behaviour change to a process
   started with bare `-role=api`, so it is called out loudly in docs and the manifests are
   updated in the same FEAT to keep `deploy_test` green (every flag a manifest passes must be
   declared). The ingest service is added to `docker-compose.yml` and `airgap/compose.yml`
   (and `production/docker-compose.yml`) commented/`profiles:`-gated OFF by default so the
   single-box combined server is unchanged.

## Ordered items

- [ ] 1. Make `run()` role-aware and implement `ingest` + `combined` roles (FEAT-001).
      Resolve the role once near the top of `run()` (replace the `cfg.role != "api"` error
      with validation that accepts `api | ingest | combined`, default `combined`). Gate the
      console API construction/listener on a console role, the agent listener + ingest
      service on an ingest role, and each background worker per decision 6. Add a shared
      health handler (liveness + `AppPool().Ping` readiness) and serve `/healthz` `/readyz`
      on the ingest process (api/combined keep the console's existing probes). The sealer,
      store, deployment-key check, licence and edition resolution stay common to all roles.
      Files: `cmd/dssone-server/main.go`; new `cmd/dssone-server/role.go` (role type +
      `ServesConsole`/`RunsIngest` helpers + its unit test `role_test.go`); new
      `cmd/dssone-server/health.go` (standalone probe mux) or a small exported helper in
      `internal/server/api`.
      Verify (CI): `go vet ./...`; `make vet-windows`; `make test-ci` — new `role_test.go`
      cases pass and the full suite stays green. A started `-role=ingest` must construct the
      agent listener + ingest service and NOT the console mux; `-role=api` the reverse;
      `-role=combined` both (asserted by `role_test.go` table).

- [ ] 2. Harden the per-tenant counter into an enforceable quota + backpressure (FEAT-002).
      Extend `ingest.Service` to support a soft (backpressure) threshold below the existing
      hard cap, both derived from the per-tenant window counter already recorded by
      `checkIngestRateLimit`/`RecordIngestVolume` — no new counter. Over the soft threshold:
      still accept but signal backpressure (set `Retry-After` / a slow-down hint and a
      distinct metric `dlp_ingest_backpressure_total`); over the hard cap: reject as today
      (429, unchanged `ErrIngestRateLimited` path). Add one flag/env to configure the
      per-tenant quota (e.g. `-ingest-max-events-per-minute` / `DLP_INGEST_MAX_EVENTS_PER_MINUTE`),
      declared AND read in `cmd/dssone-server` and wired through `SetIngestRateLimit`;
      document it. Keep defaults equal to today's constants so no deployment changes.
      Files: `internal/server/ingest/service.go`, `internal/server/ingest/rejection.go`
      (metric/reason), `internal/server/agentapi/events.go` (surface the backpressure
      signal), `internal/server/metrics/http.go` (declare the new metric name),
      `cmd/dssone-server/main.go` (flag/env + wiring), plus tests
      `internal/server/ingest/ratelimit_test.go` and a store-level concurrency test in
      `internal/server/store/concurrency_test.go` proving N ingest paths share one quota.
      Depends on: item 1 (role wiring hands the quota config to the ingest service).
      Verify (CI): `make test-ci` — new quota/backpressure unit tests and the concurrency
      test pass; `go vet ./...`; `metrics/declared_test.go` still passes (new metric declared).

- [ ] 3. Add the OFF-by-default ingest service to the deploy manifests + docs, keeping
      every `deploy_test` invariant (FEAT-003). Add an ingest service entry to
      `deploy/docker-compose.yml` is a dev-deps file (no server) — the ingest service goes in
      `deploy/airgap/compose.yml` and `deploy/production/docker-compose.yml`, gated OFF by
      default (compose `profiles:` so it is not started unless the operator opts in), running
      `-role=ingest` with its own agent listener, metrics on loopback, and NOT the migrate
      role. Update the existing `-role=api` server commands to `-role=combined` (decision 7)
      so the single-box server is unchanged. Document the new flag/env from item 2 in
      `airgap/.env.example` if substituted. Update `docs/ARCHITECTURE.md §3`, `docs/
      ENTERPRISE_SAAS_PLAN.md` Stage 2, `docs/PRODUCTION_CHECKLIST.md` (the `-role` row),
      `docs/runbooks/disaster-recovery.md` and `docs/features/11-platform-deployment.md`
      (they currently say ingest "returns not implemented yet").
      Files: `deploy/airgap/compose.yml`, `deploy/production/docker-compose.yml`,
      `deploy/airgap/.env.example` (only if a new compose-substituted var is added),
      `docs/ARCHITECTURE.md`, `docs/ENTERPRISE_SAAS_PLAN.md`, `docs/PRODUCTION_CHECKLIST.md`,
      `docs/runbooks/disaster-recovery.md`, `docs/features/11-platform-deployment.md`.
      Depends on: items 1 and 2 (manifests must only pass flags the binary now declares).
      Verify (CI): `go test ./deploy` — `TestEveryFlagInAManifestExists`,
      `TestEveryEnvironmentVariableInAManifestIsRead`, `TestTheAirgapManifestPinsEveryImageByDigest`,
      `TestTheAirgapManifestNeverPulls`, `TestTheMetricsPortIsNotPublishedToEveryInterface`,
      `TestMigrationsRunToCompletionBeforeTheServer`, `TestNoManifestBundlesAServiceNothingUses`,
      `TestEveryComposeVariableIsDocumented` all pass; `make test-ci` stays green.

## Digest

Files the plan touches, the block to change, its covering test, and what was verified.

### `cmd/dssone-server/main.go`
- `type config` (~line 80): `role string` field exists; add `ingestMaxEventsPerMinute int`
  (or similar) field for the quota flag (item 2).
- `main()` flag block (~line 150-215): `flag.StringVar(&cfg.role, "role", "api", "api |
  ingest | worker")` — change usage/default to `api | ingest | combined` (default
  `combined`); add `flag.IntVar`/`flag.StringVar` for the ingest quota, reading the env
  default via `os.Getenv("DLP_INGEST_MAX_EVENTS_PER_MINUTE")` so `deploy_test`'s
  `sourceEnv`/`containerEnv` checks see it declared+read.
- `run()` (~line 217 onward): replace `if cfg.role != "api" { return fmt.Errorf("...not
  implemented yet...") }` (line ~237-239) with role resolution; wrap the console API build
  + `servers` console entry, the agent listener build, and each `go <worker>.Run(...)` call
  in role guards (decision 6). `ingestSvc := ingest.New(...)` (~line 646) and
  `buildAgentListener(...)` (~line 648) move under the ingest guard; `consoleAPI := api.New`
  (~line 560) and its server entry under the console guard. Add the health listener for the
  ingest-only process.
- `buildAgentListener` (~line, after `buildEnrollment`): unchanged signature; still requires
  sealer + cert/key. Called only by ingest/combined roles.
- Covering test: `cmd/dssone-server/role_test.go` (new) for role resolution + which
  surfaces each role builds; `deploy/deploy_test.go` for the flag/env being declared+read.
- Verified by reading: the whole `run()` flow, the flag block, `buildAgentListener`,
  `pollPoolStats`/`runHealthCheck`. Not verifiable locally (no Go toolchain); CI via
  `make test-ci` + `go vet` + `make vet-windows`.

### `cmd/dssone-server/role.go` + `role_test.go` (new)
- New `role` type with `parseRole(string) (role, error)` and `ServesConsole()`,
  `RunsIngest()` predicates. `combined` returns true for both; `api` console-only; `ingest`
  ingest-only. `role_test.go` is a table asserting each predicate and that an unknown role
  errors.
- Verified: pattern follows the existing flag handling; no external deps. CI `make test-ci`.

### `cmd/dssone-server/health.go` (new, or exported helper in `internal/server/api`)
- Standalone probe mux: `GET /healthz` → 200; `GET /readyz` → `db.AppPool().Ping`,
  503 on error — mirrors `api.(*Server).handleReadyz` (`internal/server/api/handlers.go`
  lines 12-23). Served on the ingest process listener.
- Covering test: a handler unit test in the same package, or reuse `api` probe test shape
  (`internal/server/api/api_test.go` lines 278-282 pattern). CI `make test-ci`.

### `internal/server/ingest/service.go`
- `const IngestRateLimitWindow`, `IngestRateLimitMaxEvents` (~line 55-58): keep as defaults.
- `checkIngestRateLimit` (~line, uses `RecordIngestVolume`): add a soft-threshold branch
  returning a backpressure signal distinct from the hard-reject; the hard reject
  (`ErrIngestRateLimited`) path in `Ingest` (~line 250-260) is unchanged.
- `SetIngestRateLimit` (~line 200): already overrides window/max; extend to also carry the
  soft threshold, or add `SetIngestQuota`.
- Covering test: `internal/server/ingest/ratelimit_test.go` (exists; `package ingest_test`).
- Verified by reading: `service.go` in full, `store/ratelimit.go` `RecordIngestVolume`.
  CI `make test-ci`.

### `internal/server/agentapi/events.go`
- `handleEvents` (whole file, ~70 lines): the `ErrIngestRateLimited` case already sets
  `Retry-After` and 429. Add surfacing of the soft backpressure signal (header/hint) without
  changing the hard-reject behaviour.
- Covering test: `internal/server/agentapi/events_test.go` and `ratelimit_test.go`
  (both exist). CI `make test-ci`.

### `internal/server/metrics/http.go`
- Metric-name consts block (~line 23-55): `EventsTotal`, `EventsRejected`, `IngestThrottled`
  are declared here. Add `IngestBackpressure = "dlp_ingest_backpressure_total"`.
- Covering test: `internal/server/metrics/declared_test.go` (asserts declared names;
  `containsIdentifier` boundary check). CI `make test-ci`.

### `internal/server/store/concurrency_test.go`
- Add one test near `TestConcurrentIngestOfOneEventStoresItOnce` (~"Event ingest" section):
  N concurrent ingest paths sharing one DB both (a) store one event once and (b) draw from
  one per-tenant quota bucket (`RecordIngestVolume` accumulates, not resets). Asserts the
  role split and the quota hardening did not break replica-safety.
- Verified by reading: the whole concurrency suite + `racers` helper. CI `make test-ci`
  (needs Postgres via testcontainers; runs on CI with `CI=1`).

### `deploy/airgap/compose.yml`, `deploy/production/docker-compose.yml`
- `server` service `command:` `-role=api` → `-role=combined`. Add an `ingest` service
  (image same digest-pinned `dssone-server`, `-role=ingest`, own `-agent-addr`,
  `-metrics-addr` loopback, NOT `DLP_MIGRATE_DATABASE_URL`, `depends_on` migrate completed +
  postgres healthy, `profiles: [ingest]` so OFF by default). airgap: keep digest pin +
  `pull_policy: never`.
- Covering test: `deploy/deploy_test.go` (all listed tests). `go test ./deploy`.
- Verified by reading: both manifests and `deploy_test.go` in full. The `profiles:`-gated
  service still has an `image:` line, so `TestTheAirgapManifestNeverPulls` counts it — it
  MUST carry `pull_policy: never`; `TestTheMetricsPortIsNotPublishedToEveryInterface`
  requires its metrics mapping be `127.0.0.1:`-prefixed; `TestMigrationsRunToCompletion...`
  requires it not carry the migrate role.

### Docs (no test, consistency only)
- `docs/ARCHITECTURE.md §3`, `docs/ENTERPRISE_SAAS_PLAN.md` Stage 2,
  `docs/PRODUCTION_CHECKLIST.md` (`-role` row), `docs/runbooks/disaster-recovery.md`,
  `docs/features/11-platform-deployment.md`: update the "ingest returns not implemented yet"
  statements to describe the implemented role split. Verified by reading the ARCHITECTURE §3
  and ENTERPRISE_SAAS_PLAN Stage 2 passages.

## Gaps / assumptions
- The exact quota flag name and whether backpressure is a slow (sleep) vs a 429-with-shorter
  Retry-After is left to the implementer within decision 3; default numbers must not change.
- `-role=worker` is mentioned in some docs (`PRODUCTION_CHECKLIST`, disaster-recovery) as a
  future value. Stage 2 implements only `api | ingest | combined`; `worker` stays
  unimplemented and the docs should say so rather than claim it works. Assumption: no
  separate worker role is required by Stage 2 (the task names only api/ingest/combined).
- Verification is CI-only by environment constraint; the plan asserts the CI commands, not
  local runs.
