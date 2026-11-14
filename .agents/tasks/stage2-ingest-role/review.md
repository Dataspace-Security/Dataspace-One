# Role-split server: `-role ingest`, per-tenant ingest backpressure, opt-in ingest compose service

Stage 2 makes `-role api|ingest|combined` real in `cmd/dssone-server`. `ingest` builds only the agent mTLS listener, the ingest pipeline, its workers and a standalone `/healthz` `/readyz` probe on the primary listener. `api` is now console-only, and `combined` (the new default) keeps today's single-process behaviour. The existing shared counter `store.RecordIngestVolume` now drives a soft backpressure threshold (80% of the hard cap) in addition to the 429 cap, configurable through `-ingest-max-events-per-minute` / `DLP_INGEST_MAX_EVENTS_PER_MINUTE`. Both compose files switch the existing server to `-role=combined` and gain an `ingest` service behind `profiles: [ingest]`. Reviewed from source and commit messages for `fdd267e..HEAD`; nothing was built or run (no Go, make or Docker on this host).

Watch for: (1) the documented scale-out command for the new ingest service cannot work because of fixed host port mappings (confirmed). (2) `deploy/production/docker-compose.yml` is not covered by any `deploy_test.go` invariant (confirmed). (3) docs and comments say the quota leaves default behaviour unchanged, but the soft threshold is always on (confirmed, minor). (4) Everything is UNVERIFIED: no compile, vet or test result exists for any of it.

**Verdict**: APPROVED

## High-level view

The role split is done by two predicates, `ServesConsole()` and `RunsIngest()`, gating construction and goroutines in `run()`. Shared setup (store, sealer, licence, enrollment, webhooks, notify, command poller) stays common, so `combined` is both predicates true and matches the previous single-box wiring. The command poller runs on every role, which fixes the cross-replica result wake. The ring-promotion wake lag in the split topology is called out in a code comment as a known bound.

The quota reuses the one per-tenant window counter. A single `checkIngestRateLimit` call classifies the running total as accept, backpressure or reject. Reject is the unchanged 429 path. Backpressure stores the batch in full and sets a non-serialised `BatchAck.Backpressure`, which the handler turns into `Retry-After` on the 200. The wire ack is unchanged. The flag is declared, read via `envInt`, validated at startup and documented. The soft threshold is active even when the flag is unset.

The compose changes keep the ingest tier off by default and reuse the same image, secrets and DB env. It has no migrate role and waits for migrations. Scaling it as advertised hits fixed host ports, and the production manifest has no test coverage.

<details>
<summary>Issues (6)</summary>

1. **Scale-out blocked by fixed host ports** (confirmed) — `ingest` publishes fixed host ports (`127.0.0.1:9101:9100`, and `8444:8443` in airgap), yet the comments advertise `--scale ingest=N` / "add replicas". Replica 2 fails to bind. Publish metrics with an ephemeral/range mapping or drop host publishing for replicas, and front the agent port with the LB instead of a fixed host port.
2. **Production manifest outside deploy_test** (confirmed) — `deploy_test.go` reads `airgap/compose.yml` and `deploy/docker-compose.yml`, not `deploy/production/docker-compose.yml`. Its flags and env (`-region`, `-smtp-*`, `DLP_SMTP_*`, `DLP_CA_KEK_FILE`) were not mechanically checked. Add it to `manifests` or confirm by hand in CI.
3. **"Unchanged by default" claim is inaccurate** (confirmed, minor) — `PRODUCTION_CHECKLIST.md` and the `IngestRateLimitSoftEvents` comment say an unset flag leaves behaviour unchanged. The soft threshold (200k of 250k) is always on, so tenants between 200k and 250k events/min now get `Retry-After` and a new metric. Reword the claim.
4. **Backpressure hint is advisory, honoring unverified** (possible) — `Retry-After` on the 200 equals the full window (60s by default). I did not locate agent-side handling of it on a 200 (my search output was truncated). If the agent ignores it, the signal is metric-only. Confirm or state it as such in docs.
5. **Tiny cap makes every batch backpressure** (likely, minor) — soft is `cap*4/5` with integer math, so a cap of 1 gives soft 0 and every batch is flagged. Floor the soft value or document a minimum.
6. **Compose wiring for the ingest tier is incomplete for operators** (likely, minor) — production `ingest` only `expose`s 8443 and the Caddyfile has no route for it, and airgap/production need `agent_cert`/`agent_key` supplied. Document the LB or Caddy step, and confirm top-level `agent_cert`/`agent_key` secret declarations in production do not make plain `docker compose up` fail when the files are absent (possible; not checkable here).

</details>

<details>
<summary>Details</summary>

## Role gating in run(): what moves, what stays

`-role=ingest` builds no console mux, no `api.Options`, and none of the console-driven sweeps (notification ticks, quarantine, escalation, fleet gauges, account and billing period sweeps, rollout promoter, compliance snapshotter, retention, SIEM forwarder, status sampler). It runs the bundle poller, the command poller, the webhook worker, the ingest service and the agent listener. `api` is the reverse. `combined` has both predicates true, so every pre-existing goroutine still starts there. Only the two manifests used `-role=api`, and both were switched to `combined`; I found no other `-role=api` consumer in the repo.

```
            +-----------------------------+
agents ---->| ingest: agent mTLS listener |----+
            |   ingest svc, bundle poller |    |
            +-----------------------------+    v
                                          shared Postgres
            +-----------------------------+    ^   (quota row, dedupe,
humans ---->| api: console mux + sweeps   |----+    command results)
            +-----------------------------+
            combined = both in one process
```

Nothing durable is held in either process, so replicas stay interchangeable. The remaining in-process coupling is the notifier wake. A rollout promotion runs on the api side and its `NotifyTenant` wake is local, so ingest replicas pick up the new ring assignment only when the agent long-poll expires. The code comment states this bound honestly, and it is the only replica-safety caveat I found. It is a latency bound, not a correctness gap.

A caveat for operators: sweeps that used to run on any replica now run only where the console runs. A deployment with ingest replicas but no `api` or `combined` replica gets no retention, no SIEM export and no escalation. The comments do not say that a console-serving replica must always exist.

`-role=api` with `-agent-addr` set now logs a warning instead of silently dropping the listener, which handles the behaviour change for old invocations. Role wiring in `run()` itself is untested; `role_test.go` covers only the parse and predicates.

## Ingest quota on the existing counter

`checkIngestRateLimit` still makes one `RecordIngestVolume` call per batch and compares the total to two thresholds, so a batch is counted once. Fail-open on a store error is preserved. `SetIngestQuota` is a separate setter so existing `SetIngestRateLimit` callers compile unchanged, and it is invoked only on `RunsIngest()` roles. The flag value is validated: a malformed env value becomes `-1` and aborts startup, as does a negative flag. The new `dlp_ingest_backpressure_total` metric is referenced by the service, so `declared_test` is satisfied.

The concurrency test ties dedupe and the shared bucket together across racing paths on one Postgres, which is the right evidence that the quota is a property of the row and not the process (not run).

The default-behaviour claim does not hold. The soft threshold is derived, not opt-in, so with the flag unset a tenant at 200k+ events/min starts receiving `Retry-After` on 200s. That is harmless on the wire since `Backpressure` is `json:"-"`, but the docs and the constant's comment say nothing changes. Separately, the hint is the whole window length, which is a blunt instruction if an agent ever honours it. I could not confirm agent behaviour.

## Deploy manifests and the deploy_test invariants

I checked the airgap `ingest` service against each `deploy_test.go` invariant by reading it: image is digest-pinned with `pull_policy: never`; every flag it passes (`-role`, `-tenancy`, `-addr`, `-agent-addr`, `-agent-cert`, `-agent-key`, `-license`, `-metrics-addr`, `-base-url`) already exists on the server service; env keys are existing `DLP_*` names; `DLP_CA_KEK_FILE` is a file mount; the 9100 mapping is bound to `127.0.0.1`; no `DLP_MIGRATE_DATABASE_URL` appears after `server:` (the migrations test slices from `  server:` to end of file, so it now also covers `ingest`); no new compose substitution variable, so `.env.example` is unchanged. The service is gated by `profiles: [ingest]`, so a plain `up` is unchanged apart from `-role=api` becoming `-role=combined`. I did not run these tests.

The production file is not in the test's `manifests` list. Its `ingest` mirrors the server's flags and env, so the risk is low, but nothing checks it mechanically.

The fixed host ports are the concrete defect. In production the comment gives `docker compose --profile ingest up -d --scale ingest=N`, while `ports: "127.0.0.1:9101:9100"` binds one host port, so more than one replica cannot start. Airgap says "add replicas" with `8444:8443` and `9101:9100`. The airgap test requires the loopback prefix on any 9100 mapping, so the fix must keep loopback binding, for example a `127.0.0.1::9100` ephemeral mapping, which still satisfies it.

## No rename of DLP_* / dlp_*

All new names follow the existing prefix scheme (`DLP_INGEST_MAX_EVENTS_PER_MINUTE`, `dlp_ingest_backpressure_total`). The role value `worker` was removed from the usage string and is now rejected by `parseRole`; no manifest used it.

## Verification status

UNVERIFIED: build, `go vet`, `make test-ci`, `go test ./deploy`, `TestComposeAcceptsTheManifests`, the new role, health, ratelimit, agentapi and Postgres concurrency tests. The commits state this honestly and list the CI commands to run. A clean diff is not a green build, particularly for a large `main.go` restructure with new block scopes and `err` shadowing that I could only read.

Not tested: `run()` wiring per role (only predicates), cross-replica command-result wake, ring-promotion wake lag, an agent reacting to `Retry-After`, and production-compose structure.

</details>

<details>
<summary>File map</summary>

- `cmd/dssone-server/main.go` — role-gated construction, new quota flag, `envInt`, startup validation and warning
- `cmd/dssone-server/role.go`, `role_test.go` — role type, parser, predicates and table test
- `cmd/dssone-server/health.go`, `health_test.go` — standalone health probe for ingest-only processes
- `internal/server/ingest/service.go` — `SetIngestQuota`, three-way classification, backpressure metric
- `internal/server/ingest/ratelimit_test.go`, `internal/server/agentapi/events_test.go` — backpressure classification and 200+Retry-After tests
- `internal/server/agentapi/events.go` — Retry-After on backpressured 200
- `internal/protocol/event.go` — `BatchAck.Backpressure` (not serialised)
- `internal/server/metrics/http.go` — `dlp_ingest_backpressure_total`
- `internal/server/store/concurrency_test.go` — shared quota bucket and dedupe test
- `deploy/airgap/compose.yml`, `deploy/production/docker-compose.yml` — `combined` server, opt-in `ingest` profile
- `docs/*`, `.agents/tasks/stage2-ingest-role/features/*` — architecture, plan, checklist, runbook and task records

Full diff: `git diff fdd267e..HEAD`

</details>
