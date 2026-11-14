# Stage 2 (ingest-role) report: UNVERIFIED

Branch: `phase1-rename-unify`. Nothing in this stage was built, vetted or tested. The host has no Go toolchain, make or Docker. Read this as "reviewed from source only", not "passing".

## Commits

- `32cc380` feat: make run() role-aware; implement ingest and combined roles (FEAT-001)
- `629962e` feat: enforce per-tenant ingest quota with soft backpressure
- `9cbee79` feat: add off-by-default ingest tier to deploy manifests (FEAT-003)
- `cd3443e` fix: pass base-url (and SMTP in production) to the ingest service
- `b0f5269` fix: run command poller on all roles, validate ingest cap env, warn on agent-addr without ingest, correct quota wording

## Review verdict

APPROVED (see `verdict.json` and `review.md`). The review was done from source and commit messages for `fdd267e..HEAD`, not from build output. Approval is not evidence of a green build.

## Review findings and residual risks

Findings as raised in review. The fix commits `cd3443e` and `b0f5269` address some of them (command poller on all roles, env validation, agent-addr warning, quota wording, base-url/SMTP on ingest). I did not re-verify which findings are now closed.

- Scale-out blocked by fixed host ports (confirmed): ingest publishes `127.0.0.1:9101:9100` (and `8444:8443` in airgap), so `--scale ingest=N` cannot bind. Use an ephemeral loopback mapping (`127.0.0.1::9100`) and put an LB in front of the agent port.
- `deploy/production/docker-compose.yml` is not in the `deploy_test.go` manifests list, so its flags and env are not mechanically checked.
- Soft backpressure threshold (80% of cap) is always on, so "unchanged by default" is inaccurate for tenants between 200k and 250k events/min. The wording was reportedly corrected in `b0f5269`; unchecked.
- `Retry-After` on a 200 is advisory. Agent-side handling was not located, so it may be metric-only.
- Tiny cap: `cap*4/5` integer math gives soft 0 for a cap of 1, so every batch is flagged.
- Ingest tier operator wiring: no Caddy/LB route for production ingest. Confirm top-level `agent_cert`/`agent_key` secrets do not break plain `up` when the files are absent.
- Sweeps (retention, SIEM, escalation) run only on console-serving roles. A deployment with only ingest replicas gets none of them.
- Ring-promotion wake lag in the split topology (latency bound, documented in a code comment).
- `run()` wiring per role is untested; `role_test.go` covers only parse and predicates. The large `main.go` restructure (new block scopes, `err` shadowing) is a compile risk.

## Underlying work also UNVERIFIED

- The 7-phase merge that precedes this stage has not been built or tested.
- Stage 1 (edition foundation and the edition-aware entitlement resolver, `16b3715`, `fdd267e`) is also unverified.
- Stage 2 stacks on both, so a failure in either can surface here.

## CI commands to run

Run from the repo root on a host with Go, make and Docker.

```
go build ./...
go vet ./...
make vet-windows
make test-ci
go test ./deploy
```

PostgreSQL-backed store and concurrency tests. Start a Postgres instance, set the test database URL the store tests expect (check `internal/server/store/*_test.go` and the Makefile for the exact variable), then run:

```
go test ./internal/server/store/... -run Concurrency -race -count=1
go test ./internal/server/store/... -count=1
```

Also run the new tests this stage added:

```
go test ./cmd/dssone-server/... ./internal/server/ingest/... ./internal/server/agentapi/... -count=1
```

`go test ./deploy` includes `TestComposeAcceptsTheManifests`. It needs Docker compose available.

## Exit criteria

Stage 2 is not done until every command above passes on CI. Until then treat it as unverified code.
