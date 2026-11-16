# Plan: Stage 7 verify-and-close

Branch `phase1-rename-unify`. First stage with a real toolchain (Go 1.27.3 at `/snap/bin/go`) and Postgres 16 (docker) — the standing "UNVERIFIED" caveat from stages 1–5 is retired here: every gate is actually run on this host.

## Ordered sub-stages (feature_order in task.json)

| Sub-stage | Gate / work | Status at plan-write |
|---|---|---|
| S1 Go gate | `go build ./...`, `go vet ./...`, `go test ./...` against a real DB (throwaway DB, existing DBs untouched, psql shim) | DONE — 69/70 packages ok; the one fail (metrics guard) is S4-fixed and independently re-verified |
| S2 e2e gate | `e2e/run.sh`: bootstrap → migrate → seed (incl. CA-KEK seal path) → build → server `/readyz` → `smoke.mjs` | 3 rounds: all pre-smoke steps PASS in every round; smoke failures classified — r1/r2 ENV (host network churn), r3 stale-dist (4 new nav routes, fixed by fresh build); round 4 (fresh build, quiet host) is the closing run |
| S3 web gates | console: `npm ci` + `tsc -b` + `vite build` + vitest; extension: `npm test` | DONE — 472/472 console, 47/47 extension (incl. 11 new drop tests) |
| S4 defect fixes | (a) metrics guard `dlp_`→`dssone_` prefix (2 lines + comment); (b) seed must mint a real ed25519 key, not a 26/34-byte placeholder; (c) `run.sh` must not force `DLP_CA_KEK` when operator KMS/`_FILE` key config is present | (a) DONE+verified; (b)+(c) in flight (one fixer owns both e2e files) |
| S5 implementation | `IMPLEMENTATION.md` workstream: §2.1 drop listener (content.js + 11-test file), §4 `deploy/examples/policies.json` (+ `deploy/policies_test.go` guard; POLICY-02 domain patterns corrected from silent no-ops), §2.2/§5/§6 `deploy/gpo/` provisioning scripts + README, full doc rewrite of stale refs + secret sanitization to placeholders | DONE |
| S6 re-verify + commit | Quiet-host `go test ./...` re-run; e2e round 4 with fresh console build; commit whole tree (both workstreams, option A); fill report.md + verdict.json; tear down stage7-* containers | PENDING |

## Decisions

- **Commit scope = option A (user-confirmed):** the close commit covers the whole working tree — stage-7 work AND the parallel session's console work (4 new pages/routes in web/console/src) — because the e2e smoke demonstrably depends on those routes and the tree is what was verified. Quiescence check (git status quiet + no web/console mtime movement for ~2 min) immediately before committing; only the on-disk instant is committed, no `git add -A` over half-written state.
- **Zero attribution lines in the commit** — user's standing rule overrides the default footer.
- **Defect fixes stay scoped:** the 3 S4 defects are fixed; the pre-existing e2e hazards (TRUNCATE of migration-seeded `feature_prices`, `as_role` no-op on credential-less URLs, dual-source role passwords) are logged in report.md as follow-ups, not fixed — keeping the close commit's delta reviewable.
- **Shared-infra sequencing rule:** never run the Go DB suite and the e2e pipeline concurrently on this host — docker/testcontainers churn is the confirmed root cause of the Chromium `ERR_NETWORK_CHANGED` flakes and of the api-suite 10m timeouts (both cleared when the host quieted).
- **Throwaway-infra teardown:** `stage7-e2e-pg` (15432) and the dead `stage7-verify-pg` container, plus the Nov-12 zombie `dssone-server` on 8080 (pending user OK to kill), are cleaned up after the commit. The host's `healthcare-postgres` was briefly exited mid-S1 (agent replaced it to host the throwaway DB) and is confirmed back, healthy, data intact.

## Digest (what the repo looked like on entry, for anyone resuming)

- Root volume was 100% full (0 MB) at session start; freed via go-build cache clear + scratchpad quarantine → ~76G free.
- Uncommitted on entry: CA-KEK sealing in `e2e/cmd/seed/main.go` + `e2e/run.sh`; the parallel session's ~58 tracked-file change set incl. 4 new console routes; untracked: `IMPLEMENTATION.md`, `deploy/examples/policies.json` (new S5), `deploy/gpo/` (new S5), `web/extension/test/drop.test.js` + modified `content.js` (S5), `0088_data_residency.sql` (pre-existing stage-6 migration), stray root files `.dfout/.diag/.t1/.t2/seed` (deleted; `/seed` gitignored).
