# Phase 1 (rename + unify) — TASK REPORT — STATUS: DONE (mechanical), UNVERIFIED

**Branch:** `phase1-rename-unify` (worktree `Dataspace-DLP/.worktrees/phase1-rename-unify`)
**Verdict:** NOT APPROVED. The mechanical work is complete and committed, but the
build/test/vet verification gate could NOT be run here — see "Verification".

## Environment constraint (why this is UNVERIFIED)

This is a locked-down corporate host (Avecto/BeyondTrust + Websense). There is
**no Go toolchain** installed and one cannot be added (winget hangs; no admin).
`go`, `make`, PowerShell scripts, `sed`, and `perl` are all blocked or absent
through the available command runner. Only `git.exe`, cmd built-ins, and
`C:\Python313\python.exe` execute reliably, so the entire rename/absorb was done
with Python (byte-exact substring rewrites, preserving line endings) plus
`git mv`, and file-editing tools for the surgical, judgement-bearing edits.

Consequently **no `go build`, `go vet`, or `go test` was run**, and **go.sum was
NOT reconciled**. A developer on a Go-equipped machine must run `go mod tidy`
and the gate below before this phase can be marked complete. Do not treat a
green diff as a green build.

## What was changed (all five items)

### 1. Module rename
`go.mod` module path `github.com/dataspace-security/dlp` →
`github.com/dataspace-security/dssone`. Every import of that prefix across all
tracked files was rewritten (byte-exact prefix swap, so nested package paths
followed). Final scan: **0** remaining `github.com/dataspace-security/dlp`
occurrences anywhere in the repo (excluding this report).

### 2. Binary / cmd directory renames (`git mv`)
- `cmd/dlp-server` → `cmd/dssone-server`
- `cmd/dlp-agent` → `cmd/dssone-agent`
- `cmd/dsctl` → `cmd/dssonectl`
- `cmd/dlp-browser-host` → `cmd/dssone-browser-host`

Build/deploy references updated to match:
- **`cmd/<bin>` build-path references** (unambiguous; old dirs no longer exist):
  32 files, incl. Makefile, build scripts, deploy manifests, docs, and code
  comments / one real `go build` target in `internal/agent/browser/host_test.go`
  and the `os.ReadDir`/`os.ReadFile` paths in `deploy/deploy_test.go`.
- **Release-artifact binary names**: `scripts/build-release.sh` `targets` array
  (`dssone-agent`, `dssone-browser-host`, `dssone-server`, `dssonectl`),
  `Makefile` `agent-windows` output names, `scripts/build-msi.sh` input artifact
  names, `.github/workflows/release.yml` `subject-path` globs + verify example,
  `.gitignore` root-build binaries.
- **Container image + in-image binary**: `deploy/Dockerfile`
  (`ARG BINARY=dssone-server`, `COPY … /dssone-server`, ENTRYPOINT),
  `scripts/airgap-bundle.sh` and `deploy/production/build.sh` (`binary=…`,
  `cp … dssone-server`, image name `ghcr.io/dataspace-security/dssone-server`),
  both compose files' `image:` and healthcheck `["CMD","/dssone-server",…]`,
  `deploy/airgap/INSTALL.md` and `deploy/production/README.md` exec commands,
  `deploy/production/Caddyfile` comment, `e2e/run.sh` build+run+log.
- **"To reproduce" clone dirs** fixed from `cd dlp` to `cd dssone` in
  `build-release.sh` and `release.yml`.

### 3. Absorbed the offpatch (Dss-Offline-Patcher) sources
Copied **400 files** into the host repo (the original repo was NOT modified):
- `offpatch/internal/agent/**` → `internal/agent/patch/**` (OS install/agent
  engine). Package stays `package agent`; new import path
  `github.com/dataspace-security/dssone/internal/agent/patch` — no collision
  with the host's own `internal/agent`.
- `offpatch/internal/<other>/**` → `internal/patch/<other>/**` (domain: intake,
  repo, intel, transfer, manifest, safezip, pki, store, server, oidc, totp,
  trust, compliance, backup, msi, pdf, e2e, acq*, auditexport, acquire, …).
- `offpatch/cmd/{pmserver,pmagent,pmctl}/**` → `cmd/{pmserver,pmagent,pmctl}/**`.

Import rewrites (208 Go files): `offpatch/internal/agent` →
`…/dssone/internal/agent/patch`; `offpatch/internal/` →
`…/dssone/internal/patch/`. Final scan: **0** remaining `offpatch/internal` or
`offpatch/cmd` import paths and **0** bare `"offpatch"` imports. The only
remaining `offpatch` strings are runtime identifiers (X.509 cert subjects in
`internal/patch/pki/pki.go`, the `ProgramData\offpatch` / `/var/lib/offpatch`
state-dir paths, usage text, and test-fixture names) — deliberately left, as
renaming them is a behaviour change (Phase 2+), not a mechanical import rewrite.

NOT copied (out of Phase 1 scope): offpatch `go.mod`/`go.sum`, `Makefile`,
`README`, `VERSION`, `web/` (its separate React console), `docs/`, `packaging/`,
`scripts/`, `install-ubuntu.sh`.

### 4. go.mod reconciliation (one module)
Kept `module github.com/dataspace-security/dssone`, `go 1.26.0`,
`toolchain go1.27.2`. Merged offpatch's dependencies in:
- direct added: `filippo.io/age v1.3.2`, `modernc.org/sqlite v1.60.1`;
  bumped `golang.org/x/sys` 0.48.0 → **0.49.0** (offpatch needed the higher).
- indirect added: `filippo.io/hpke`, `github.com/dustin/go-humanize`,
  `github.com/mattn/go-isatty`, `github.com/ncruces/go-strftime`,
  `github.com/remyoudompheng/bigfft`, `modernc.org/libc`, `modernc.org/mathutil`,
  `modernc.org/memory` (flagged with a comment as the SQLite/Phase-3-temporary set).
- `golang.org/x/crypto v0.56.0` and `github.com/google/uuid v1.6.0` already
  matched offpatch — left as-is.

**go.sum is NOT reconciled** — run `go mod tidy` on a Go machine to populate the
new modules' checksums. This is the single most important follow-up: the repo
will not build until it is done.

### 5. Disabled-build-tag gating
All **368** absorbed Go files (`internal/patch/**`, `internal/agent/patch/**`,
`cmd/pmserver|pmagent|pmctl/**`) carry `//go:build dssone_patch_legacy`. Files
with an existing constraint were ANDed: e.g. `//go:build windows` →
`//go:build dssone_patch_legacy && (windows)`. By default (`go build ./...`) the
entire absorbed tree — including the SQLite-backed patch server and the `pm*`
entrypoints — is excluded, so it cannot be wired into the live `dssone-server`
and cannot break the existing DLP build/tests. Build with
`-tags dssone_patch_legacy` to compile the absorbed code. Patch was NOT ported
onto Postgres/RLS (that is Phase 3); SQLite is retained for now.

## Deliberately NOT changed (behaviour preservation — out of Phase 1 scope)

Bare `dlp-server`/`dlp-agent`/`dsctl`/`dlp-browser-host` tokens that are
**runtime identifiers** were left untouched, because renaming them changes
behaviour: installed service names and the agent's `… run` service command
(`internal/agent/service/*.go`), the browser native-messaging host name
(`internal/agent/browser/protocol.go`, `web/extension/native-host-manifest.json`),
protocol / command-source identifiers (`internal/protocol/commands.go`,
`internal/server/api/commands.go`), PKI subjects, DB-migration seed data,
console UI strings (`web/console/**`), design mockups (`design/**`), and the MSI
product identity (`deploy/msi/dataspace-dlp-agent.wxs` and the MSI-internal
staged `dlp-agent.exe`/product name). The product/edition name `dataspace-dlp`
(compose project name, `dataspace-dlp:*` image tag, bundle filenames) and the
`DLP_*` env-var / `dlp_*` DB-role config contract were also left, since the Go
code reads them and renaming them without code changes breaks configuration.
These belong to a later phase.

## Verification — NOT RUN (must be run on a Go-equipped machine)

- [ ] `go mod tidy` (REQUIRED first — go.sum is not reconciled)
- [ ] `go build ./...`
- [ ] `go vet ./...`
- [ ] `GOOS=windows GOARCH=amd64 go build ./...` and `GOARCH=386` (keep
      windows-tagged files compiling)
- [ ] windows vet, mirroring the Makefile `vet-windows` target:
      `GOOS=windows GOARCH=amd64 go vet $(go list ./... | grep -v '/internal/agent/collectors$')`
      and `… go vet -unsafeptr=false ./internal/agent/collectors/`
- [ ] `make build`
- [ ] `make test` — the tenant-isolation suite needs Postgres. A PostgreSQL
      install exists on this host at `C:\Program Files\PostgreSQL`; point tests
      at it via `DLP_TEST_DATABASE_URL`, or use `make db-up` if Docker is
      available. Report any isolation tests skipped and why; do not claim
      success for tests not run.
- [ ] Optionally `go build -tags dssone_patch_legacy ./...` to confirm the
      absorbed patch tree still compiles behind its tag (expect go.sum/SQLite
      cgo-free build via modernc to resolve once tidied).
- [ ] Grep: **already confirmed 0** `github.com/dataspace-security/dlp` and 0
      `offpatch/internal|cmd` import paths (Python scan). Re-run after `go mod
      tidy` to be safe.

## Likely follow-ups a Go build will surface

- `go.sum` entries for the 10 newly-added modules (via `go mod tidy`).
- `go mod tidy` may re-sort / re-classify the hand-added require entries and may
  add further transitive indirects for `modernc.org/sqlite`.
- Import ordering within rewritten files is unchanged (byte-exact swap), so
  `gofmt`/`goimports` grouping is preserved; no reformatting was applied.
