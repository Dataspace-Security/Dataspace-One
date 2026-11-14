# Phase 7 — Packaging, Deploy & Docs: HONEST UNVERIFIED Report

**Branch:** `phase1-rename-unify`
**Phase:** 7 (final) of merging the offline-patcher into the Dataspace One Go monorepo.
**Scope:** source / manifest / docs edits only — **no container builds, no MSI builds**.

> ## ⚠️ VERIFICATION STATUS: UNVERIFIED
>
> This phase was implemented on a **locked-down corporate Windows host** with **NO Go
> toolchain, NO `make`, NO Docker, NO `msitools`/`wixl`, and an unstable `cmd` shell.**
> **NOTHING was built, vetted, compiled, linted, or tested on this host.** Every
> correctness claim below was reached by **source review only** (reading and grepping the
> edited files). All build/test/lint/compose-config verification is **DEFERRED to CI** and
> is listed verbatim in the "Deferred CI verification commands" section.
>
> **A clean `git diff` is NOT a green build.** A diff that reads correctly proves only that
> the intended text was written — it does not prove the Go code compiles, the deploy gate
> passes, the compose files are valid, the MSI builds or installs, or the release
> attestation resolves every glob. Treat all green-build / tests-pass expectations below as
> *expected in principle, confirmed by nobody*, pending the deferred CI run.

---

## 1. What each feature changed

All five features were committed individually on `phase1-rename-unify`
(`59fd53c` → `c384963`, parent `d0ae43e` = Phase 6 HEAD). Each FEAT's own
`features/FEAT-00X.json` record was committed with that feature. The claims below are drawn
from those committed findings and the review (`review.md` / `verdict.json` = APPROVED).

### FEAT-001 — Reconcile the deploy gate; air-gap patch repo + platform-admin-token env
Commit `59fd53c`. Files: `cmd/dssone-server/main.go`, `deploy/airgap/compose.yml`.
- **One-line Go edit:** changed the `-platform-admin-token` flag default from `""` to
  `os.Getenv("DLP_PLATFORM_ADMIN_TOKEN")`, mirroring the adjacent `-status-admin-token` and
  `-patch-repo-dir`, and updated the usage string. This makes `DLP_PLATFORM_ADMIN_TOKEN` a
  real binary-read env, fixing a latent config-ignored bug (production set it but the binary
  never read it) and letting the deploy gate's `sourceEnv` see it. `consoleOpts.PlatformAdminToken`
  wiring untouched. **UNVERIFIED — no local build.**
- **Air-gap manifest:** added a named `patch-repo:` volume under the top-level `volumes:`,
  mounted it into the `server` service at `/var/lib/dssone/patch-repo`, and set
  `DLP_PATCH_REPO_DIR: /var/lib/dssone/patch-repo` as a **literal** value (NOT a `${DLP_...}`
  substitution) so `TestEveryComposeVariableIsDocumented` is not triggered and
  `airgap/.env.example` need not change. With the pre-existing `DLP_CA_KEK_FILE` sealer, this
  turns the patch control plane **ON** in the private edition (intended one-install/two-products).
- **Deliberately NOT changed:** `deploy/docker-compose.yml`, `deploy/airgap/.env.example`,
  `deploy/deploy_test.go` (no new regex-invisible required flag/env was introduced).

### FEAT-002 — Fold air-gap + production install; rebrand build-time/doc strings to dssone-* / Dataspace One
Commit `b1eecac`. Files: `deploy/airgap/INSTALL.md`, `deploy/production/.env.example`,
`deploy/production/README.md`, `deploy/production/build.sh`, `deploy/production/docker-compose.yml`,
`scripts/airgap-bundle.sh`.
- INSTALL.md retitled to Dataspace One; added "one install, two products" framing and a
  "patch (Patcher) control plane" section (ON via the FEAT-001 volume/env, sealed by the same
  `DLP_CA_KEK`, DLP-only by setting `DLP_PATCH_REPO_DIR` empty); documented that there is **no
  pmserver/pmagent/pmctl** — patch verbs are `dssonectl patch keygen|build|inspect|send`.
- `airgap-bundle.sh` bundle dir / tarball / `.sha256` basename `dataspace-dlp-${version}` →
  `dssone-${version}` (and matching INSTALL.md extract/verify commands).
- `production/docker-compose.yml` project `name: dataspace-dlp` → `dssone`; both
  `image: dataspace-dlp:${TAG}` → `dssone:${TAG}`; added a **commented, OFF-by-default** patch
  opt-in (env + server volume + top-level volume).
- `build.sh` built image tag `dataspace-dlp:${tag}` → `dssone:${tag}`.
- `README.md` / `.env.example` rebranded; noted that `DLP_PLATFORM_ADMIN_TOKEN` is now really
  read (via FEAT-001). `docker-compose.local.yml` / `local-up.sh` left unchanged (no pure
  brand strings; all `dlp` tokens are protected contracts).
- **NO** `DLP_*` env, `dlp_app`/`dlp_migrate`/`dlp_system` role, or `dlp`/`dlp_local` database
  name renamed anywhere.

### FEAT-003 — MSI: stage renamed agent binaries + Dataspace One branding
Commit `deb2f48`. Files: `deploy/msi/dataspace-dlp-agent.wxs`, `scripts/build-msi.sh`.
- `.wxs` File `@Source`/`@Id`: `dlp-agent.exe`/`dlp_agent.exe` → `dssone-agent.exe`/`dssone_agent.exe`;
  `dlp-browser-host.exe`/`dlp_browser_host.exe` → `dssone-browser-host.exe`/`dssone_browser_host.exe`;
  both CustomAction `FileKey`s updated in lockstep.
- Pure product strings → Dataspace One (Product Name, Description, INSTALLFOLDER Name, Feature
  Title, MajorUpgrade message, header comment + example command).
- `build-msi.sh` cp targets → `staging/dssone-agent.exe` / `staging/dssone-browser-host.exe`;
  msiinfo self-check grep `dlp_agent.exe` → `dssone_agent.exe` (lockstep with File `@Id`);
  output MSI renamed `DataspaceDLPAgent.msi` → `DataspaceOneAgent.msi`.
- **UNCHANGED/frozen:** UpgradeCode GUID, Component GUIDs (`Guid="*"`), CustomAction verbs/flags
  (`install -server -token` / `uninstall`), SERVER/TOKEN handling, x64 template, and the
  `dsdlp_ent_` enrollment-token prefix (the Windows service runtime identity is NOT changed).
- **Deferred to a later branding pass:** Manufacturer `Dataspace`, the installed service display
  name/identity, the `dsdlp_ent_` prefix, and renaming the `.wxs` source filename itself.
- **UNVERIFIED — cannot build here (no msitools/wixl); package has never been installed.**

### FEAT-004 — Docs: one platform / two products; four new ADRs
Commit `575e9c3`. Files: `README.md`, `docs/ARCHITECTURE.md`, `docs/FEATURES.md`,
`docs/ROADMAP.md`, `docs/features/08-vulnerability-patch-management.md`,
`docs/features/11-platform-deployment.md`, and new ADRs
`docs/adr/0010-patch-domain-on-postgres-rls.md`, `0011-one-agent-two-capabilities.md`,
`0012-per-endpoint-feature-entitlement.md`, `0013-dssone-naming.md`.
- README retitled Dataspace One; one-platform/two-products section; layout block now lists the
  four real binaries (`dssone-server`, `dssone-agent`, `dssonectl`, `dssone-browser-host`) +
  `internal/patch`, `internal/server/patch`, `internal/agent/patch`; `dlp-server`/`dsctl`
  command examples → `dssone-server`/`dssonectl`; UNVERIFIED banner; deferred Authenticode note.
- ARCHITECTURE: rebranded; `TENANCY_MODE=single` → `-tenancy single`; §3/§6 corrected so
  OpenSearch / object store / message bus are annotated "deferred / not built" per ADR-0007
  (no longer implied to exist); agent label `dlp-agent` → `dssone-agent`; patch folded into the
  API role (gated by `DLP_PATCH_REPO_DIR` + a sealer).
- `features/08` rewritten to reflect the folded-in patcher (Shipped 4 / Partial 1 / Not-started 2,
  all UNVERIFIED). `FEATURES.md` totals reconciled to 60/16/40 (= 116 items), internally
  consistent; only pillars 8 and 11 were re-audited. `features/11`: `-tenancy single`, one
  image/agent carries the Patcher, UNVERIFIED, Authenticode deferred. ROADMAP: new "Platform
  merge" note (Phases 1-7, four binaries, pm* deleted) + deferred Authenticode under M0.
- Four ADRs each record a rejected alternative and an UNVERIFIED aspect.

### FEAT-005 — Reconcile GitHub Actions release artifacts to the four real binaries
Commit `c384963`. File: `.github/workflows/release.yml`.
- Added `dist/dssone-browser-host-*` to the `actions/attest-build-provenance` `subject-path`
  list, closing a real gap where the shipped browser-host binary carried no SLSA provenance.
  `subject-path` now covers all four binary families + console tarball + SBOMs.
- `ci.yml` unchanged (make targets only, no binary names). No `pm*`/`dlp-*` artifact name
  remains in either workflow; `gh release create ... dist/*` unchanged.
- **UNVERIFIED — nothing built/run on this host.**

---

## 2. EXPLICIT no-build statement

**Nothing in Phase 7 was built, vetted, compiled, linted, formatted, or tested on this host.**
There is no Go toolchain, no `make`, no Docker, and no `msitools`/`wixl` available, and the shell
is unstable. The Go edit (FEAT-001), the compose/MSI/bundle edits (FEAT-001/002/003), the docs
(FEAT-004), and the release workflow (FEAT-005) were all validated by **reading and grepping the
files only.** No `go build`, `go test`, `go vet`, `gofmt`, `docker compose config`, `make msi`, or
`npm` command was executed. Every "passes in principle" / "expected green" statement is an
**UNVERIFIED** source-review inference.

---

## 3. Deferred CI verification commands (run these on a CI host with the full toolchain)

Run from the repo root on a machine with a Go toolchain, Docker + Compose, `msitools`/`wixl`, and
Node:

```sh
# Go deploy gate + build + static checks
go test ./deploy
go build ./...
go vet ./...
gofmt -l .

# Windows-specific vet + full CI test matrix (make wrappers)
make vet-windows
make test-ci            # == CI=1 go test -race -count=1 ./...

# Module hygiene: tidy must produce no diff
go mod tidy
git diff --exit-code go.mod go.sum

# Compose validity for all three manifests
docker compose -f deploy/airgap/compose.yml config -q
docker compose -f deploy/docker-compose.yml config -q
docker compose -f deploy/production/docker-compose.yml config -q

# MSI build (requires msitools/wixl; still does NOT prove the package installs)
make msi

# Web console
cd web/console && npm ci && npm test && npm run build
```

For `release.yml`, a tag push or `workflow_dispatch` must exercise the release workflow end to
end and confirm `actions/attest-build-provenance` resolves **every** `subject-path` glob — in
particular `dist/dssone-browser-host-windows-amd64.exe` and `dist/dssone-browser-host-windows-386.exe`
(the step fails if any glob matches no file).

---

## 4. DEFERRED items (explicitly out of scope for Phase 7)

1. **Repo-wide `dsctl`→`dssonectl` / `dlp-*`→`dssone-*` doc rename.** Only the files this phase
   edited had their binary names corrected. Residual `dlp-agent` / `dlp-browser-host` / `dsctl` /
   `dlp-server` strings remain in unedited files — e.g. `cmd/dssone-agent/main.go` usage text,
   `cmd/dssone-browser-host/main.go`, `docs/ROADMAP.md` (line ~311), `docs/AGENT.md`,
   `docs/AGENT_PROTOCOL.md`, `docs/DETECTION.md`, `runbooks/disaster-recovery.md`, other feature
   files, `e2e/README.md`, `web/extension/README.md`. This broad cosmetic branding pass is
   **DEFERRED**, consistent with how earlier phases deferred cosmetic renames.
2. **Phase-6 acquisition-zone Authenticode re-homing (per ADR-0009).** Still DEFERRED; noted
   honestly in ROADMAP's merge note and under the M0 CI bullet, cross-referencing ADR-0009 and the
   Phase-6 report.
3. **MSI Manufacturer + Windows service identity.** `Manufacturer="Dataspace"`, the installed
   Windows service display name / runtime identity, and the `dsdlp_ent_` enrollment-token prefix
   were intentionally left unchanged (frozen in earlier phases) and recorded for a later branding
   pass.
4. **`go.sum` reconciliation.** Any module-graph reconciliation (`go mod tidy` + the
   `git diff --exit-code go.mod go.sum` check above) is **left to CI**; it could not be run on this
   host.

---

## 5. Reminder

**A clean diff is NOT a green build.** Phase 7 is source-review-only. Treat Phase 7 as *unverified
until CI runs the commands in §3 and they pass.*
