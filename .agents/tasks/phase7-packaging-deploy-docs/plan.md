# Implementation Plan — Phase 7: packaging, deploy, docs

Final phase of merging the offline-patcher into Dataspace One. Branch
`phase1-rename-unify` (HEAD d0ae43e). SOURCE/MANIFEST/DOCS EDITS ONLY — no container
builds. Locked-down Windows host: NO Go toolchain / make / Docker / msitools; NOTHING is
built or tested locally and NO green-build claim may be made. One commit, message starts
`Phase 7:`. Stage named files only (never `git add -A`). An honest UNVERIFIED report with
exact CI commands lands at `.agents/tasks/phase7-packaging-deploy-docs/report.md`.

Confirmed by reading the source, the merged `cmd/dssone-server` declares flags
`role, tenancy, addr, agent-addr, agent-url, agent-cert, agent-key, migrate, verify, rekey,
console-dir, metrics-addr, health-check, license, platform-admin-token, content, base-url,
smtp-host, smtp-port, smtp-from, status-admin-token, region, accept-kek-change, signup,
dev-principal, trusted-proxies, patch-repo-dir` and reads env
`DLP_DATABASE_URL, DLP_SYSTEM_DATABASE_URL, DLP_MIGRATE_DATABASE_URL, DLP_CA_KEK,
DLP_CA_KEK_NEXT, DLP_KMS_*(+_NEXT_*), DLP_LICENSE_FILE, DLP_CONTENT_FILE, DLP_SMTP_USERNAME,
DLP_SMTP_PASSWORD, DLP_STATUS_ADMIN_TOKEN, DLP_DEV_TOKEN, DLP_PATCH_REPO_DIR` (all with a
`_FILE` variant). `-patch-repo-dir` defaults to `os.Getenv("DLP_PATCH_REPO_DIR")`;
`-status-admin-token` to `os.Getenv("DLP_STATUS_ADMIN_TOKEN")`; **`-platform-admin-token`
has NO env backing** (default `""`) — the one real reconciliation gap. The deploy gate's
manifest list is exactly `{airgap/compose.yml, docker-compose.yml}`; both pass today.

- [ ] 1. Reconcile the deploy gate + gated manifests with the merged binary; add an
      OFF-by-default patch repo to the air-gap manifest (FEAT-001).
      Change `cmd/dssone-server/main.go`'s `-platform-admin-token` default from `""` to
      `os.Getenv("DLP_PLATFORM_ADMIN_TOKEN")` (mirrors `-status-admin-token`), so the gate's
      `sourceEnv` now sees it as read and production's existing `DLP_PLATFORM_ADMIN_TOKEN`
      stops being dead config. In `deploy/airgap/compose.yml` add a named `patch-repo:`
      volume, mount it into `server` at `/var/lib/dssone/patch-repo`, and set
      `DLP_PATCH_REPO_DIR: /var/lib/dssone/patch-repo` as a LITERAL value (not a `${...}`
      substitution, so `.env.example` need not change). The air-gap server already sets
      `DLP_CA_KEK_FILE`, so the sealer exists and the patch role turns ON for the private
      edition (one install, both products). `deploy_test.go` itself needs NO logic change.
      Files: cmd/dssone-server/main.go, deploy/airgap/compose.yml
      Verify: `go test ./deploy` (the textual gate) and `go build ./...` + `go vet ./...` +
      `gofmt -l .` pass in CI; `docker compose -f deploy/airgap/compose.yml config -q`. (All
      DEFERRED — cannot run here.)

- [ ] 2. Fold the air-gap + production install into one-image/one-agent two-product, and
      rebrand build-time/doc strings to dssone-* / Dataspace One (FEAT-002). Depends on 1.
      Update `deploy/airgap/INSTALL.md` (title + a Patcher section: patch repo on the same
      image/agent, no pm* binaries, `dssonectl patch …`), rename the air-gap bundle basename
      in `scripts/airgap-bundle.sh` to `dssone-${version}` (keep IMAGE
      `ghcr.io/dataspace-security/dssone-server`), rebrand `deploy/production/
      docker-compose.yml` project `name:`/image to `dssone` + add a commented patch opt-in,
      update `deploy/production/build.sh` image tag to `dssone:${tag}`, update
      `deploy/production/README.md` + `.env.example` (note DLP_PLATFORM_ADMIN_TOKEN now
      works), touch-up `deploy/docker-compose.local.yml`/`local-up.sh` brand strings only.
      DO NOT rename any `DLP_*` env, `dlp_app/dlp_migrate/dlp_system` role, or `dlp`/
      `dlp_local` DB name.
      Files: deploy/airgap/INSTALL.md, scripts/airgap-bundle.sh,
      deploy/production/docker-compose.yml, deploy/production/build.sh,
      deploy/production/README.md, deploy/production/.env.example,
      deploy/docker-compose.local.yml, deploy/local-up.sh
      Verify: `go test ./deploy` still passes; `docker compose config -q` on airgap +
      docker-compose + production. (DEFERRED.)

- [ ] 3. MSI: stage the renamed agent binaries and rebrand pure strings (FEAT-003).
      Independent. In `deploy/msi/dataspace-dlp-agent.wxs` rename File `@Source` to
      `dssone-agent.exe` / `dssone-browser-host.exe` (and `@Id` to `dssone_agent.exe` /
      `dssone_browser_host.exe`, plus the two CustomAction `FileKey`), rebrand product
      strings to "Dataspace One" (Product Name, Description, INSTALLFOLDER, Feature Title,
      MajorUpgrade message, header comment+example). In `scripts/build-msi.sh` rename the
      two staging `cp` targets to `dssone-agent.exe`/`dssone-browser-host.exe` and the
      msiinfo grep from `dlp_agent.exe` to `dssone_agent.exe` (lockstep with the `@Id`), and
      rename the output to `DataspaceOneAgent.msi`. KEEP UpgradeCode/Component GUIDs,
      CustomAction verbs (`install -server -token`, `uninstall`), SERVER/TOKEN handling, x64
      template, and the `dsdlp_ent_` token prefix + Windows service identity UNCHANGED
      (record those as a later branding pass).
      Files: deploy/msi/dataspace-dlp-agent.wxs, scripts/build-msi.sh
      Verify: UNVERIFIED — no msitools here. DEFERRED: `make msi` after `make release`
      builds + the msiinfo self-checks pass; still not an install.

- [ ] 4. Docs: one platform / two products narrative + ADRs, kept honest (FEAT-004).
      Independent. Add ADRs `docs/adr/0010`-`0013` (patch-on-Postgres+RLS; one-agent
      fail-open vs fail-safe; per-endpoint feature entitlement; dssone naming incl. keeping
      the DLP_*/dlp_* contracts), 0007 template. Retitle/reframe `README.md` (four real
      binaries, no pm*, a-la-carte per-endpoint model, superadmin plane, new ADRs; fix
      `dlp-server`→`dssone-server` in edited lines). Correct `docs/ARCHITECTURE.md` §2
      (Dataspace One, `-tenancy single` not `TENANCY_MODE`), §3 (OpenSearch/Object-Storage
      do NOT exist per ADR-0007), §4 (`dssone-agent`). Rewrite `docs/features/
      08-vulnerability-patch-management.md` as shipped-but-UNVERIFIED and fix
      `docs/FEATURES.md` counts; update `docs/features/11-platform-deployment.md`
      (`-tenancy single`, one image/two products); add a merge note + deferred Authenticode
      re-homing note to `docs/ROADMAP.md`. Record the repo-wide `dsctl`/`dlp-*` doc rename
      as a DEFERRED branding pass.
      Files: docs/adr/0010-*.md … 0013-*.md (new), README.md, docs/ARCHITECTURE.md,
      docs/FEATURES.md, docs/features/08-vulnerability-patch-management.md,
      docs/features/11-platform-deployment.md, docs/ROADMAP.md
      Verify: prose/consistency review (counts add up, no pm*/dlp-* in edited sections,
      UNVERIFIED notes present). No build.

- [ ] 5. Reconcile the release artifact list to the four real binaries (FEAT-005).
      Independent. In `.github/workflows/release.yml` add `dist/dssone-browser-host-*` to the
      attest-provenance `subject-path` (it ships via `gh release create dist/*` and is built
      by `build-release.sh` but is currently NOT attested). `ci.yml` needs no change
      (make targets only; no binary names). No pm*/dlp-* names remain.
      Files: .github/workflows/release.yml
      Verify: DEFERRED — a tag/workflow_dispatch runs release.yml; attest must resolve every
      glob incl. the two dssone-browser-host windows artifacts.

- [ ] 6. Final commit. Stage exactly the files touched in items 1-5 (named, never `-A`),
      and the `.agents/tasks/phase7-packaging-deploy-docs/` artifacts/report. One commit,
      message starts `Phase 7:`. Do NOT push, do NOT reconcile go.sum locally (CI runs
      `go mod tidy`). Write the UNVERIFIED report (see Digest) with the exact CI commands.

## Digest

Build/test are DEFERRED to CI (no toolchain here). Authoritative CI commands:
`go test ./deploy` (the textual deploy gate — the one that matters for items 1-2),
`go build ./...`, `go vet ./...`, `gofmt -l .` (expect empty), `make vet-windows`,
`make test-ci` (= `CI=1 go test -race -count=1 ./...`, needs Docker/Postgres),
`go mod tidy && git diff --exit-code go.mod go.sum`, `docker compose -f <file> config -q`
for airgap/docker-compose/production, `make msi` (needs msitools), and
`cd web/console && npm ci && npm test && npm run build`. A clean diff is NOT a green build.

- `cmd/dssone-server/main.go` — flag block in `main()`. Change
  `flag.StringVar(&cfg.platformAdminToken, "platform-admin-token", "", …)` →
  default `os.Getenv("DLP_PLATFORM_ADMIN_TOKEN")` (one line; mirrors the adjacent
  `-status-admin-token`/`-patch-repo-dir`). The only Go edit in Phase 7; UNVERIFIED.
  Covered by `go test ./deploy` + `go build ./...`. Today: builds green on `main`-equivalent
  HEAD per Phase 6 report (UNVERIFIED here).
- `deploy/deploy_test.go` — the gate (package `deploy_test`). NO edit expected; the merged
  binary's new flags/env are already visible to its regexes. Tests that must still pass:
  `TestEveryFlagInAManifestExists`, `TestEveryEnvironmentVariableInAManifestIsRead`,
  `TestTheAirgapManifestPinsEveryImageByDigest`, `…NeverPulls`,
  `TestSecretsAreMountedRatherThanPutInTheEnvironment`, `…MetricsPort…Loopback`,
  `TestMigrationsRunToCompletionBeforeTheServer`, `TestBootstrap*`,
  `TestNoManifestBundlesAServiceNothingUses`, `TestEveryComposeVariableIsDocumented`.
- `deploy/airgap/compose.yml` — add `patch-repo:` volume + server mount +
  literal `DLP_PATCH_REPO_DIR`. Covered by `go test ./deploy`. No `${DLP_...}` added, so
  `deploy/airgap/.env.example` is UNCHANGED.
- `deploy/airgap/INSTALL.md`, `scripts/airgap-bundle.sh` — branding + bundle basename
  `dssone-${version}`; keep digests/pull_policy/bootstrap chmod. No automated test; reviewed.
- `deploy/production/{docker-compose.yml,build.sh,README.md,.env.example}` — rebrand local
  image `dataspace-dlp`→`dssone`, commented patch opt-in; NOT gated by `deploy_test.go`
  (covered only by `docker compose config -q` in CI). `deploy/docker-compose.local.yml`,
  `deploy/local-up.sh` — brand touch-ups only; NOT gated.
- `deploy/msi/dataspace-dlp-agent.wxs`, `scripts/build-msi.sh` — staged binary rename
  (`@Source`/`@Id`/`FileKey` + cp targets + msiinfo grep in lockstep) + brand strings +
  output `DataspaceOneAgent.msi`. Keep GUIDs, CustomAction verbs, `dsdlp_ent_`, x64. Test:
  `make msi` (msitools), UNVERIFIED here; never installed (per the wxs's own note).
- `README.md`, `docs/ARCHITECTURE.md`, `docs/FEATURES.md`,
  `docs/features/08-vulnerability-patch-management.md`,
  `docs/features/11-platform-deployment.md`, `docs/ROADMAP.md`,
  `docs/adr/0010-*.md`..`0013-*.md` (new) — one-platform/two-products narrative, ADRs,
  OpenSearch/object-storage drift fix, `-tenancy single`, UNVERIFIED + deferred-branding +
  deferred-Authenticode notes. No build; prose/consistency review.
- `.github/workflows/release.yml` — add `dist/dssone-browser-host-*` to attest
  `subject-path`. `ci.yml` — no change. Test: a tag/workflow_dispatch run of release.yml.

Deferred / recorded (not done this phase): repo-wide `dsctl`→`dssonectl` and
`dlp-*`→`dssone-*` doc rename across untouched docs (AGENT.md, AGENT_PROTOCOL.md,
DETECTION.md, runbooks/, other feature files); the Phase-6 acquisition-zone Authenticode
re-homing (EV cert, months lead time — ADR-0009); MSI Manufacturer value and installed
Windows service display-name/identity; `go.sum` reconciliation (CI `go mod tidy`).
