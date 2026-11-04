# Phase 7 — packaging, deploy and docs rebrand to Dataspace One

Phase 7 rebrands the shipped artifacts from "Dataspace DLP" to "Dataspace One" (image name, MSI, air-gap bundle, build scripts), turns the folded-in patch control plane ON in the air-gap private edition via a literal repo directory, closes a latent `DLP_PLATFORM_ADMIN_TOKEN` config-ignored bug with a one-line Go edit, adds `dssone-browser-host` to the release SLSA attestation so all four real binaries are covered, and rewrites the docs (README, ARCHITECTURE, FEATURES pillars 8/11, ROADMAP, four new ADRs) to describe one platform with two products. The whole change is a locked-down host with no Go toolchain, Docker, or msitools, so everything is source-review-only and explicitly marked UNVERIFIED — judged here by reading the edits, not by a build.

Watch for: the air-gap manifest ships the patch control plane **ON** by default (literal `DLP_PATCH_REPO_DIR` + the pre-existing `DLP_CA_KEK_FILE` sealer satisfy the enable condition) — confirmed, and this is the stated intent, not a defect. The deploy gate (`deploy/deploy_test.go`) invariants all still hold against the edited manifests — confirmed by reading each test. No `DLP_*` env, `dlp_*` role, or `dlp` database name was renamed — confirmed. No phase7 `report.md` exists yet this iteration — expected, the report is produced after review, so not a blocking finding.

**Verdict**: APPROVED

## High-level view

The deploy gate is preserved. Every flag and env the edited air-gap and production manifests pass is one `cmd/dssone-server` declares or reads: the new `DLP_PATCH_REPO_DIR` is a real `os.Getenv` var (main.go:207) and the one-line `-platform-admin-token` default change makes `DLP_PLATFORM_ADMIN_TOKEN` a binary-read var too, which is exactly what lets a gated manifest set it without tripping `TestEveryEnvironmentVariableInAManifestIsRead`. Images stay digest-pinned with `pull_policy: never`, metrics stay on `127.0.0.1:9100`, migrate stays its own service with the schema-owning `dlp_migrate` role that the server service never holds, and `DLP_PATCH_REPO_DIR` was added as a literal mount path rather than a `${DLP_...}` substitution so `.env.example` correctly stays untouched and the two-way documentation check is not triggered.

The env/role/database contract is untouched. The rename is brand and binary names only — `dataspace-dlp:local` → `dssone:local`, `dlp-agent.exe` → `dssone-agent.exe`, the air-gap bundle name, the MSI product name — while `DLP_PLATFORM_ADMIN_TOKEN`, `DLP_CA_KEK`, `dlp_app`/`dlp_migrate`/`dlp_system`, and the `dlp` database name all remain. ADR-0013 records keeping that contract as a deliberate behaviour-not-brand decision.

The four real binaries are consistent across deploy, MSI, CI and docs, and no `pm*` reference survives in any edited file. The MSI wxs and build-msi.sh now stage `dssone-agent.exe` and `dssone-browser-host.exe`; release.yml's attest `subject-path` now lists all four families including the previously-omitted `dssone-browser-host-*`, closing a real gap where a shipped binary was unattested.

The docs are honest. UNVERIFIED banners are present on every patch/deploy/MSI claim, ARCHITECTURE no longer implies OpenSearch or an object store exist (both annotated "deferred / not built" per ADR-0007), the FEATURES pillar totals are arithmetically consistent (60/16/40 across 13 pillars), and the deferred Phase-6 acquisition-zone Authenticode re-homing is called out in ROADMAP. The one residual `dlp-agent` string in ROADMAP (line 311) sits in an unedited region and belongs to the explicitly-deferred repo-wide branding pass, so it is out of scope for this diff.

<details>
<summary>Issues (3)</summary>

1. **Patch ON by default in air-gap (informational)** — the private-edition manifest enables the patch control plane; this is the stated one-install-both-products intent, not a defect. Nothing to change; flagged so a reviewer expecting DLP-only is not surprised.
2. **Residual `dlp-agent` strings in unedited files** — `cmd/dssone-agent/main.go`, `cmd/dssone-browser-host/main.go` usage text and ROADMAP line 311 still say `dlp-agent`/`dlp-browser-host`. Out of scope (unedited this phase) and recorded as the deferred repo-wide branding pass; no action required in Phase 7.
3. **Phase7 `report.md` absent this iteration** — not yet written. Expected at this point in the loop; only becomes a finding if a later iteration's report omits the deferred CI command list. No action now.

</details>

<details>
<summary>Details</summary>

### Deploy gate invariants against the edited air-gap manifest

The gate in `deploy/deploy_test.go` is a textual contract over `{airgap/compose.yml, docker-compose.yml}` and `cmd/dssone-server`. Reading each test against the edited manifests:

The air-gap server gains `DLP_PATCH_REPO_DIR: /var/lib/dssone/patch-repo` in its `environment:` block. `containerEnv` matches it on a non-comment line, so `TestEveryEnvironmentVariableInAManifestIsRead` requires the binary to read it — and `sourceEnv` finds `os.Getenv("DLP_PATCH_REPO_DIR")` at main.go:207. Satisfied. Because the value is a literal path and not `${DLP_...}`, `composeVar` never matches it, so `TestEveryComposeVariableIsDocumented` is not triggered and `airgap/.env.example` correctly stays at exactly `DLP_BASE_URL`/`DLP_MIGRATE_PASSWORD`/`DLP_APP_PASSWORD`/`DLP_SYSTEM_PASSWORD` (confirmed: that file has no diff in this range).

The `-platform-admin-token` default changed from `""` to `os.Getenv("DLP_PLATFORM_ADMIN_TOKEN")` (main.go), mirroring the adjacent `-status-admin-token` and `-patch-repo-dir`. This is the honest fix for the latent bug where `deploy/production/docker-compose.yml` set `DLP_PLATFORM_ADMIN_TOKEN` but the binary never read it — the token was silently ignored and the platform account ops it gates were effectively unreachable. After the edit the env var is genuinely consulted, and the production manifest's config takes effect; the `.env.example` and README prose were updated to say so truthfully (confirmed).

The image/digest/pull-policy invariants are untouched: both server and migrate still pin `ghcr.io/dataspace-security/dssone-server@sha256:...` with `pull_policy: never`, so `TestTheAirgapManifestPinsEveryImageByDigest` and `TestTheAirgapManifestNeverPulls` hold (the patch role rides the existing server image — no new image was added, so the service/policy counts stay equal). The metrics port stays `127.0.0.1:9100:9100`. `DLP_CA_KEK` appears only as `DLP_CA_KEK_FILE`, never inline, so `TestSecretsAreMountedRatherThanPutInTheEnvironment` holds. Migrate remains a separate service gated by `service_completed_successfully` with `DLP_MIGRATE_DATABASE_URL`, and the server service still carries no `DLP_MIGRATE_DATABASE_URL` — it never holds the schema-owning role. The new `patch-repo` named volume and its server mount are orthogonal to every gate assertion.

### Patch enable condition and the air-gap "ON" decision

main.go gates `patchSvc` on both a repo dir and a sealer:

```
case cfg.patchRepoDir == "":   -> disabled
case sealer == nil:            -> disabled (repo set but no DLP_CA_KEK)
default:                       -> patch control plane available
```

The air-gap manifest sets a literal non-empty `DLP_PATCH_REPO_DIR` and already sets `DLP_CA_KEK_FILE`, so both conditions are met and the private edition ships with patch ON — the intended one-install/two-products behaviour. Production's `docker-compose.yml` keeps the `DLP_PATCH_REPO_DIR` line and the `patch-repo` volume commented, so patch is OFF there until an operator opts in. The asymmetry is deliberate and documented in both INSTALL.md and the production README (the air-gap doc also documents the DLP-only path: set the var empty).

### Four-binary consistency and the attestation gap it closes

release.yml's attest `subject-path` previously listed `dssone-agent-*`, `dssone-server-*`, `dssonectl-*` but omitted `dssone-browser-host-*`, even though `build-release.sh` builds the browser host for Windows amd64/386 and `gh release create dist/*` ships it. That meant a shipped binary carried no SLSA provenance. The one-line addition of `dist/dssone-browser-host-*` closes it; the attest list now maps one-to-one onto the four binary families `build-release.sh` emits, with no glob matching nothing.

The MSI path is consistent: the wxs stages `dssone-agent.exe` and `dssone-browser-host.exe` (File ids `dssone_agent.exe`/`dssone_browser_host.exe`), the custom actions reference `dssone_agent.exe`, and `build-msi.sh` copies into `dssone-agent.exe`/`dssone-browser-host.exe` and greps for `dssone_agent.exe` in its post-build verification. The product/output names became `Dataspace One`/`DataspaceOneAgent.msi`. No `pm*` string survives in any edited file; the only `pmserver`/`pmagent`/`pmctl` mentions are in prose that explains those binaries do **not** exist.

### Env/role/database contract preserved

The rename stayed on the brand and binary surface and never touched the operational contract. `DLP_PLATFORM_ADMIN_TOKEN`, `DLP_STATUS_ADMIN_TOKEN`, `DLP_PATCH_REPO_DIR`, `DLP_CA_KEK`/`DLP_CA_KEK_FILE`, and the `DLP_*_DATABASE_URL` family all keep their names; the `dlp_app`/`dlp_migrate`/`dlp_system` roles and the `dlp` database name are unchanged in the manifests. ADR-0013 records this as a deliberate choice — the identifiers are behaviour an operator already depends on, not branding.

### Docs honesty

UNVERIFIED banners are present and counted across README (5), ARCHITECTURE (3), feature 08 (7), feature 11 (3), and two ADRs. ARCHITECTURE §3/§6 no longer imply OpenSearch, an object store, or a message bus exist — each is annotated "deferred / not built" with an ADR-0007 cross-reference, and the threat-model table qualifies the OpenSearch row the same way. The FEATURES index totals add up: shipped 60, partial 16, not-started 40 across the 13 pillar rows (independently re-summed). FEAT-004's findings honestly flag that only pillars 8 and 11 were re-audited and that the prior not-started total carried a pre-existing off-by-one now reconciled to 40 — the kind of disclosure this standard wants. The deferred Phase-6 acquisition-zone Authenticode re-homing is called out in ROADMAP's merge note and under M0, cross-referencing ADR-0009 and the phase6 report.

### Deferred CI commands

The ROADMAP merge note and the FEAT findings record the exact deferred verification: `go build ./...`, `go vet ./...`, `go test ./deploy` (the gate), `CI=1 go test -race -count=1 ./...`, `gofmt -l .`, `docker compose -f deploy/airgap/compose.yml config -q` and `-f deploy/docker-compose.yml config -q`, and a release.yml tag/workflow_dispatch that forces `attest-build-provenance` to resolve every subject-path glob including the two browser-host Windows artifacts. These are the right checks and are correctly scoped as un-runnable on this host. The phase7 `report.md` is not written yet this iteration; since the report is produced after this review step, its absence is not a blocking finding.

</details>

<details>
<summary>File map</summary>

- `cmd/dssone-server/main.go` — `-platform-admin-token` default now reads `DLP_PLATFORM_ADMIN_TOKEN` (latent config-ignored bug fixed).
- `deploy/airgap/compose.yml` — literal `DLP_PATCH_REPO_DIR` + `patch-repo` named volume/mount; patch ON in private edition.
- `deploy/production/docker-compose.yml` — image `dssone:${TAG}`; commented patch opt-in; name `dssone`.
- `deploy/production/.env.example`, `deploy/production/README.md`, `deploy/production/build.sh` — rebrand + honest note that both platform tokens are now read.
- `deploy/airgap/INSTALL.md` — Dataspace One rebrand; patch control plane section; no `pm*` binaries.
- `deploy/msi/dataspace-dlp-agent.wxs`, `scripts/build-msi.sh` — MSI product/binary names → dssone; `DataspaceOneAgent.msi`.
- `scripts/airgap-bundle.sh` — bundle name `dssone-<version>`.
- `.github/workflows/release.yml` — attest `dssone-browser-host-*` added (all four binaries covered).
- `README.md`, `docs/ARCHITECTURE.md`, `docs/FEATURES.md`, `docs/ROADMAP.md`, `docs/features/08-*.md`, `docs/features/11-*.md` — one-platform/two-products rewrite, OpenSearch/object-store drift corrected, UNVERIFIED + Authenticode-deferred notes.
- `docs/adr/0010..0013` — four new ADRs (patch-on-Postgres+RLS, one-agent-two-capabilities, per-endpoint entitlement, dssone naming).
- `.agents/tasks/phase7-packaging-deploy-docs/features/FEAT-00{1..5}.json` — feature records with source-review findings.

Full diff: `git -C Dataspace-DLP diff d0ae43e..HEAD`

</details>
