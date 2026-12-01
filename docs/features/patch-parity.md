# Patch Parity — Living Checklist

Live gap list from PATCH-MANAGEMENT-README.md §3. Updated as each WP closes its gaps.

## Phase P0 — Setup
- [x] P0.1 `patch-parity` branch, migration blocks reserved
- [x] P0.2 Untagged legacy acquisition files pass tests without tag
- [x] P0.3 7 failing legacy tests fixed or retired

## Phase P1 — Existing features (streams 1 + 2 + 4)
- [x] P1-1 Approval rules + severity deadlines (G-01, G-17)
- [x] P1-2 Lost after install (G-02)
- [x] P1-3 Unconfirmed after 6 h (G-03)
- [x] P1-4 Deployment form and actions (G-04–G-09, G-60)
- [x] P1-5 Agent runtime (G-07, G-10–G-13)
- [x] P1-6 Agent sync to 0.10.2 (G-14)
- [x] P1-7 11 device statuses (G-15). The page reads `lost_after_install` and `failed` from `patch_targets`. A later check-in puts a lost target back to installed and audits `target.recovered_after_install`. A build whose UBR is not in the checkpoint table stays missing until inventory names the KB.
- [x] P1-8 Delete old patches (G-16)

## Phase A — Acquisition (stream 3)
- [x] A1 Acquisition CLI (G-20–G-28; CRL intake, macOS Developer ID + notarization check, MSIX PowerShell check wired)
- [x] A2 Auto runner (G-29; `dssonectl acquire auto` + systemd/launchd/Task Scheduler service units)
- [x] A3 Auto-download policy (G-30; `patch_acq_policies`, `patch_acq_policy_pending`, two-person approval, Run now, Automation UI)
- [x] A4 Imports (G-31–G-37; evidence retention, scanner hook, inbox drop-dir watcher, status reports + stale 8d alert, Imports UI)
- [x] A5 Library + requests (G-38–G-40; Library API/UI, Needed importability reasons & Request import action)

## Phase D/E — Deployments and endpoints (stream 4)
- [x] D2 Maintenance windows + network limits (G-50, G-51; server/dispatch/ticket/agent window + site speed & cap enforcement + Windows UI)
- [x] D3 Linked prerequisite deployments (G-52)
- [x] D4 Exceptions incl. group scope (G-53, G-54)
- [x] E1 Patch history + CSV, remote restart, site/owner/criticality, tokens & IP SANs (G-55–G-59)

## Phase N/R — Alerts, reports, evidence (stream 5)
- [x] N1 Patch alerts, SMS, delivery log, approver retry loop & Notifications Delivery Log UI (G-70–G-76)
- [x] R1 Patch reports CSV/PDF + daily trend (G-80, G-81)
- [x] R2 Signed report packs + SOC 2 / PFRDA (G-83–G-87; signing, redaction, `verify-report`, attestations, report-profiles & signing-key APIs, SOC 2/PFRDA; console: redacted-copy toggle, Verification & sign-off section, Assess per pack and profiles list)
- [x] R3 Audit PDF, WORM exporter (`audit_export_checkpoints`), and `dssonectl verify-audit` (G-82, G-88–G-90)

## Phase I/O — Identity and on-prem (stream 6)
- [x] I1 Local accounts, password/unlock/login HTTP routes, TOTP/lockout, and console Sign-in/Settings UI (G-100–G-105)
- [x] O1 Ubuntu installer (G-110–G-113)
- [x] O2 Backups (G-114). `server_settings` and `backup_manifests` force row-level security (0361). The backup sweeper still uses the system role, which bypasses it.
- [x] O3 Server page, metrics token, fuzzing (`Settings → Server` UI wired to `/api/v1/admin/server`) (G-115–G-117)

## Phase Z — Cutover
- [x] Legacy SQLite server deleted: `internal/patch/{store,server,e2e,backup,compliance,auditexport,intake,oidc,totp}`. Acquire, intel, pdf, transfer and the other shared libraries stay, and their tests run on the default build.
- [x] `modernc.org/sqlite` stays. `internal/patch/acquire/intel.go` opens the winget community index read-only. That is not the retired server.
- [ ] Merge `patch-parity` → `main` only after an explicit OK (`main` auto-deploys).
- [ ] Freeze `Dss-Offline-Patcher`. That repo is separate; this branch does not change it.
- CI still has a `build-legacy` job. `make build-legacy` now builds the default tree and prints that the tag is gone.

## After Z
- [x] S-01 agent refuses scripts unless signed ops says execution is on
- [x] X1 `.dmg` / `.zip` recognized in installers.json. `scripts/build-macos-dmg.sh` builds both on a Mac after `build-macos-pkg.sh`. It has not been run here.
- [x] X4 enrollment-token sweeper: expired and exhausted tokens are revoked and audited; an unused token still inside its window (golden image) is left alone (`SweepEnrollmentTokens`)
- [x] X2 `dssonectl acquire wsus-import -out file.intel.json` writes a snapshot. The inbox stores it and copies each KB into the Library as `wsus:<KB>`, marked not importable because the export has no file.
- [x] Local hard stop: `scripts_disabled` and `remote_sessions_disabled` in the agent `config.json` refuse those features even when the signed ops document allows them.
- [x] X3 MSI UpgradeCode is stored from the package at intake and matched when the agent reports the same code (ProductCode may have changed). The Windows agent reads Installer\UpgradeCodes.
- [x] G-70 condition alerts: exception expiry uses `patch.expiring_exception`; out-of-support builds, stale intel (8 days) and a vendor root expiring within 30 days emit on the automation pass, at most once a day. Lost-after-install was already wired. A sign-in within 7 days of `reset-admin` emits `patch.recent_reset_approved`.
- [x] G-74 mail and SMS routes retry three times; an instant email does the same before the digest picks the row up.
- [x] G-82 the overview shows the last audit-chain check and links to the audit log.
- [x] G-89 `GET /api/v1/patch/packages/{id}/lifecycle` returns the evidence export. Reports has a download, and `dssonectl patch lifecycle -to -token-file -package` fetches the same JSON.
- [x] G-27 every redirect hop is a new request through `Guard.RoundTrip`, which re-checks the host allowlist. `TestGuardRedirect` refuses a listed host that redirects to one that is not listed.
- [x] G-13 the sim platform is `agent.json` `"platform": "sim"`. That is the runtime test stand-in; there is no separate compile flag.
- [x] G-12 Windows install already runs MSI, MSU, EXE (`installExe`), portable, archive and MSIX. macOS install runs `.pkg` only; `.dmg` and `.zip` are recognized at intake and are not an install path.
- [x] Repair is a deployment operation. The ticket carries the payload. Windows MSI repair runs `msiexec /fa` on the product code; EXE, portable and other kinds re-run the installer. A revoked package cannot be repaired.
- [x] Driver, firmware and feature-upgrade package kinds. A driver is an INF added with pnputil and detected by that INF name. Firmware runs the vendor command named in the manifest; the agent does not flash UEFI itself. A feature upgrade runs the setup payload and is present once the device build is at or past the target.
- [x] Per-app repair: a package may name repair argv. Windows uses it instead of msiexec /fa or a second install. EXE packages may also set exe.repair_args. Detection stays the EXE detect block, the MSI UpgradeCode, the driver INF, the firmware id, and the feature target build.
- [x] A site distribution point (`PUT /api/v1/patch/distribution-points/{site}`) is an https origin. The download grant offers `mirror_url` (the object sha256 on that origin) and the agent falls back to the central grant. There is no replication tree.
- [x] Block a package from the catalogue. Dispatch will not send it, a device that already holds the ticket will not install it, and "also remove it" opens a rollback for approval.
- [x] A verified install that leaves inventory becomes drifted. The device is not compliant. With auto-repair on, a repair deployment is opened for approval. The package showing up again returns the target to verified.
- [x] CVE risk scores are an imported file (`POST /api/v1/patch/cve-scores`), the same shape as the KEV catalogue. The server does not call NVD or FIRST. A package row shows the highest imported CVSS among its CVEs, and that CVE's EPSS. A blank score means the file did not name it. WSUS protocol, a replication hierarchy, a 500-sim nightly, chaos, backup drill, Postgres HA, diag, KMS, SBOM, FIPS and Terraform stay out of this pass.
- [ ] Lab: G-120 / G-121 Windows 10/11 VMs and a real MSI, G-123 Postgres HA rehearsal. These need machines this tree does not have.
- [x] G-101 a private tenant with no saved sign-in rules is MFA-mandatory. A hosted tenant, and a saved "off", stay as they were.
- [x] G-102 confirming an authenticator mints 10 recovery codes, shown once. `POST /api/v1/me/recovery-codes` replaces them. `POST /api/v1/auth/local/recovery` spends one on a private install.
- [x] G-103 authenticator failures use their own growing lock (`mfa_lockouts`) and raise the sign-in-flood alert when the lock starts. A recovery code clears it.
- Agent patch engine default version string is 0.10.2 (G-14). The linker may still override it.
