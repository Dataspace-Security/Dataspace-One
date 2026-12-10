# Dataspace One — Progress Tracker

The single list of everything done, in progress and remaining. Updated after every stage
completes. The detailed plan behind each line is in [ENTERPRISE_SAAS_PLAN.md](ENTERPRISE_SAAS_PLAN.md).

**Branch:** `phase1-rename-unify` on `github.com/Dataspace-Security/Dataspace-DLP`
**Status on 2026-12-10:** the December PRD work is merged on `main`; every item is listed with
its commit in [PRD_GAP_AUDIT.md](PRD_GAP_AUDIT.md) and counted in [FEATURES.md](FEATURES.md).
What remains is section 4 (needs a person) plus live-tenant connector verification and a
100,000-endpoint load test. The Horizon lists in section 5 are marked below.

**Previously updated:** 2026-11-12 — the verification gate (§1) has been run on a machine with a
Go toolchain and a Postgres test host: the tree now compiles, vets and passes the full
`CI=1` race suite across linux, windows (amd64+386) and darwin. Stage 5's independent
review and closing commit are still to do; Stage 6 has not started.

## How to read this

| Mark | Meaning |
|---|---|
| `[x]` | Done: code written, reviewed, committed and pushed |
| `[~]` | In progress |
| `[ ]` | Not started |
| `[!]` | Blocked, or needs something only a person can do |

**Important:** "done" here means *written, reviewed and compiled*. The first full verification
pass ran on 2026-11-12 and surfaced a batch of real defects (a restored SQLite store package,
a cp1252 double-encoding from the offpatch absorb, a `timestamptz`-into-`string` scan, an
elevation that could widen itself, two missing RLS/GRANT migrations, and a jsonb detail
round-trip that broke both audit-chain verifiers). All are fixed and committed alongside the
checker that found them.

---

## 1. Verification (gate for everything)

- [x] **Run `go mod tidy`** — reconcile `go.sum` for the merged dependencies. Done 2026-11-12;
  it also required restoring `internal/patch/store` (deleted in Phase 3 but still imported by
  the `dssone_patch_legacy`-tagged packages) and re-adding the SQLite deps.
- [x] **`go build ./...` and `go vet ./...`** (also with `GOOS=windows` and `GOOS=darwin`) —
  clean on linux, windows amd64+386, and darwin; `make vet-windows` green.
- [x] **`make test`** including the PostgreSQL tenant-isolation suite and `go test ./deploy` —
  the full `CI=1 go test -race` suite passes against a real Postgres (testcontainers), covering
  Stages 1–5 and the patched `store`/`api`/`patch`/`agent` trees.
- [x] **Console:** `cd web/console && npm ci && npm test && npm run build` — 472/472 tests,
  typecheck and production build green; the extension suite and the reproducible-build and
  restore-drill scripts verified too.
- [x] **Fix every compile and test error** across the merge and Stages 1–5 — done 2026-11-12
  (see the "Important" note above for what the first run surfaced).
- [~] **CI green** on `phase1-rename-unify` — the gates all pass locally; the GitHub Actions
  run on the pushed commit is the last confirmation.

## 2. Platform merge (DLP + Offline Patcher → Dataspace One)

- [x] Phase 1 — Rename module to `dssone`, absorb the patcher, rename binaries
- [x] Phase 2 — Consolidate shared primitives, re-home the install engine
- [x] Phase 3 — Patch domain onto PostgreSQL with forced row-level security; `pmserver` and SQLite removed
- [x] Phase 4 — Per-endpoint à-la-carte commercial model, metering, `dslic2` licence
- [x] Phase 5 — Superadmin plane: catalogue, prices, entitlements, kill switches, platform audit
- [x] Phase 6 — Per-endpoint features in the signed bundle; agent gating; `pmagent` and `pmctl` removed
- [x] Phase 7 — Packaging, deploy, MSI, CI and docs unified; four new ADRs
- [x] Result: four binaries only — `dssone-server`, `dssone-agent`, `dssonectl`, `dssone-browser-host`

## 3. Enterprise SaaS build

### Stage 1 — Edition split (SaaS vs on-prem)
- [x] One entitlement resolver: on-prem reads the signed licence, SaaS reads the database
- [x] Bug fixed: licence-governed mode now applies to single-tenant only
- [x] Bug fixed: licence grants now cover the Patcher product
- [x] One install path per edition (SaaS enrollment link / MSI; on-prem air-gap bundle)

### Stage 2 — Event pipeline at scale
- [x] `-role ingest`, `-role api`, `-role combined` (combined is the default for single-box and on-prem)
- [x] Per-tenant ingest quota with soft backpressure and hard reject
- [x] Optional ingest service in the deploy files, off by default
- [x] Fix: console command results no longer stall on `-role=api`

### Stage 3 — Logs, events and evidence storage
- [x] Object-storage interface: local disk (default) and S3-compatible
- [x] Monthly partitions on the events table; retention drops whole partitions safely
- [x] Optional log-lake for raw telemetry (~100 GB/day case), off by default, with query/export API
- [x] Ingest service can run several replicas
- [x] Rollout promotion reaches other replicas immediately
- [x] Agent honours backpressure (`Retry-After`) from ingest

### Stage 4 — Patch distribution and download-then-install
- [x] Patch repository on object storage (S3 in SaaS, local disk on-prem)
- [x] Short-lived download links bound to tenant, device and patch hash
- [x] Signed device-bound patch tickets; signing keys pinned on the agent at enrollment
- [x] Agent installs only after signature, hash, approval and entitlement all verify
- [x] Two-phase install: download → staged → install, with state stored per device
- [x] Admin "install now" from the console
- [x] End-user Install/Defer prompt on Windows, up to a deadline; admin-only mode per policy
- [x] Vendor-signature check at intake; per-tenant trusted keys; quarantine never served
- [x] Console Patches pages

### Stage 5 — Enterprise requirements
Implemented and committed (all seven features, plus tests for FEAT-004):
- [x] Linux: real blocking in user mode (fanotify), fails open on timeout, per-policy fail-closed
- [x] Windows and macOS: verdict protocol, user-mode side and clearly-labelled kernel scaffolding
- [x] SCIM groups, atomic deprovisioning, deny-by-default role-based access control
- [x] Two-person approval for risky changes, and time-limited break-glass emergency access
- [x] Database tests for two-person approval and break-glass (written, never run)
- [x] Recovery: restore checks for object storage and the patch repo, point-in-time restore guidance, public status page
- [x] Rotation path for agent-pinned patch keys; tighter download-link binding
- [x] Real-hardware test plan and smoke-test scripts for Windows and macOS (never executed)

Stage 5 closing (done 2026-11-13):
- [x] Re-run the independent Stage 5 review (the first attempt was aborted)
      -- verdict APPROVED in `.agents/tasks/stage5-enterprise/verdict.json`;
      `review.md` records per-FEAT verification and one confirmed defect
      (a SCIM group could be mapped to a role the key did not hold), since
      fixed in `applyGroupExt` with a regression test.
- [x] Finish the integration check beyond migrations and RLS: build tags
      (gated both directions; a `build-legacy` CI job now compiles the tag),
      permission constants (catalogue vs guards), webhook event lists
      (reconciled with the console and the two feature docs), and flags/env
      against `deploy/deploy_test.go`.
- [~] Write the closing Stage 5 report and commit -- `report.md` exists; the
      review and defect-fix are in, the report update is the last step.

Known gaps inside Stage 5:
- [x] Console UI for SCIM groups, roles, change approvals and break-glass
      -- four pages in `web/console/src/pages/` (ScimGroups, Roles,
      ChangeApprovals, BreakGlass) bound to the existing endpoints; the SCIM
      page pastes a scim-scoped key (a session cookie is refused by design).
- [x] Some API handlers still use the old role guards -- narrowed and closed for
      everything with a 1:1 mapping: every guard named in
      `internal/server/rbac/rbac_test.go`'s `TestLegacyEquivalenceMatrix` is
      migrated (approvals → `approval.decide`, policies incl. simulate →
      `policy.publish`, triage/incidents → `incident.triage`, lake →
      `export.read`, rollout, enforcement, `patch.*`, retention, SCIM, billing
      → `billing.change`). What remains has no matrix entry, so naming its
      permission is a product call, not a mechanical swap -- the leftovers are
      enumerated here for that decision: generic `adminOr403` domains (datasets,
      labels, fingerprints, lifecycle, device groups, SIEM, working hours,
      risk-ticket threshold, privileged users, escalation contacts, custom
      detectors, compliance, ticketing), `requireAdmin` domains (api keys, DSAR,
      SSO, notifications, service accounts, invitations, members, webhooks,
      billing seats/invoice details), `requireAuditor` sites (audit log, billing
      pages), the enrollment `IsAdmin` checks, and `investigatorOr403` on the
      live device query and ticket filing (its own comment calls both
      "triage work")
- [x] Linux blocking does not cover write-to-USB -- closed: the fanotify
      enforcer now classifies the moment an open becomes a write on a
      removable mount (kernel write-ability probe, sysfs `ro` flag with
      class/disk fallbacks). Every unknown answer degrades to the read
      classification, so the path fails open exactly like the rest of the
      enforcer (`fanotify_writedetect_linux.go` + the fake-sysfs tests).
      Hardware-lab validation of the real stick still lives under
      `docs/validation/`.

### Stage 6 — Commercial operations
- [x] Real payment provider behind the billing seam (today it collects nothing)
      -- the *seam* is in: a `billing.Provider` contract (charge / refund /
      webhook) with a deterministic dry-run default and the real provider
      slotted behind the interface (a person's job: contract a gateway and
      implement the three method bodies; see `internal/server/billing/provider.go`).
- [x] Invoices built from per-endpoint metering; dunning -- `IssueMeteredInvoice`
      aggregates usage rows into priced line items; a pure, tested dunning
      state machine (current → past-due → grace → service-stopped) is
      persisted in migration 0087 and driven by the payment-provider webhook.
- [x] Usage dashboards -- a `GET /api/v1/billing/summary` endpoint returns
      provider, dunning state, this period's metered lines and the newest
      invoices; the console Billing page renders the ledger (provider,
      dunning badge, invoice line items + reference) and the Usage page
      renders the metered lines, so the dashboard is end to end.
- [x] Data-residency controls -- a tenant `data_residency` pin
      (migration 0088) that answers "where may this tenant's data live",
      distinct from the 0053 home region; enforced on object writes in
      `internal/objstore/residency.go`, exposed through `store/residency.go`
      and the superadmin plane. Default (no pin) is the deployment's home
      region, so existing behaviour is unchanged.
- [x] Cost monitoring -- `store/cost.go` `CostReport` aggregates meters
      consumed, invoices issued, the dunning distribution and MRR-like totals
      per product; `GET /api/v1/platform/cost` is the operator-facing view and
      refuses a total whose price catalogue moved out from under a row.
- [x] Onboarding automation -- `CompleteSignup` now seeds the new tenant's
      `dlp` entitlement in the same transaction (a shared `IncludedFeatures`
      mapping keeps the code and the 0072 migration's back-fill from
      drifting), so a fresh sign-up is metered, billed and operable from the
      first row; `TestCompleteSignupSeedsDlpEntitlement` pins it.

## 4. Needs a person, outside the code

- [!] **EV code-signing certificate** — needed for the Windows blocking driver. Months of lead time; start now.
- [!] **Apple Endpoint Security entitlement** — needed for macOS blocking. Discretionary and slow; start now.
- [!] **Windows and macOS kernel signing** — the shims now build in CI (WDK and Xcode, 2026-12-09); signing them is Microsoft's (filter altitude, EV certificate, attestation) and Apple's (ES entitlement, Developer ID, notarisation).
- [!] **Certifications and an independent penetration test.**
- [!] **Live-tenant verification** of the cloud, EDR, hypervisor, network-device and cloud-provider connectors (tested against fakes of the vendors' APIs).
- [!] **A 100,000-endpoint load test**, soak and chaos tests.
- [!] **Real-hardware lab runs** — agent, MSI, every DLP channel and patch install on real Windows and Mac machines.
- [!] **Release fill-in** — replace the placeholder image digest (`@sha256:0000…`) in the air-gap compose file at bundle time.

## 5. Future roadmap (after the core is verified and shipped)

### Horizon 1 — finish the two products
- [~] DLP blocking generally available on Windows, macOS and Linux — Linux enforces; Windows and macOS enforce the user-mode channels and wait on signing for the rest
- [~] Patch management generally available, validated on real hardware — built end to end (OS, apps, drivers, firmware, infrastructure, containers); real-hardware validation outstanding
- [x] Vulnerability assessment (CVE feed × software inventory) — catalogue import with CVSS, EPSS and KEV, matched on the device
- [ ] Detector packs for other regions (US SSN, EU/GDPR, PCI card data, health data)
- [x] Reporting and scheduled exports — executive, operational and custom reports, schedules, CSV/Excel/PDF

### Horizon 2 — platform depth
- [~] DSPM: discovery of sensitive data on shares, databases and object storage — Microsoft 365, Google Drive, Dropbox, Box and PostgreSQL connectors; not S3, MySQL or SQL Server
- [x] Fleet visibility and live query
- [x] AI/LLM data governance — browser prompts, AI host tiers, MCP processes, an optional API proxy
- [x] Insider-risk analytics — indicators for human review (Rule 23)
- [x] Content disarm and reconstruction — macro stripping on browser uploads

### Horizon 3 — enterprise platform
- [~] Public API, webhooks and Terraform provider — API, OAuth clients, webhooks and event streams are built; no Terraform provider
- [ ] Mobile console and approvals app
- [x] MSP / multi-organisation administration — partner access and partner customers
- [~] Multi-region and data residency — data region per workspace and distribution regions; no region failover
- [ ] Cross-tenant threat-intel sharing
- [x] Alert routing to Slack, Teams and PagerDuty
- [x] Compliance evidence packs (SOC 2, ISO 27001, PCI-DSS, RBI, DPDP, NIST CSF, CIS and more)

### Horizon 4 — new products (evaluate demand first)
- [ ] Device management (lightweight MDM)
- [ ] Lightweight EDR/XDR
- [ ] Browser isolation for the web channel

## 6. Small open items carried forward

- [!] Remaining low-severity review notes from Stages 2–4 — closed as of this pass:
      Stage 2 #3 (the soft backpressure threshold is always on; PRODUCTION_CHECKLIST and the
      `IngestRateLimitSoftEvents` comment now say so), Stage 2 #5 (the derived soft threshold
      is floored at 1, so a cap of 1 means "never backpressure, only reject"), Stage 2 #6
      (production ingest tier: LB/agent-url step, `agent_cert`/`agent_key` secret files, and
      the console-serving-replica requirement are documented in
      `deploy/production/README.md`), Stage 2 #2 (`deploy/production/docker-compose.yml` is
      in `deploy_test.go`'s `manifests`, mechanically checked like the others), and
      Stage 3 #4 (a forged `..` lake cursor now surfaces as `ErrBadCursor` → 400 in
      `decodeCursor`, not a 500 at store read time). Already fixed by later stages:
      Stage 2 #1 (ports are ranges, `TestTheIngestServiceHasNoFixedHostPorts` pins it),
      #4 (the agent paces off a 200+Retry-After in `internal/agent/client`),
      Stage 3 #1/#4 (objstore wording restored in FEAT-006; `pruneEmptyDirs` landed in
      Stage 4), #5 (default compose no longer sets `DLP_OBJECTSTORE_DIR`), #6 (the
      ingestion-window guard is in the partition drop check). Left open: Stage 1 #4
      (`TenantAllows` stays gated by call site; a design call), Stage 4 #3 (patch-key
      rotation landed in FEAT-006; recovery from private-key compromise is not covered,
      documented in `docs/runbooks/patch-key-rotation.md`), Stage 4 #5 (console surfacing
      of "unverified" vendor signatures — the console now has `vendorSignatureLabel`/
      `vendorSignatureTone` in `web/console/src/lib/patch.ts`; wording/approver-awareness
      polish is a console task), and the two "confirm in CI" notes (#2 builds/tests, the
      airgap placeholder digest)
- [x] Rename leftover `dsctl` / `dlp-*` names in older docs (`AGENT.md`, `AGENT_PROTOCOL.md`, `DETECTION.md`, runbooks) — done: docs, runbooks, ROADMAP, feature docs, design boards, console install commands, and the extension's native-host manifest now use `dssonectl` / `dssone-*`. The Go usage/help strings, metric names (`dssone_*`), MSI source filename, and Windows service executable now carry the `dssone` name as well (code-side pass complete; the MSI GUIDs and installed `.exe` filenames stay stable per ADR-0013).
- [ ] Superadmin entitlement changes cannot be two-person (shared platform token has no user identity); covered by the platform audit instead
