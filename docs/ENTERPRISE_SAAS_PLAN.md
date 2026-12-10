# Dataspace One — Enterprise SaaS & On-Prem: Detailed Start-to-End Build Plan

> Living product shape: three modules (Endpoint, DLP, Patch) in
> [ENTERPRISE_PLATFORM.md](ENTERPRISE_PLATFORM.md). The paragraphs below are the
> original two-product build plan and are kept as history.
>
> The complete plan to take Dataspace One from "merged but unverified" to a production
> enterprise product and beyond — originally two products (DLP + Patch Management), two editions
> (SaaS cloud + on-prem), the full logs/events pipeline end to end, patch
> download-and-install, and a detailed multi-horizon future roadmap.
>
> **Code status today:** the 7-phase DLP+Patcher merge is code-complete on branch
> `phase1-rename-unify` and pushed, but **UNVERIFIED** — never built, vetted, or tested
> (build host had no Go toolchain); it will not compile until `go mod tidy` runs.
> **Phase V is the gate — nothing new is real until the merge is green on CI.**

---

## Table of contents
1. Vision & product shape
2. Current state — what exists, what's merged, what's missing
3. Target architecture (SaaS cloud + on-prem)
4. End-to-end DLP pipeline
5. End-to-end Patch Management pipeline
6. Logs, events & storage — the sizing decision
7. Build stages (near-term) with concrete work items
8. Future roadmap — horizons H1→H4, every pillar detailed
9. Non-functional requirements (security, scale, compliance)
10. Timeline, sequencing & dependencies
11. Risks & honest caveats
12. Decisions needed to start

---

## 1. Vision & product shape

**Dataspace One** is one platform, two products, two editions, sold à la carte per endpoint.

- **Product: DLP** — endpoint data-loss prevention: discover, classify, monitor, and (later)
  block sensitive-data movement across file/USB/clipboard/print/browser/email/cloud-sync.
- **Product: Patch Management** — inventory, acquire, approve, distribute, download, install,
  and verify OS/app patches on endpoints.

**Editions** (one codebase, configuration — not a fork):

| Dimension | SaaS Cloud (you host) | On-Prem / Private (customer hosts) |
|---|---|---|
| Control plane | Multi-tenant, you operate | Single-tenant, `-tenancy single`, same containers |
| Isolation | Postgres forced RLS | One tenant; RLS still on |
| Entitlements | Live DB catalogue (superadmin) | Signed `dslic2` licence file |
| Internet | Yes | Often air-gapped |
| Agent download | From your cloud (enroll link / MSI) | From the customer's on-prem server |
| Patch repo | Object storage + signed-URL/CDN | Local filesystem (immutable, by SHA-256) |
| Logs/events | Postgres + object storage (+ search tier if raw) | Postgres (+ optional local object store) |
| Updates | You deploy | Customer re-runs installer |

**Commercial model:** à la carte per endpoint. Each product has default (free) features and
paid add-on features priced per endpoint, assigned per team/endpoint, metered by distinct
endpoints with each paid feature. Superadmin controls catalogue/prices/entitlements/kill
switches. On-prem entitlement is the signed `dslic2` licence.

**Final binaries:** `dssone-server`, `dssone-agent`, `dssonectl`, `dssone-browser-host`.
No `pm*` binaries.

---

## 2. Current state

### Built & working (DLP core, pre-merge)
Multi-tenant control plane with forced RLS; device enroll + mTLS; detection engine (Indian
identifiers + technical secrets) with confidence model; policy authoring/versioning/signing/
long-poll distribution; event ingest + dedupe + incident correlation + risk scoring; agent
collectors + decision loop + encrypted spool; console (dashboard/incidents/events/devices/
enrollment/bundles); OIDC SSO; email OTP; audit hash chain; KEK-sealed secrets + startup
verification + rekey; retention; SIEM export; compliance probes; metrics; reproducible builds
+ SLSA provenance; air-gap install bundle.

### Merged in (7 phases — CODE-COMPLETE, UNVERIFIED)
1. Rename `dlp`→`dssone`, absorb offpatch.
2. Consolidate shared primitives; re-home install engine.
3. Patch domain → Postgres + forced RLS, folded into `dssone-server`; `pmserver` + SQLite deleted.
4. À la carte per-endpoint commercial core (Product/Feature/Entitlement/Assignment + metering + `dslic2`).
5. Superadmin plane (platform routes, platform audit, feature kill switches).
6. Per-endpoint feature set rides the signed bundle; agent gates DLP (fail-open) + patch
   (fail-safe); `pmagent` + `pmctl` deleted (→ `dssone-agent` / `dssonectl patch`).
7. Packaging/deploy/docs unified; one install, both products.

### Known gaps (what this plan builds)
- **Unverified** — never compiled/tested. go.sum unreconciled.
- **DLP cannot block** — monitor only; kernel enforcement shim is M2/Tier B.
- **Never run on real Windows/macOS** — agent, MSI, patch install compile+vet only.
- **SaaS distribution tier is code-complete but UNVERIFIED** (Stage 4): patch content lives
  on the object store, delivery is two-phase, and nothing has been compiled or run. The storage tier
  is built but UNVERIFIED (Stage 3): `events` is monthly-partitioned, an object store
  (local dir default, S3 optional) and an optional log lake exist. No search engine is
  built; `-role ingest` itself scales independently.
- **No real billing** — provider collects nothing.
- **Acquisition-zone Authenticode** re-verification deferred (kept behind build tag).

---

## 3. Target architecture

```
                 Internet (tenants' admins + endpoints)
                              │ TLS / mTLS
                   ┌──────────▼──────────┐
                   │   Load balancer     │
                   └───┬──────────────┬──┘
          API replicas │              │ Ingest replicas   (Stage 2: split roles)
     (console, admin,  │              │ (event intake,
      superadmin, API) │              │  dedupe, correlate, score)
                   ┌────▼──────────────▼────┐
                   │   dssone-server (N)     │  stateless, autoscaled, concurrency-safe
                   └────┬───────────┬────────┘
          ┌─────────────┘           └──────────────┐
   ┌──────▼───────┐             ┌───────────────────▼────┐
   │ PostgreSQL   │             │ Object storage (S3)    │  (Stages 3–4)
   │ multi-AZ,PITR│             │ patch repo, evidence,  │
   │ RLS, parti-  │             │ report PDFs, exports,  │
   │ tioned events│             │ (raw logs if D2)       │
   └──────────────┘             └───────────┬────────────┘
   (optional D2: stream buffer + search tier: Kafka/NATS + OpenSearch/ClickHouse)
                                            │ signed URLs / CDN
                                            ▼
                             endpoints pre-download patches
   ┌───────────────────────────────────────────────────────────────┐
   │ dssone-agent (per endpoint): collectors · decision loop ·       │
   │ policy cache (signed) · spool · patch engine · optional local UI│
   │        │ mTLS                                                    │
   │ OS enforcement shim (Tier B): Win minifilter/WFP · macOS ES ·    │
   │        Linux fanotify/eBPF                                       │
   └───────────────────────────────────────────────────────────────┘
```

---

## 4. End-to-end DLP pipeline

```
Activity (file/USB/clipboard/print/browser/email/cloud-sync)
 → agent collectors → decision loop (filter → inspect → classify → policy → risk → verdict)
 → verdict allow/warn/justify/block/quarantine  (block/quarantine = kernel shim, Tier B)
 → EVENT → encrypted FIFO spool → async mTLS → INGEST (dedupe→enrich→correlate→score)
 → PostgreSQL (events/incidents/audit) + object storage (evidence/exports)
 → console incidents/events · compliance evidence · SIEM export · retention sweep
```

Content never leaves the endpoint; only metadata, match type/count/confidence, and hashes.

---

## 5. End-to-end Patch Management pipeline

```
Vendor patch → (SaaS: you acquire / on-prem: acquisition host) → signed .pmb bundle
 → INTAKE → quarantine → validate signature+hash (fail ⇒ reject)
 → CATALOG → two-person APPROVAL (reason)
 → IMMUTABLE REPO (SaaS: object storage by SHA-256 / on-prem: local fs)
 → STAGED DEPLOYMENT: pilot → broad, auto-pause on failure threshold
 → agent PRE-DOWNLOADS bundle (signed URL) → verify sig+hash+approval+entitlement → STAGE
 → INSTALL TRIGGER: admin command AND/OR end-user Install/Defer (deadline)
   → respect maintenance window / bandwidth / reboot policy
 → VERIFY installed → report patch_status → one hash-chained audit
   revoke ⇒ cancel deployments
```

---

## 6. Logs, events & storage — sizing decision

- **(D1) Filtered incidents only:** Postgres + monthly partitioning of `events` + object
  storage for evidence/exports. 1-year retention cheap. No search tier. Lower cost.
- **(D2) Raw high-volume telemetry (~100 GB/day):** log-lake — object storage (compressed,
  partitioned) + stream buffer (Kafka/NATS) + search (OpenSearch/ClickHouse), hot→warm→cold to
  1 year. ~36 TB/yr/deployment pre-compression. Real subsystem, real cost.

> **Decision recorded ([ADR-0014](adr/0014-storage-tiering-and-log-lake.md)):** D2 is built as
> a superset of D1. D1 behaviour (Postgres, monthly partitions, object storage for evidence
> and exports) is the default; the log lake (gzip NDJSON in object storage, `mirror` or
> `tiered` mode, per-tenant `lake_days`) is opt-in via `DLP_LAKE_ENABLED`. The stream buffer
> (Kafka/NATS) is not built, and the search engine (OpenSearch/ClickHouse) is only a seam
> (`lake.Source`). UNVERIFIED: none of it has been compiled or run.

---

## 7. Build stages (near-term) with concrete work items

### Phase V — VERIFY the merge *(gate, first)*
- `go mod tidy`; commit reconciled `go.sum`.
- `go build ./...`, `go vet ./...`, `GOOS=windows go vet`, `make test`, Postgres isolation
  suite, `cd web/console && npm ci && npm test && npm run build`.
- Fix every compile/test error across the 7 phases; re-verify dedupe/RLS/audit invariants.
- **Exit:** CI green on `phase1-rename-unify`.

### Stage 1 — Edition split hardening
- Finish/verify `-tenancy single` vs multi-tenant across every service.
- Entitlement source resolver: licence (`dslic2`) on-prem, DB catalogue in SaaS.
- One installer path per edition (SaaS enroll link/MSI; on-prem bundle).
- **Exit:** both editions boot, enroll an agent, publish policy, serve a signed bundle.

### Stage 2 — Event pipeline for scale
- `-role ingest` **implemented**: the agent mTLS listener + event pipeline run as their own
  process; `combined` (default) is everything-in-one and `api` is console-only. The ingest
  tier ships in the air-gap and production manifests as an optional, profiles-gated service
  (off by default), so independent ingest autoscaling is a `docker compose --profile ingest`
  opt-in without changing the single-box deployment.
- Per-tenant quotas, rate limits and backpressure **implemented** (hard cap + soft
  backpressure threshold on the shared per-tenant window; `-ingest-max-events-per-minute` /
  `DLP_INGEST_MAX_EVENTS_PER_MINUTE`).
- Object storage, `events` partitioning and the optional log lake moved to Stage 3 (implemented,
  UNVERIFIED). Patch distribution is now Stage 4 (code-complete, UNVERIFIED). Still deferred: a search engine.
  Load test at target endpoint count still outstanding.
- **Exit:** ingest scales separately; load test at target endpoint count passes.

### Stage 3 — Log & evidence storage
- Object-storage backend for evidence/exports/PDFs/quarantined files. **Implemented,
  UNVERIFIED** (`internal/objstore`: local dir default, S3 via stdlib SigV4, tenant wrapper).
  Open: endpoint upload of evidence/quarantined files (deferred by ADR-0004); only the key
  layout and wrapper exist for those classes.
- Monthly partitioning of `events`; retention sweep as partition-drop; per-plan caps.
  **Implemented, UNVERIFIED** (migrations 0076-0077; `lake_days` is plan-capped).
- **If (D2):** log lake with hot (Postgres) / cold (object storage) tiering **implemented,
  UNVERIFIED**, off by default. Stream buffer not built; search engine is a seam only
  (`lake.Source`), OpenSearch/ClickHouse not wired.
- Stage 3 review notes still open (recorded in the Stage 4 report): the object-store cursor
  `..` returns 500; default compose `objects` volume ownership; retention check and drop run
  in separate transactions; compile/runtime unverified. Other open items: `deploy/production/docker-compose.yml`
  is still not covered by `deploy_test` manifest checks (only `go test ./deploy/...` reads
  it for the MinIO guard).
- **Exit:** 1-year retention proven; queries fast; storage tiered. **Not yet met:** nothing
  has been built or load-tested in CI.

### Stage 4 — Patch distribution + two-phase install
**Status: code-complete, UNVERIFIED.** No build, vet, test, migration or npm command has been
run (no Go or Node toolchain on the authoring host). Decisions:
[ADR-0015](adr/0015-patch-distribution-and-two-phase-install.md).
- Patch repo on object storage + presigned download (SaaS); stream over agent mTLS on the
  local `fs` store (on-prem). **Built.**
- Two-phase delivery: pre-download → `staged` state → triggered install, persisted in
  `patch_targets` (migration 0079). **Built.**
- Install trigger: admin console command (`POST /api/v1/patch/deployments/{id}/install`) and
  the end-user Install/Defer prompt with a server-enforced deadline. The prompt is Windows
  only (`WTSSendMessageW`); other platforms have a stub. **Built, Windows-only prompt.**
- Vendor-signature verification re-homed into the live upload path (Authenticode for EXE;
  MSIX structural only; MSI and other formats recorded `unverified`). **Built.**
- Console pages (catalog, approve, deploy with per-device state, admin install-now). **Built.**
- Deferred: tenant-level delivery defaults, a server-side deadline fallback trigger,
  macOS/Linux prompt and a tray UI, encrypted staging, CRL/OCSP for vendor certificates, the
  rest of the acquisition zone, the needed-patches report.
- **Exit:** endpoint pre-downloads, stages, installs on trigger in both editions. **Not yet
  met:** unproven until CI is green and a real Windows host has run it.

### Stage 5 — Enterprise table-stakes *(bank-review gates)*
- **DLP enforcement shim** (Win minifilter/WFP, macOS ES, Linux fanotify/eBPF) — real blocking.
  *Depends on EV code-signing cert + Apple ES entitlement — start procurement now (months).*
- **Real-hardware validation** labs: Windows + macOS agent, MSI, patch install.
- SCIM, fine-grained RBAC, break-glass/approval workflows.
- DR/HA: multi-AZ Postgres + PITR; documented, tested runbooks; status page.
- **Exit:** passes a bank's security-review checklist.

> **Update, December 2026.** This table is history. Stage 5's code now builds and its tests
> run in CI; the console has pages for SCIM groups (Settings › Directory), roles, change
> approvals (Incidents › Requests) and break-glass; the Windows and macOS shims build in CI
> but are not signed. Current status: [FEATURES.md](FEATURES.md) and
> [PRD_GAP_AUDIT.md](PRD_GAP_AUDIT.md).

**Stage 5 status (UNVERIFIED: written with no Go toolchain, make, Docker, WDK or Xcode;
nothing compiled, vetted, signed, run or tested):**

| Item | Status |
| --- | --- |
| Linux enforcement (fanotify, user mode, per-policy fail-closed at budget expiry) | **BUILT-UNVERIFIED** -- [ENFORCEMENT_LINUX.md](ENFORCEMENT_LINUX.md). Write-to-USB is not covered |
| Windows minifilter/WFP and macOS Endpoint Security shims | **SCAFFOLD ONLY** -- pending an EV code-signing certificate + Microsoft attestation signing, and Apple's ES entitlement. Windows/macOS are detect-only. [ENFORCEMENT_SHIMS.md](ENFORCEMENT_SHIMS.md), [ADR-0016](adr/0016-enforcement-shim-scope.md) |
| SCIM Groups, deny-by-default RBAC, two-person change approvals, break-glass elevation | **BUILT-UNVERIFIED** -- console UI not built; some handlers still on the old role guards |
| DR/HA docs, resilience preflight (`-verify`), public status page, restore drill | **BUILT-UNVERIFIED** -- [runbooks/disaster-recovery.md](runbooks/disaster-recovery.md), [runbooks/restore-drill.md](runbooks/restore-drill.md), [../deploy/production/POSTGRES_HA.md](../deploy/production/POSTGRES_HA.md) |
| Patch key rotation, tighter presigned grants | **BUILT-UNVERIFIED** -- [runbooks/patch-key-rotation.md](runbooks/patch-key-rotation.md), [runbooks/break-glass.md](runbooks/break-glass.md) |
| Real-hardware validation labs | **WRITTEN, NOT EXECUTED** -- [validation/README.md](validation/README.md) |
| Exit: passes a bank security review | **NOT MET** |

### Stage 6 — Commercial operations
- Real payment provider behind the existing billing seam (collects nothing today).
- Usage dashboards; invoicing from per-endpoint metering; dunning.
- Data-residency controls; onboarding automation; cost monitoring.
- **Exit:** a tenant can sign up, be metered, be billed, be operated.

### Where work stopped, and what remains (checkpoint)

Work was paused on purpose at the end of Stage 5 implementation. The live checklist is
[PROGRESS.md](PROGRESS.md); this section is the plan-side summary. **Nothing below has been
compiled or tested** (the authoring host has no Go toolchain).

**Written, reviewed by reading, committed, pushed:** the 7-phase merge; Stages 1, 2, 3 and 4
(each independently reviewed, APPROVED); Stage 5 features FEAT-001 to FEAT-007 plus the
FEAT-004 database tests.

**Stage 5 is implemented but not closed.** Still to do before it can be called done:
- The independent Stage 5 review was started and then aborted. It has to be run again
  (read-only; checks fail-open on the 5 s timeout, deny-by-default roles, break-glass limits,
  forced RLS on migrations 0081-0086, key-rotation cannot be forged, status page leaks no
  tenant data).
- The convergence check covered migrations and RLS only. Its remaining seams are open: build
  tags, permission-constant consistency, webhook event lists, flags/env against
  `deploy/deploy_test.go`.
- The closing report and the "Stage 5:" commit are not written.

**Stage 6 (commercial operations): not started.** Real payment provider, invoices from
per-endpoint metering, dunning, usage dashboards, data residency, onboarding automation, cost
monitoring.

**Known gaps inside finished stages:**
- Console UI for SCIM groups, RBAC roles, change approvals and break-glass is not built; some
  API handlers still use the old role guards.
- Linux enforcement does not cover write-to-USB.
- Superadmin entitlement changes cannot be two-person (the shared platform token carries no
  user identity); they are covered by the platform audit instead.
- Pinned patch signing keys now have a rotation path (Stage 5), but it has never been run.
- A search engine over the log-lake is only a seam (`lake.Source`); a stream buffer is not built.
- Load test at the target endpoint count is outstanding.
- Open low-severity review notes from Stages 2, 3 and 4 (see each stage's `review.md`).
- Docs and the Go code now both use the `dssone` names: usage/help strings, the
  operator-visible `dssone_*` metric names, the service description and the agent
  event actor all carry the new identity. The MSI source filename and the MSI
  GUIDs / installed `.exe` filenames stay on the older name deliberately
  (tracked in the ADR-0013 consequences).

**Needs a person, outside the code:**
1. Run `go mod tidy`, then build, vet and test on a machine with Go, and fix what breaks. This
   gates everything.
2. Obtain the EV code-signing certificate and Apple's Endpoint Security entitlement (months).
3. Build and sign the real Windows and macOS shims on machines with WDK / Xcode.
4. Run the real-hardware lab plans in `docs/validation/`.
5. Replace the placeholder image digest in the air-gap compose file at bundle time.

---

## 8. Future roadmap — horizons, every pillar detailed

Horizons layer on the verified, shipped core. Each pillar notes how it reuses existing
infrastructure (detection engine, collector framework, policy bundles, agent, RLS control
plane, superadmin) so cost is understood.

### Horizon H1 — "finish the two products" (immediately after Stages V–6)
- **DLP enforcement GA** — block across all channels on all three OSes, fail-open default,
  per-policy fail-closed; rollout gate requires shim-attached ≥ threshold.
- **Patch management GA** — real-Windows/macOS validated; auto-approval policies; compliance
  reporting; bandwidth/maintenance/reboot orchestration at fleet scale.
- **Vulnerability assessment** — CVE feed × per-endpoint software inventory ⇒ "vulnerable to X,
  patch is Y." Direct upsell to patch management; reuses inventory you already collect.
- **Region detector packs** — US SSN, EU/GDPR, PCI PAN, PHI added to the Aadhaar/PAN set.
  Data, not architecture; opens markets.
- **Reporting & scheduled exports** — executive/board dashboards, scheduled PDF/CSV, saved
  views. Closes enterprise deals.

### Horizon H2 — "platform depth" (adjacent pillars on the same agent/engine)
- **DSPM (data security posture management)** — discover + classify data at rest in network
  shares, databases, object storage. The natural DLP sibling; shares the detection engine,
  separate scanners. Sold as a product alongside DLP.
- **Fleet visibility / live query** — osquery-style searchable live inventory, file-integrity
  monitoring, asset discovery for unmanaged devices. Built on the collector framework (one
  interface, per-OS). Pairs with vulnerability assessment into an "endpoint hygiene" offering.
- **AI / LLM data governance (shadow-AI)** — expand existing `ai_prompt` interception into:
  inventory of LLM/AI tools in use, data-flow policy to AI endpoints, blocking/redaction of
  sensitive prompts, audit of AI usage. Timely, differentiated, you already own the hook.
- **Insider-risk / UEBA-lite** — user-behaviour baselining over existing events + additive risk
  scores; anomaly detection ("10× normal exfiltration"); risk timelines per user.
- **CDR (content disarm & reconstruction)** — grow `internal/cdr/sanitize` into a sanitization
  pillar: strip macros/active content from files in transit, rebuild clean copies.

### Horizon H3 — "enterprise platform" (cross-cutting enablers that win big deals)
- **Public API + webhooks + Terraform provider** — enterprises integrate everything; API-first.
- **Mobile console / approvals app** — approve patches/incidents from a phone.
- **MSP / multi-org delegated administration** — a partner manages many customer tenants on the
  superadmin plane; delegated, scoped admin.
- **Multi-region & data residency** — India (RBI localization) first, then regional cloud
  presences; per-tenant residency pinning.
- **Cross-tenant threat-intel sharing** (SaaS only) — shared fingerprint corpora / indicators,
  opt-in, privacy-preserving.
- **Anomaly alerting + notification routing** — Slack/Teams/PagerDuty/email, per-tenant routing
  and severities.
- **Advanced compliance frameworks** — SOC 2, ISO 27001, PCI-DSS, RBI, DPDP evidence packs and
  auditor exports, continuous control monitoring.

### Horizon H4 — "new products" (separate but coherent; evaluate demand first)
- **Device management (MDM/UEM-lite)** — enrollment profiles, OS config, conditional access,
  lock/wipe, app deployment on the same per-tenant PKI + agent. *Integrate with Intune/Jamf
  where present; do not try to out-build them.*
- **EDR/XDR-lite** — malicious-process/ransomware behavioural detection on the same agent.
  High value, crowded market, serious detection-engineering investment.
- **Browser-isolation / secure-enclave** data handling for the web channel (extends the
  existing browser host).

### Explicitly out of scope (boundaries the architecture already drew — respect them)
Network DLP / inline proxy / CASB · email gateway (MTA) DLP · full MDM parity · mobile
endpoints as a primary target. Separate products, separate sales motions; adding them dilutes
focus.

---

## 9. Non-functional requirements

- **Security:** mTLS everywhere; per-tenant PKI; secrets sealed at rest (KEK/KMS); no tenant id
  in any metric label; signed policy + signed patch bundles; append-only hash-chained audit
  (per-tenant + platform); fail-open DLP / fail-safe patch as distinct paths; reproducible
  builds + SLSA provenance; EV-signed Windows driver (Stage 5).
- **Scale:** stateless multi-replica control plane; independent ingest scaling; partitioned
  events; object-storage + CDN for large/bulky content; per-tenant quotas/backpressure; target
  and load-test at defined endpoint counts per tenant and per deployment.
- **Availability:** multi-AZ Postgres + PITR; graceful degradation (console outage ≠ ingest
  outage); documented, tested DR runbooks; status page.
- **Compliance:** DPDP, RBI, ISO 27001, SOC 2, PCI-DSS evidence; data residency; retention +
  legal hold + DSAR; restoration testing as an explicit control.

---

## 10. Timeline, sequencing & dependencies

```
Now ─ Phase V (verify) ── gate ──► Stage 1 ─► Stage 2 ─► Stage 3 ─► Stage 4 ─► Stage 6
                                                         Stage 5 ╌╌ parallel ╌╌► (long lead)
                                   H1 ─► H2 ─► H3 ─► H4   (after the core ships)

Parallel procurement tracks (start immediately, not code):
  • EV code-signing certificate        (weeks–months)   → gates Windows enforcement
  • Apple Endpoint Security entitlement (discretionary)  → gates macOS enforcement
```
- **Hard dependency:** Phase V gates everything.
- **Stage 3** depends on the (D1/D2) log-volume decision.
- **Stage 4** depends on object storage (shared with Stage 3) + the install-trigger decision.
- **Stage 5 enforcement** depends on the two procurement tracks — start them on day one.
- **Horizons** depend on a verified, shipped core — do not start early.

---

## 11. Risks & honest caveats

- **Unverified merge** — highest near-term risk; thousands of lines never compiled. Phase V
  first, non-negotiable.
- **Monitor-only DLP** — it cannot block until the shim ships; a bank review fails on this.
- **No real-hardware runs** — agent/MSI/patch install unproven on Windows/macOS.
- **Storage tier unproven** — object store, partitioned `events` and the optional log lake
  are implemented (Stage 3) but UNVERIFIED; patch content now uses the object store and a
  two-phase install (Stage 4, also UNVERIFIED, Windows prompt only); no search engine.
- **Long-lead procurement** — EV cert + Apple entitlement can delay enforcement by months if
  not started now.
- **Scope discipline** — verify → close enforcement/validation → ship SaaS → *then* pillars.
  Feature breadth on an unproven base kills security products.
- **Headless agent** — end-user install-trigger UI is net-new (no local UI today).

---

## 12. Decisions needed to start

1. **Log volume** — (D1) filtered incidents, or (D2) raw telemetry / ~100 GB/day? *(sizes Stage 3)*
2. **Patch install trigger** — admin-only, end-user-click, or both-with-deadline? *(built per deployment: `admin_only`, or user Install/Defer with a mandatory deadline; confirm the default)*
3. **CI / Go build location** — GitHub Actions on the pushed branch, or another machine? *(unblocks Phase V)*
4. **Target buyer** — banks-only vs broader enterprise; India-only vs global? *(weights detector packs, residency, compliance frameworks)*
5. **Confirm start = Phase V** (verify the merge). Everything depends on it being green.

On confirmation, execution begins with **Phase V**, then Stages 1→6, then Horizons H1→H4,
each as a reviewed workflow committed and pushed per stage.
