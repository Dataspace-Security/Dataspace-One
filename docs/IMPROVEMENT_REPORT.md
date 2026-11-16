# Dataspace One — Deep Feature & Improvement Report

_Generated from README, docs/FEATURES.md, all 13 pillar files, docs/ROADMAP.md, and source tree._

> **Snapshot of 2026-11-15.** Statements about what is unverified describe the
> repository at that date. For the current verification status of each item, see
> [verification-backlog.md](verification-backlog.md), which is kept up to date.

---

## 1. Executive Summary

Dataspace One is a unified endpoint DLP and patch-management platform built in Go, with a React
console, a browser extension, and an operator CLI. It is **pre-alpha, monitor-only** as of this
report. The detection engine, policy distribution, incident correlation, and control plane are
shipped and wired end to end. Enforcement requires a kernel filter (M2). The Patcher merge
(Phases 1–7) is **UNVERIFIED on real infrastructure** and has not passed CI.

| Tier | Count |
| --- | --- |
| Shipped (`[x]`) | 60 |
| Partial / declared but not wired (`[~]`) | 16 |
| Not started (`[ ]`) | 40 |
| **Total items** | **116** |

The quality of what ships is high — mutation testing, concurrency proofs, live-verification, and
an accuracy corpus are real practices, not aspirational. The gap is breadth: only 4 of 13 pillars
have a majority shipped, and Pillar 13 (production readiness) has **zero shipped items**.

---

## 2. Critical Gaps — What Blocks Customers Today

### 2.1 Enforcement is not real (Pillar 4 — Policy & Enforcement)

**The single biggest blocker.** The product ships in monitor-only mode. The kernel shim
(`internal/agent/verdict`) is compiled and vetted for Windows but **never executed on real
hardware**. It has been in this state since M1.

What this means for a customer: every "block" verdict is logged but never applied. A bank pays
for a DLP that records exfiltration attempts and reports them the next morning.

**What needs to happen:**

| Step | Owner | Dependency |
| --- | --- | --- |
| Procure EV code-signing cert and complete Windows driver attestation signing | Vendor (months lead time) | External — start immediately per ROADMAP.md M0 |
| Execute the Windows kernel shim on real hardware | Engineering | EV cert above |
| Build macOS Endpoint Security shim | Engineering | Apple Endpoint Security entitlement (external, discretionary, slow) |
| Build Linux fanotify shim | Engineering | None — can start now; partial scaffolding exists |
| Live-verify enforcement end to end (block fires, allow passes, fail-open on shim loss) | Engineering | Shim above |

### 2.2 The Patcher merge has not been built or tested (Phases 1–7)

README.md states plainly: *"The merge of the Patcher into this platform (Phases 1-7) has not been
built or tested on real infrastructure."* The Go code, Docker manifests, MSI build, and deploy
artifacts are written but have not passed CI (`go build ./...`, `go vet ./...`, `go test ./deploy`,
`CI=1 go test -race -count=1 ./...`).

This is not a feature gap — it is an **unverified product claim**. Every capability described in
`internal/patch/`, `internal/server/patch/`, and `internal/agent/patch/` is suspect until CI
passes. Treating it as shipped without that gate is the exact failure mode the codebase's own
discipline targets elsewhere.

**What needs to happen:** Run the full CI suite on a machine with Go, Docker, and msitools. Fix
whatever breaks. Only then count the Patcher as part of the product.

### 2.3 Object store and log lake are UNVERIFIED

`docs/features/11-platform-deployment.md` and the README both flag the object-store tier
(`cmd/dssone-server/objstore.go`, `internal/server/lake`) as written without a Go toolchain or
Docker and never compiled or run. Design exists; execution does not.

---

## 3. Pillar-by-Pillar Deep Dive

### 3.1 Detection & Classification (Pillar 1)

**What's strong:**
- Pattern detectors with checksum validation (Aadhaar, PAN, GSTIN, IFSC, payment cards, etc.) are
  production-grade. The confidence model (cryptographic → structural → keyword) is well-considered.
- Negative-context cancellation is bounded to the same line window as positive context — a fix that
  came from live verification catching a real bug unit tests missed.
- Text extraction from OOXML, OpenDocument, and PDF is solid. PDF rendering handles Identity-H
  subset fonts, compressed streams, and damaged xref tables.
- Document fingerprinting (shingled Bloom filter, containment-not-similarity semantics) is
  correctly scoped: the reference document is never stored, only the Bloom filter and shingle count.
- Custom detectors (keyword or RE2 pattern) are wired into the bundle and agent.
- The labelled accuracy corpus (26 documents, 98.2% precision, 100% recall) is wired into CI.

**What's missing or weak:**

| Gap | Severity | Notes |
| --- | --- | --- |
| OCR / ML classification (v3+) | High | Scanned documents, photos of screenshots, contracts — regex genuinely cannot reach these. Deliberately sequenced last, which is correct, but there is no estimate. |
| User-applied classification — custom labels not selectable in policies | Medium | `tenant_labels` exists; `policy.Condition` cannot select one by name yet. An analyst can label a file but no policy can say "act on files labelled X." |
| PDF form XObjects, scanned-page OCR | Low | Named in the feature file as not yet. |
| .docm inside .zip is invisible | Low | The macro detector and CDR sanitiser both miss a macro-bearing document inside an archive. |
| User-applied classification — `dssonectl`/CLI only knows built-in labels | Low | Custom labels in a sidecar are silently ignored outside a live agent. |

### 3.2 Data Channels (Pillar 2)

**What's strong:**
- File activity, USB (hardware serial identity), clipboard, print, browser upload/paste, AI prompt/response,
  disk-at-rest discovery — all shipped and share the same decision pipeline.
- Discovery scanner is checkpointed, resumable, idle-aware.
- Granular operation-level policy (`read` vs `write` on USB) is wired through the full stack.

**What's missing:**

| Gap | Severity | Notes |
| --- | --- | --- |
| Kernel enforcement shim (Windows) | Critical | Compiled, not executed. Everything above is monitor-only until this runs. |
| Network / inline proxy DLP | High | Explicitly out of scope as a standalone product, but the AI-egress proxy planned in Pillar 3 is the shared foundation. Without it, direct LLM API calls bypass the product entirely. |
| Cloud/SaaS API scanning (Drive, SharePoint, Salesforce, Slack) | High | No code. Needs one connector per vendor. |
| Email gateway (MTA-level) | Medium | Deliberately out of scope — different buyer motion. |
| Mobile (iOS/Android) | Medium | Deliberately out of scope. |
| Print watermarking | Low | Observed but not marked. |
| Secrets lifecycle (rotation, vaulting) | High | Detection finds a key; the product does nothing about it. Needs Vault/AWS Secrets Manager integration. |

### 3.3 AI-Native DLP (Pillar 3)

**What's strong:**
- Browser-tab AI assistant interception (prompt + paste) is the strongest shipped item: suffix-anchored
  host matching, works before the extension has ever spoken to the agent, live-verified.
- AI response inspection is a novel and well-reasoned design: detective-only (no pre-render blocking
  possible), not armed for unrelated replies, weighted the same as `ai_prompt` in risk scoring.
- Redact-and-allow verdict ships for the browser channel.

**What's missing — this is the largest unbuilt gap in the product:**

| Gap | Severity | Notes |
| --- | --- | --- |
| Egress proxy for direct LLM API calls | **Critical** | Scripts and IDE-embedded AI (Copilot, Cursor) bypass the browser channel entirely. This is the single dependency most of this pillar's other items need. |
| MCP/plugin/tool-call policy | High | Not future tense — production deployments already use MCP. Zero DLP visibility today. |
| Agent-as-actor policy model | High | An AI agent reading files and calling tools has no actor identity today. Prompt-injection-driven exfiltration through an agent's own tool access is not caught by content matching. This needs its own design pass. |
| Shadow-AI discovery | Medium | Depends on the egress proxy. |
| Destination risk-tiering | Medium | Depends on the proxy. |
| Local/self-hosted runtimes (Ollama, LM Studio) | Medium | Different shape from cloud vendors — local port, not domain. |
| Full AI transcript capture | Medium | Audit-grade record for AI governance. |
| AI-usage volume anomaly detection | Medium | Narrow enough to build before general UEBA. |
| Desktop AI clients | Partial | Clipboard-copy signal only, sampled up to 500ms after copy. |
| Autonomous AI browser agents | Low | Driving pattern detection, not single-intercept model. |
| Coding-assistant indexing visibility | Low | Copilot/Cursor cloud indexing of entire codebases. |

### 3.4 Policy & Enforcement (Pillar 4)

**What's strong:**
- Versioned, signed policy bundles with anti-rollback.
- Simulation against stored events before publishing.
- Guided policy editor covering the full schema, with pass-through for clauses it cannot represent.
- Six verdict types (allow, log, warn, justify, block, quarantine) — justify is commercially
  significant and well-implemented (retry-based, not hold-based, five-minute cache TTL).
- CDR sanitisation (VBA macro removal from OOXML) is mutation-tested and live-verified.
- Staged rollout with enforcement-capability gate (80% shim-attached floor).
- Device groups for scoped policy rollout — was partially built but unreachable; now shipped.
- Policy version history is now readable in the console.

**What's missing:**

| Gap | Severity | Notes |
| --- | --- | --- |
| `encrypt` verdict — persistent file encryption / IRM | High | Just a named, unimplemented verdict. Needs encryption format, key revocation, access logging. |
| Windows/macOS/Linux kernel shims not executed on real hardware | Critical | See §2.1 above. |
| Schedule / working-hours condition in policy evaluator | Low | `context` row in POLICY_MODEL.md §2 is "not yet modelled." Working hours affect risk scoring, not policy matching. |
| Approve verdict — only browser/AI-prompt channels | Low | Correctly scoped; other channels need design decisions about fail-closed vs fail-open. |

### 3.5 Incident Response & Risk (Pillar 5)

**What's strong:**
- Explainable additive risk scoring — every point traces to a named factor. Privileged-user
  scoring was a real gap (declared, weighted, never set) and is now wired.
- Hash-chained, verifiable audit log.
- Case management: assignment, SLA timers, escalation, breach email.
- Two automated triggers now ship (SLA breach + risk-threshold breach), with cross-trigger
  deduplication — found by code review that the isolated tests missed.
- Data-flow visualisation (label × channel × destination kind).
- Filtered, paginated event search with keyset paging.

**What's missing:**

| Gap | Severity | Notes |
| --- | --- | --- |
| UEBA (user/entity behaviour analytics) | High | Needs a year of event history — data already exists, feature does not. |
| Full SOAR playbook engine | Medium | Two triggers, two actions. No rules engine, no composability. |
| Escalation contacts | Partial | Implemented for SLA and risk-threshold triggers; no general escalation framework. |

### 3.6 Fleet Visibility (Pillar 6)

**What's strong:**
- Scheduled software inventory (Windows registry, three Uninstall locations).
- File-integrity monitoring — portable, reuses existing event pipeline, baseline persistence.
- Live ad-hoc query (`device_info` table) with long-poll notification.
- Overview dashboard with time-range selector and "Needs you" strip.
- Devices page with row-actions menu and detail drawer.

**What's missing:**

| Gap | Severity | Notes |
| --- | --- | --- |
| YARA/IoC-based malware detection | High | Needs embedded YARA engine and rule distribution mechanism. |
| Asset discovery for unmanaged devices | Medium | Network-scanning or ARP/DHCP observation from enrolled devices. |
| Fleet-wide query aggregation | Low | Console dispatches to one device at a time. |

### 3.7 Device Management / MDM-UEM (Pillar 7)

**Status: 0 shipped, 0 partial, 3 not started.**

Deliberately out of scope — the strategy is to integrate with an existing MDM/UEM, not build
one. This is a product boundary decision, not a gap. The risk is that "integrate instead of build"
requires a partner to integrate with, and none is named or contracted.

### 3.8 Vulnerability & Patch Management (Pillar 8)

**What's strong:**
- The Patcher product (patch domain on Postgres + RLS, signed patch delivery, presigned download
  grants, key rotation) is designed and documented.
- The control plane is folded into `dssone-server`; the install engine into `dssone-agent`.

**What's missing:**

| Gap | Severity | Notes |
| --- | --- | --- |
| Entire Patcher UNVERIFIED on real infrastructure | Critical | See §2.2. |
| CVE-feed vulnerability visibility | High | "Integrate instead of build" — not yet decided which scanner to integrate. |
| Patch signing key rotation | Partial | Documented in runbook; not yet executed. |

### 3.9 Compliance & Governance (Pillar 9)

**What's strong:**
- Nine of eleven items shipped: hash-chained audit log, working-hours probe, retention sweep,
  enforcement capability probe, sealed-values verification, content pack currency, privileged-user
  config, deployment key match, compliance-center evidence framework.

**What's missing:**

| Gap | Severity | Notes |
| --- | --- | --- |
| AI governance framework | High | Exists as a planned pillar item; depends on Pillar 3's transcript capture. |
| Regulatory template library (DPDP, RBI, HIPAA, GDPR) | Medium | Partial — the probes exist; the pre-built policy templates for each framework do not. |

### 3.10 Identity, Access & Administration (Pillar 10)

**What's strong:**
- Per-tenant OIDC with PKCE, state, nonce. Per-tenant IdP, not platform-wide.
- Email OTP sign-in (6-digit, 10-minute, single-use, STARTTLS only).
- RBAC with admin, investigator, auditor, viewer roles.
- Device lifecycle (revoke, retire, reinstate).
- Device groups.
- Working-hours configuration.
- SCIM Groups, deny-by-default RBAC with custom roles, two-person change approvals, time-boxed
  break-glass elevation — all documented and scaffolded.

**What's missing:**

| Gap | Severity | Notes |
| --- | --- | --- |
| Custom roles not yet wired to all endpoints | Low | Scaffolding exists; not every API endpoint respects the new role model. |
| Break-glass elevation — time-boxed, audited | Partial | Documented, not fully enforced. |

### 3.11 Platform & Deployment (Pillar 11)

**What's strong:**
- Air-gap bundle (images pinned by digest, secrets as files, migrations as separate container).
- Reproducible builds with SLSA provenance.
- Deterministic releases.
- KMS integration (HashiCorp Vault Transit engine) — envelope encryption, no caching, correctly
  handles KMS outages (not confused with key mismatch).
- Key rotation (`-rekey`) with atomic re-seal.
- Deployment key verification at startup (`-verify`).
- Preflight check after restore.
- Object store (local FS + S3-compatible) and log lake (gzip NDJSON, mirror/tiered modes).

**What's missing:**

| Gap | Severity | Notes |
| --- | --- | --- |
| Object store / log lake UNVERIFIED | High | See §2.3. |
| AWS KMS, Azure Key Vault, PKCS#11 | Medium | `pki.Wrapper` is a two-method interface; each is ~a day's work. Not claimed. |
| Helm charts | Low | M5 on the roadmap; compose is the supported path today. |

### 3.12 Integrations (Pillar 12)

**Status: 1 shipped, 0 partial, 3 not started.**

Shipped: SIEM outbound forwarding (CEF/syslog, signed webhooks, SSRF guard).

**What's missing:**

| Gap | Severity | Notes |
| --- | --- | --- |
| Ticketing integration | High | Needed for SOAR playbooks. Partial scaffolding exists. |
| EDR/NDR integration | Medium | Not started. |
| ITSM integration (ServiceNow, Jira) | Medium | Not started. |

### 3.13 Production Readiness & Operations (Pillar 13)

**Status: 0 shipped, 5 partial, 2 not started.**

This is the most concerning pillar. A product in pre-alpha with zero shipped production-readiness
items and five partial ones means every operational concern is in progress but not proven.

| Item | Status | Risk |
| --- | --- | --- |
| Resilience preflight / restore drill | Partial | Plan written, drill script exists (`scripts/restore-drill.sh`), never executed. |
| Public status page | Partial | Planned, not built. |
| PITR / HA docs | Partial | Written, not tested against a real replica set. |
| High-availability multi-replica operation | Partial | Stateless design is correct; never demonstrated on >1 replica. |
| Fleet monitoring dashboards / alerting pack | Partial | Metrics exist; no Grafana dashboards, no alerting rules shipped. |
| Automated deployment pipeline (CD) | Not started | CI exists; CD to a running environment does not. |
| Chaos / resilience testing | Not started | No fault-injection tests. |

---

## 4. Architecture & Code-Quality Improvements

### 4.1 Mutation Testing Coverage Gaps

The codebase uses mutation testing rigorously in some areas and not at all in others. The feature
files are honest about this: "mutation-tested at the algorithm level, at the decision-loop, ingest,
and API layers" for fingerprinting, but "not yet live-verified against a real agent over mTLS."

**Recommendation:** Extend mutation testing to every new store method, every new API handler,
and every new policy condition. The discipline exists; apply it uniformly.

### 4.2 Live Verification vs. Unit Testing

Several features ship with "mutation-tested at layer X" but "not yet live-verified against real
hardware." This is acceptable for a pre-alpha product, but it creates a backlog of deferred risk.
Each entry in the feature files that says "compiled and vetted, not executed on real hardware"
is a landmine.

**Recommendation:** Create a `docs/verification-backlog.md` that lists every "not yet live-verified"
item with its risk level, a target date, and the hardware needed. Treat it as a first-class
document that is reviewed every sprint.

### 4.3 Windows-Native Collector Execution

The Windows-native collectors (`ReadDirectoryChangesW`, USN journal, USB device-stack walk,
clipboard polling, `GetForegroundWindow`) compile and vet on `windows/amd64` and `windows/386`
but have never run on Windows. This is the entire agent's primary platform.

**Recommendation:** This is a pre-alpha blocker, not a post-launch nice-to-have. Acquire Windows
hardware or a Windows CI runner (GitHub Actions `runs-on: windows-latest` is one `yml` change)
and execute the collector tests. The cost is one day of engineering; the risk is shipping an agent
that has never been observed working on its target OS.

### 4.4 macOS and Linux Collector Gaps

- macOS: No collectors exist. The agent builds for macOS (`GOOS=darwin`) but reports nothing.
- Linux: No collectors exist beyond portable ones. `usbid_linux.go` and `clipboard_linux.go` are
  absent.

**Recommendation:** macOS is blocked on the Endpoint Security entitlement (external, start now).
Linux collectors can start immediately — fanotify for file events, `udev` for USB, X11/Wayland
clipboard hooks are all documented interfaces.

### 4.5 Agent — No macOS, No Linux

The agent is effectively Windows-only in practice. macOS and Linux builds exist but have no
platform-specific collectors. A macOS or Linux endpoint enrolled today would heartbeat but report
no observations.

### 4.6 The `internal/server/lake` and Object Store Are Dead Code Until Verified

`cmd/dssone-server/objstore.go` and the lake sink exist but have never been compiled. If CI
currently passes, they are either excluded from the build or the tests do not import them.
Either way, a customer who sets `-lake-enabled` or `-objectstore-backend s3` gets nothing
verified.

**Recommendation:** Gate these flags behind a build tag or a runtime check that fails closed
if the code path has not been verified.

---

## 5. Security Improvements

### 5.1 AI-Egress Proxy (Critical for Pillar 3)

Without an egress proxy, direct API calls to `api.openai.com`, `api.anthropic.com`, and similar
destinations bypass every DLP control the product has. This is not a gap in the feature file —
it is a gap in the product's core promise ("we see where your sensitive data goes").

**Recommendation:** Build the proxy as a local HTTP/HTTPS forward proxy the agent runs,
scoped to a named set of AI-vendor destinations. Do not build a general network-DLP proxy — build
the AI-specific one first, the same way the feature file itself reasons.

### 5.2 Secrets Lifecycle Integration

The detection engine finds AWS keys, private keys, JWTs. The product records the finding and
moves on. A found key that is still live in production is an ongoing risk; the product has no
mechanism to trigger rotation.

**Recommendation:** Integrate with HashiCorp Vault's secrets rotation API (or AWS Secrets
Manager's). When a detector fires on a live secret, the incident record should carry a "rotate"
action, not just "investigate." This is a Pillar 2 item (machine-identity/secrets lifecycle)
that needs to move up the priority list.

### 5.3 UEBA Baseline Requires Data, Which Requires M1 to Have Run

The ROADMAP.md correctly notes that UEBA needs a year of event history to be credible, and that
the data already exists. The feature does not. This is the highest-priority "not started" item in
Pillar 5 because the data prerequisite is already met.

### 5.4 Agent-Side Input Validation on All Wire Surfaces

The agent mTLS surface (`/api/agent/v1/*`) is authenticated but the agent's own inputs are not
defensively parsed. A compromised or spoofed agent could send malformed events, oversized payloads,
or crafted policy responses.

**Recommendation:** Audit every agent-facing handler for input size limits, schema validation,
and graceful rejection. The ingest tier already has `Reasons` for protocol disagreements — make
sure every path produces one.

### 5.5 Browser Extension — Content Script Isolation

The extension's content script (`web/extension/content.js`) runs in the same JavaScript context
as the page it monitors. A malicious page can read, modify, or suppress the extension's
observations.

**Recommendation:** This is a known limitation of MV3 extensions and cannot be fully solved
without a different architecture (native messaging host, service worker isolation). Document it
explicitly in the security model so customers understand what the extension can and cannot
guarantee.

---

## 6. Observability & Operational Improvements

### 6.1 No Alerting Pack Ships With the Product

The metrics listener is comprehensive and well-designed (no tenant in any label, worker heartbeats,
fleet spool gauges). But there are no shipped alerting rules, no Grafana dashboards, no runbook
alerts. A customer gets a metrics endpoint and a README section of example PromQL.

**Recommendation:** Ship a `deploy/monitoring/` directory with:
- A Prometheus `alert.rules.yml` covering the six critical alerts documented in the README
  (fleet gone quiet, control plane rejecting events, endpoints dropping events, worker not running,
  SIEM backlog, license seats near cap).
- A Grafana dashboard JSON for the console, fleet health, and ingest views.
- A PagerDuty/OpsGenie routing example.

### 6.2 No CD Pipeline

CI exists (`.github/workflows/`). CD does not. A customer who wants to deploy a fix to a running
multi-replica installation has no automated path.

**Recommendation:** This is a Pillar 13 gap. Build it after the Patcher merge passes CI, because
the deploy manifests need to be correct before automating their deployment.

### 6.3 Chaos / Resilience Testing

The concurrency tests in `internal/server/store/concurrency_test.go` are excellent — they
start workers on a barrier so they collide on purpose. But they cover only database concurrency.
There are no tests for:
- A replica losing its database connection mid-write.
- The KMS being unreachable during enrollment.
- A bundle publish racing with a rekey.
- The lake sink falling behind during an ingest spike.

**Recommendation:** Extend the concurrency test discipline to failure modes. A `chaos/` test
package that injects KMS timeouts, database disconnections, and lake sink backpressure is the
right shape.

### 6.4 Restore Drill Has Never Been Executed

`scripts/restore-drill.sh` exists and is documented. It has never been run. The `-verify` command
exists and is documented. It has never been run against a real restored database.

**Recommendation:** Schedule a quarterly restore drill as a required operational procedure.
Make the result a compliance artifact (the Compliance Center should record drill outcomes).

---

## 7. Developer Experience Improvements

### 7.1 Build Toolchain Assumptions

The README notes that several components were written without a Go toolchain or Docker available.
This is a process failure, not a technical one. The Patcher merge, the object store, and the log
lake were all written in isolation from the build system.

**Recommendation:** Enforce that every PR touching `internal/` requires `go build ./...` to pass
in CI before merge. This is a CI configuration change, not an architecture change.

### 7.2 The Accuracy Corpus Is 26 Documents

26 documents with 98.2% precision and 100% recall is a good start. It is not a release gate for
a product targeting banks. The residual false positives (documented in DETECTION.md §3) are
understood but the corpus does not exercise:
- Legally formatted contracts (long, dense, few regulated identifiers).
- Multi-page financial statements with headers, footers, and tables.
- Encrypted archives (the product reports them as encrypted — there is no corpus entry for
  "detector correctly reports encrypted").
- Documents with deliberate adversarial content (a test that tries to trigger every negative-
  context cancellation word near every detector).

**Recommendation:** Grow the corpus to at least 100 documents before the first production
deployment. Make `make accuracy` fail if overall precision drops below 95%, not just regress.

### 7.3 Web Console Build Tooling

The console is React + TypeScript. `make console` builds it. There is no mention of:
- ESLint / Prettier configuration.
- Component test coverage targets.
- Visual regression testing for the policy editor (the most complex form in the product).

**Recommendation:** Add a `console-test` make target that runs the extension test suite's DOM
tests and the console's Vitest suite. Gate it in CI.

### 7.4 No Python or JavaScript in the Main Build

The codebase is overwhelmingly Go, with a React console and a MV3 extension. The only Python
is in `e2e/out/` (generated test scripts). The `scripts/` directory has shell and Python.

**Recommendation:** Formalize the e2e test generation. The Python scripts in `e2e/out/` are
generated, not authored — make the generation step explicit in the Makefile and the CI pipeline,
so a reviewer knows whether to read them as source or artifact.

---

## 8. Enterprise Readiness Improvements

### 8.1 The Biggest Risk: Pillar 13 Has Zero Shipped Items

A product that ships to banks with zero production-readiness items is asking those banks to
operate without monitoring, alerting, HA, or a tested restore procedure. This is the most
important structural gap in the entire catalogue.

**Immediate priorities for Pillar 13:**

| Item | Effort | Impact |
| --- | --- | --- |
| Ship alerting rules + Grafana dashboard | 1 week | Operators can detect failures instead of reading logs |
| Execute restore drill against a real database | 1 day | Validates `-verify` and the backup procedure |
| Test multi-replica operation (2+ replicas, real Postgres) | 1 week | Proves the concurrency claim in production |
| Write PITR procedure and test it | 3 days | HA is not a feature until it is tested |
| Chaos test for KMS outage during enrollment | 2 days | Validates the outage-handling design |

### 8.2 Authenticode Signing

The Windows agent is unsigned. An EV code-signing certificate is in procurement (months lead
time). Until it lands, the Windows agent cannot install cleanly on a managed endpoint — SmartScreen
will block it, and Windows Defender Application Control (WDAC) policies will reject it.

**Recommendation:** Treat the EV certificate procurement as the highest-priority non-engineering
task. Everything else in the enforcement path depends on it.

### 8.3 No Native Mobile Agent

Explicitly out of scope, but worth restating: a DLP product without mobile coverage in 2026
covers a diminishing fraction of the endpoints that actually exfiltrate data. The MDM integration
path (Pillar 7) can provide visibility into enrolled mobile devices, but not the content
inspection the product does on desktop.

**Recommendation:** At minimum, document the mobile visibility gap explicitly in the sales
materials. A customer who assumes mobile coverage and discovers it does not exist after signing
is a churn risk.

### 8.4 Licensing — Commercial Control, Not Security Boundary

The licensing model (Ed25519-signed file, offline validation, clock-ratcheting) is well-designed
for an air-gapped deployment. The honesty in the README ("this is a commercial control, not a
security boundary") is the right framing.

**Recommendation:** When feature tiers arrive (the `dslic1` prefix is versioned for this),
implement them as kill switches in the feature entitlement system, not as licence-file fields.
The platform plane already has `feature_kill_switches`; the licence should simply carry the
tenant's entitlement ID and the platform resolves features server-side.

---

## 9. Prioritised Improvement Roadmap

### Sprint 0 — Unblock the blockers (no new features)

1. **Run CI on real infrastructure** — Go toolchain, Docker, msitools. Fix every failure.
   This unblocks the Patcher merge, the object store, and the log lake.
2. **Run Windows-native collectors on Windows** — GitHub Actions `windows-latest` runner.
   One day of engineering; everything the agent does on its primary platform is unverified until
   this passes.
3. **Execute the restore drill** — Run `scripts/restore-drill.sh` against a real database.
   Validate `-verify`. Document the result.
4. **Procure EV code-signing certificate** — Start the external process. Nothing on the
   enforcement path ships without it.

### Sprint 1-2 — Ship what is declared

5. **Linux fanotify shim** — No external dependencies. The enforcement path needs it.
6. **Object store / log lake CI gate** — Make `-lake-enabled` and `-objectstore-backend s3`
   fail closed if the code path has not been verified.
7. **Grow accuracy corpus to 50+ documents** — Add legally formatted contracts, financial
   statements, encrypted archives, adversarial negative-context cases.
8. **Ship alerting rules + Grafana dashboard** — The metrics exist; the operational layer does not.

### Sprint 3-4 — Close the biggest feature gaps

9. **AI-egress proxy (local HTTP forward proxy for AI API destinations)** — The single item
   most of Pillar 3 depends on. Scope it to AI vendors first.
10. **UEBA baseline model** — The data exists. Train against the event history and ship a
    deviation-scoring layer.
11. **MCP/plugin policy model** — Design pass first, then implementation. This needs its own
    architecture document.
12. **Secrets lifecycle integration** — Vault rotation trigger on detector match.

### Sprint 5-8 — Enterprise readiness

13. **Multi-replica HA test** — Prove the concurrency claim with >1 real replica.
14. **PITR procedure and test** — Written and validated.
15. **Chaos test suite** — KMS outage, DB disconnect, lake sink backpressure.
16. **macOS Endpoint Security shim** — Blocked on external entitlement; design in parallel.
17. **Cloud/SaaS API connectors** — Start with Microsoft Graph (SharePoint, OneDrive) and
    Google Workspace Alert Center — the two vendors the target customer base already uses.
18. **Ticketing integration** — Needed for SOAR playbooks.

### Ongoing — Breadth items

19. YARA/malware detection
20. Asset discovery for unmanaged devices
21. Full transcript capture for AI governance
22. Persistent file encryption / IRM (`encrypt` verdict)
23. Network DLP (post-AI proxy)
24. Mobile MDM integration
25. Regulatory template library (DPDP, RBI, HIPAA, GDPR policy bundles)

---

## 10. What This Product Does Better Than Most

It is worth closing with what is genuinely strong, because the gap list is long and the
impression should not be "everything is broken":

- **The detection engine is honest.** Confidence is additive and explainable, not a black-box
  score. The accuracy corpus is wired into CI. The negative-context fix came from live
  verification catching a real bug, not from a customer complaint.
- **Policy evaluation is on the endpoint.** The control plane distributes policy and receives
  event metadata — it is never in the path of an allow/block decision. This gives offline
  enforcement and a credible air-gap story.
- **The concurrency discipline is exceptional.** Every concurrent operation has a named
  mechanism, a named failure mode if that mechanism were absent, and a test that removes the
  mechanism and confirms the failure. This is the standard every other subsystem should be
  held to.
- **Sealing at rest is correctly implemented.** Envelope encryption, no caching, correct
  handling of KMS outages, atomic key rotation, startup verification, post-restore verification.
  Most products get at least one of these wrong.
- **Tenant isolation is tested, not documented.** `TestEveryTenantScopedTableForcesRLS` reads
  the catalog and fails if a new table is missing a forced RLS policy. It has caught real
  defects on four separate commits.
- **The licensing model works offline.** An air-gapped bank does not need a licence server.
  The clock-ratcheting design is a genuine innovation for offline licence enforcement.

---

_Report covers the codebase as of the latest commit on `main` (8af8895). All feature status
reflects `docs/features/*.md` and `docs/FEATURES.md` as checked._
