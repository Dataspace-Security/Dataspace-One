# Build order

Sequenced by risk and by what makes the product sellable, not by the architecture diagram's
reading order. Each milestone ends in something demonstrable.

## M0 — Foundations (start now, runs in parallel with everything)

Two items here have **external lead times measured in months**. They are the first thing to
start and they are not engineering work:

- [ ] **Apply for the Apple Endpoint Security entitlement.** Approval is discretionary and
      slow. Until it lands, macOS enforcement is impossible — not hard, impossible.
- [ ] **Procure an EV code-signing certificate** and start the Windows driver attestation
      signing process. Unsigned kernel drivers do not load.
- [ ] CI, signed reproducible builds, artifact provenance
- [ ] The cross-tenant isolation test suite (before the first API handler)
- [ ] A labelled test corpus for detection accuracy measurement

## M1 — Visibility (the first sellable thing)

**Windows only. Monitor only. No kernel driver.** User-mode collectors: file activity via
`ReadDirectoryChangesW`/USN journal, USB via WMI/SetupAPI, clipboard, print spooler,
process. This is genuinely useful on its own — "show me where our sensitive data is and
where it's going" sells, and it sells without the risk of blocking anything.

- [x] Control plane: tenancy, RBAC, device enrollment + mTLS *(IdP auth still a dev shim)*
- [x] Detection engine: Indian identifier set + technical secrets, with the confidence model
- [x] Classification and labels *(detection-derived; explicit file labels pending)*
- [x] Audit log with hash chaining
- [x] Policy authoring, versioning, and simulation against replayed events
- [x] Policy compilation, signing, and long-poll distribution
- [x] Device quarantine sweep
- [x] Event ingest, dedupe, incident correlation, risk scoring
      *(PostgreSQL for now; OpenSearch deferred, see ADR-0007)*
- [x] Agent: collectors, decision loop, spool, sync, heartbeat, policy cache
      *(Windows collectors compile and vet; not yet run on Windows — see docs/AGENT.md)*
- [x] Console: dashboard, incidents, events, devices, enrollment, bundles
      *(cookie sessions; the sign-in credential is still the dev token)*
- [x] IdP-backed authentication (OIDC) for the console
- [ ] Run the agent on real Windows and fix what that finds

**Exit criterion:** deployed on 100+ endpoints at a design-partner customer for four weeks,
under 2% CPU, and a measured false-positive rate on the labelled corpus.

## M2 — Enforcement

Now, and only now, the kernel work. Blocking one channel well beats blocking six badly.

- [ ] Windows minifilter driver for file I/O; user-mode verdict channel with hard timeout
      and fail-open
- [ ] USB / removable media control (the highest-demand channel by a wide margin)
- [ ] Clipboard and print control
- [x] Policy engine end to end: authoring, compile, sign, distribute, cached evaluation
- [x] **Policy simulation** against replayed events — built in M1 rather than alongside the
      first blocking release, so the evaluator never had to be reworked to be replayable
- [ ] Verdicts applied on the endpoint: warn, justify, block, quarantine
- [ ] Incident management: triage workflow *(dedupe and resolution done)*, evidence with
      RBAC gating
- [ ] Staged rollout + kill switch (see ADR-0004)

**Exit criterion:** blocking enabled in production at a design partner for four weeks with
under 1 false positive per endpoint per week.

## M3 — Coverage

- [ ] macOS agent (entitlement permitting), monitor then enforce
- [ ] Data discovery: scheduled scans of endpoints and SMB shares, data inventory, data map
- [ ] Exact data matching (hashed customer datasets) — the biggest precision win available
- [ ] Browser upload control (extension-based; see ADR-0005 for why not TLS interception)
- [ ] Email client and cloud-sync client control
- [ ] Risk scoring, SIEM integration (syslog/CEF, webhook, Wazuh-friendly)

## M4 — Compliance Center

Cheap relative to its commercial value, and the clearest differentiator in the Indian
market. Could be pulled forward if a deal demands it.

- [ ] Control framework model + mappings: DPDP Act & Rules, RBI cyber-security framework,
      CERT-In directions, ISO 27001, SOC 2, PCI DSS, GDPR
- [ ] Automated evidence collection tied to real policies, incidents, and audit records
- [ ] Control status dashboard, gap reporting, scheduled PDF/CSV export

## M5 — Private edition

- [ ] Air-gap-capable install (Helm + compose), bundled MinIO/OpenSearch/NATS
- [ ] Offline licensing, offline detector/content updates
- [ ] HA, backup/restore, documented upgrade path
- [ ] Customer-managed encryption keys

## M6 — Differentiation

- [ ] AI/LLM channel: inspect prompts to ChatGPT/Claude/Gemini/Copilot before submission
- [ ] Insider-risk analytics / UEBA (needs a year of event history to be credible — the
      data collection starts in M1, the feature ships here)
- [ ] OCR, screenshot control, fingerprinting, ML classification
- [ ] Linux endpoint agent

## What is deliberately late, and why

| Item | Why it waits |
| --- | --- |
| Linux endpoints | Target market (banks, NBFCs) is a Windows fleet. Linux is servers, which is a different product. |
| ML classification | Regex + checksums + exact data matching get you to high precision far cheaper. ML is a slide, not a control. |
| Screenshot/screen-recording control | High cost, easily circumvented by a phone camera, mostly a checkbox in RFPs. |
| Network/inline DLP | Different product, different buyer, different sales motion. |
