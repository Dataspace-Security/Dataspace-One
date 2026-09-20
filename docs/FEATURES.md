# Features: the one-stop-DLP catalogue

This is the single inventory of everything the product could be, across every pillar
discussed on the way here — not only endpoint DLP, but device management, fleet
visibility, vulnerability management, and AI-native controls. It exists so "build the
whole thing" has a checklist instead of a conversation, and so picking what to build next
is a five-second look at this file rather than a re-litigation of scope.

Status per item:

- `[x]` **Shipped.** Real code, tested, in `main` or on this branch.
- `[~]` **Partial.** Declared in the model (a field, a channel, a verdict) but not fully
  wired to a behaviour, or wired on one path and not others. Where this repo has learned
  anything the hard way, it is that `[~]` left undocumented is how a feature that compiles
  and signs and ships and cannot fire gets believed in. Every `[~]` below says what is
  missing.
- `[ ]` **Not started.**

Each item that is `[x]` or `[~]` names where it lives. Each item that is `[ ]` names what
it needs, so choosing one is choosing a scope, not a slogan. Pillars are ordered the way
[docs/ROADMAP.md](ROADMAP.md)'s own build order reasons about risk and sellability, not
alphabetically.

---

## 1. Detection & classification engine

Shared by agent and server (`internal/detection`), the foundation everything else sits on.

- `[x]` Pattern detectors with checksum validation (Aadhaar/Verhoeff, PAN, GSTIN, IFSC,
  UPI, payment cards/Luhn, AWS keys, JWTs, private keys) — `internal/detection/detectors.go`
- `[x]` Confidence model: base strength by validator kind, context-term adjustment,
  negative-context cancellation, fixture-path suppression, cluster corroboration — see
  [docs/DETECTION.md](DETECTION.md), section 3
- `[x]` Labelled accuracy corpus as a release gate — `internal/detection/corpus`,
  `make accuracy` (98.2% precision / 100% recall on the current corpus)
- `[x]` Exact data matching (EDM): the tenant's own records, salted and indexed, never
  stored raw — `internal/edm`
- `[x]` Signed, updatable detector content packs (new detection without a release) —
  `internal/agent/decision/content.go`, `internal/detection/content`
- `[~]` Document fingerprinting — named in DETECTION.md as v2, no code
- `[~]` OCR / ML classification for unstructured content — named as v3+, no code
- `[ ]` Data classification label interop with Microsoft Purview / Google Workspace
  sensitivity labels — no code; would let this product read and write labels the customer
  already has instead of inventing a parallel taxonomy
- `[ ]` **User-applied classification.** Everything today is detection-derived — a label
  comes from what the content matched, never from a person marking a document
  "Confidential" regardless of what it contains. README.md already says this plainly
  ("explicit file labels pending"). Needed for the case detection cannot reach: a strategy
  memo with no regulated identifier in it that is sensitive purely by context.

## 2. Data channels (where data can leave)

- `[x]` File activity (create/modify/rename/delete) — `internal/agent/collectors`
- `[x]` USB / removable media, with hardware-serial identity (survives reformat) —
  `internal/agent/collectors`, `internal/agent/collectors/usbid*.go`
- `[x]` Clipboard, print — `internal/agent/collectors/portable.go`,
  `*_windows.go` (compiled/vetted, not yet executed on Windows — see
  [docs/AGENT.md](AGENT.md#verification-status))
- `[x]` Browser upload, browser paste, AI-assistant prompt — `internal/agent/browser`,
  `web/extension`
- `[x]` Disk-at-rest discovery scan (checkpointed, resumable, idle-aware) —
  `internal/agent/discovery`
- `[ ]` Network / inline proxy DLP — explicitly out of scope in ARCHITECTURE.md, revisited
  below as the shared foundation the AI-egress-proxy item also needs
- `[ ]` Email gateway (MTA-level) — explicitly out of scope; endpoint mail client only
- `[ ]` Cloud/SaaS API scanning (Drive, SharePoint, Salesforce, Slack) — no code
- `[ ]` Database / object-storage DSPM (S3, RDS, warehouses) — explicitly out of scope;
  ADR-0007 keeps everything in Postgres today
- `[ ]` Mobile (iOS/Android) — explicitly out of scope
- `[ ]` Print watermarking — print jobs are observed, not marked
- `[ ]` **Granular device-control modes.** Every channel today is allow-or-deny. A common,
  lower-friction control this lacks is read-only enforcement — a USB drive can be read
  from but not written to, so a contractor's own reference files still work while nothing
  leaves that way. Currently the policy model has no verdict shape for "permit read, deny
  write" on the same device.
- `[ ]` **Machine-identity / secrets lifecycle, beyond detection.** The detection engine
  finds an AWS key or a private key *in content* (pillar 1 above); it does not rotate one,
  vault one, or know that a key it just flagged is still live in production. A robust
  platform ties a detected secret to a rotation workflow or a vault (HashiCorp Vault, AWS
  Secrets Manager), not only an incident.

## 3. AI-native DLP

- `[x]` Browser-tab AI assistant interception: typed prompts and pastes, configurable
  assistant-host list served on hello — `internal/agent/browser/assistants.go`,
  `web/extension/content.js`
- `[x]` Redact-and-allow verdict: mask sensitive spans and send the rest, instead of only
  blocking — `internal/policy` (`Action.RedactContent`),
  `internal/agent/decision/redact.go`, browser channel only (see
  [docs/POLICY_MODEL.md](POLICY_MODEL.md), section 7)
- `[ ]` **Egress proxy for direct LLM API calls.** Needed for: a script or tool calling
  `api.openai.com`/`api.anthropic.com` directly, IDE-embedded AI (Copilot, Cursor) traffic,
  and anything that never touches a browser tab. This is the same forward-proxy layer
  network DLP would need — one subsystem, not two.
- `[ ]` Desktop AI clients (ChatGPT/Claude desktop, Copilot inside Office apps) — needs the
  existing clipboard/file collectors taught to recognise an AI-client destination process
- `[ ]` Shadow-AI discovery (which AI vendors are actually in use, before they can be
  governed) — needs the egress proxy above; today's assistant-host list only sees what it
  is told to watch
- `[ ]` Destination risk-tiering (an enterprise zero-retention AI tenant vs. the consumer
  product as different policy tiers) — needs the egress proxy above
- `[ ]` **An agent-as-actor policy model.** Every policy here evaluates a human's
  operation; an AI agent reading files and calling tools with nobody typing in the moment
  has no actor identity or trigger to evaluate against today. Includes defending against
  prompt-injection-driven exfiltration through an agent's own legitimate tool access, which
  content matching alone does not catch.
- `[ ]` DSPM against RAG/training data (vector stores, fine-tuning sets) — tied to the
  cloud/database DSPM gap above, not a separate subsystem
- `[ ]` **AI response inspection, not only the prompt.** Everything built so far governs
  what goes *into* an assistant. Nothing inspects what comes back — the sharper case being
  an internal RAG-backed assistant whose answer to one user surfaces another user's
  confidential document, where the prompt itself was clean and only the response is the
  leak. Needs the response body on the same synchronous path the prompt already has.
- `[ ]` **Local and self-hosted model runtimes** (Ollama, LM Studio, an on-prem inference
  server). A different shape of risk from a cloud vendor: the exposure is a local model
  file or a local port, not a destination domain, so the assistant-host list and the
  planned egress proxy both miss it entirely.
- `[ ]` **Autonomous AI browser agents / computer-use tools** (an agent that drives a
  browser itself across many pages and clicks, rather than one prompt in one tab). Neither
  a single paste nor a single prompt event describes this shape, and today's interception
  is built entirely around those two.
- `[ ]` **MCP and plugin/tool-call policy.** The concrete, already-common form of the
  agent-as-actor gap above: an MCP server or a ChatGPT/Claude plugin is itself a channel a
  connected assistant reads and writes through, with no DLP visibility today. Worth naming
  on its own because it is not a future format — it is the integration surface a growing
  share of enterprise AI deployments already run production traffic through.
- `[ ]` **Full transcript capture for AI-governance evidence.** Distinct from
  `redact_content`, which changes what is sent — this is an audit-grade, separately
  retained and access-controlled record of prompts and responses for the AI-governance
  framework in Compliance & governance below, the way `capture_evidence` already is for
  ordinary incidents.
- `[ ]` **A live AI-vendor risk feed**, rather than a static host list. Today's
  `assistant_hosts` says where to look, not whether that destination's enterprise tier
  actually has zero-data-retention configured right now. A real one reads the vendor's own
  admin API for that tenant's contracted status.
- `[ ]` **Pre-screening of training and fine-tuning datasets** before they are used, not
  only discovering after the fact that sensitive data reached a vector store or a training
  job. Preventive rather than the DSPM-against-RAG item above, which is detection.
- `[ ]` **AI-usage volume and pattern anomaly detection.** Fifty prompts summarising fifty
  different customer files in an hour is a real signal even when every individual prompt
  passes content inspection clean — a UEBA-shaped problem specific to AI usage rather than
  the general UEBA item under Incident response.
- `[ ]` **Coding-assistant index/embedding visibility.** Copilot- and Cursor-class tools
  index an entire codebase into their own cloud continuously, which is a different leak
  shape from a live prompt and is not covered by intercepting chat traffic at all.

## 4. Policy & enforcement

- `[x]` Versioned, signed policy bundles with anti-rollback, long-poll distribution —
  `internal/server/bundle`, `internal/policy`
- `[x]` Simulation: replay a candidate policy against stored events before publishing —
  `internal/server/simulate`
- `[x]` Verdicts: allow, log, warn, justify, block, quarantine — enforced and tested;
  `redact_content` as a composable modifier (pillar 3 above)
- `[~]` `approve` verdict (hold pending an approver, timeout ⇒ deny) — in the schema and
  validated, no approval-queue implementation
- `[~]` `encrypt` verdict (permit, write encrypted to destination) — in the schema and
  validated, no implementation; this is the IRM/DRM item below
- `[ ]` **Persistent file encryption / IRM.** Wrap a file so it travels but stays
  revocable and access-logged, turning "block" into "allow, but controlled" — the
  single feature most likely to raise business-user adoption of DLP, and currently just a
  named, unimplemented verdict.
- `[x]` Kernel enforcement shim, fail-open by design, latency-budgeted —
  `internal/agent/verdict`, designed in ADR-0004; compiled/vetted for Windows, not
  executed (see AGENT.md verification status)
- `[x]` Staged rollout with an enforcement-capability gate (not just crash/timeout rates) —
  `internal/server/rollout`
- `[x]` Working-hours-aware risk scoring — schema and evaluator exist
- `[~]` `SetWorkingHours` has no caller from the console — every tenant is on the shipped
  default regardless of timezone (see ROADMAP.md)
- `[~]` Device groups for scoped policy rollout — threads through enrollment tokens and
  bundle compilation, but `CreateDeviceGroup` has no caller; there is no way to make a
  group to publish to
- `[ ]` **Content Disarm & Reconstruction (CDR).** A step between "allow" and "block":
  strip active content (macros, embedded objects, scripts) from a file and let a sanitised
  copy through, the way `redact_content` handles text. No code; distinct from redaction
  because the risk here is executable content, not a readable identifier.
- `[ ]` **Policy as code.** Policies are versioned and signed (real strength), but there is
  no export/import path to keep them in a customer's own git repo and apply change review
  the way Fleet's GitOps support does for device config. Today a policy exists only inside
  this product's own console and API.

## 5. Incident response & risk

- `[x]` Event dedupe, incident correlation, explainable additive risk scoring —
  `internal/server/ingest`, `internal/server/risk`
- `[x]` Filtered, paginated event search (keyset, not offset) — `internal/server/api`,
  Events page
- `[x]` Hash-chained, verifiable audit log — `internal/audit`
- `[ ]` User/entity behaviour analytics (UEBA) — needs a year of event history to be
  credible per ROADMAP.md; data collection has been running since M1
- `[ ]` Case management (assignment, SLA timers, escalation) beyond triage status — no code
- `[ ]` SOAR-style automated playbooks (auto-quarantine, auto-notify, auto-ticket) beyond
  the verdict itself — no code
- `[ ]` Ticketing integration (Jira, ServiceNow) — no code
- `[ ]` **Data-flow / lineage visualisation.** The event store already knows every channel,
  label, and destination an incident touched; nothing renders it as a map of where
  sensitive data actually moves across the org over time. Today's dashboard is
  incident-first, not flow-first — a real gap for "show me where our data goes," which is
  the pitch this product's own README leads with for the discovery feature.

## 6. Fleet visibility & endpoint security (the osquery/Fleet shape)

**Chosen as the next pillar to build.** Nothing below exists today; the collector
framework (`internal/agent/collectors`, one Go interface, per-OS implementations) is the
right foundation to extend, but everything it produces today feeds the decision loop —
nothing here answers an ad-hoc question about a device's current state.

- `[ ]` **Scheduled inventory** (OS version, installed software, hardware facts) reported
  on a cadence and stored per device, searchable in the console. Planned first slice: the
  Fleet/osquery-class feature that is actually used day to day, versus live query which is
  the incident-response minority case.
- `[ ]` File-integrity monitoring as a new collector
- `[ ]` Live ad-hoc query (osquery's actual headline feature: ask a specific device a
  specific question right now) — needs a dispatch protocol and a bounded, safe query
  surface; deliberately sequenced after scheduled inventory, which is lower-risk and covers
  most real usage
- `[ ]` YARA/IoC-based malware detection, continuous scanning
- `[ ]` Asset discovery for unmanaged devices that have not enrolled
- `[ ]` Vulnerability scoring and CISA KEV correlation — see pillar 8, same underlying inventory
  data, different consumer

## 7. Device management (MDM/UEM)

Deliberately out of scope as a product boundary (see ARCHITECTURE.md) — the plan is
integration with a customer's existing Jamf/Intune/Workspace ONE, not becoming one.

- `[ ]` Deploy the agent through a customer's existing MDM (Jamf policy, Intune Win32 app,
  SCCM package) — packaging work, not a new subsystem
- `[ ]` Read device compliance posture from Jamf/Intune APIs as a risk-scoring input
  (encryption on/off, patch level, jailbreak/root state)
- `[ ]` Native enrollment profiles, OS configuration, conditional access, lock/wipe — only
  if the product boundary above is deliberately revisited; not planned

## 8. Vulnerability & patch management

- `[ ]` Read-only vulnerability visibility: installed software + version, matched against
  a CVE feed. Recommended first slice if this pillar is picked — deployment is the
  riskier, more support-heavy half.
- `[ ]` Patch deployment via the agent's existing update channel
- `[ ]` CISA KEV correlation, maintenance windows

## 9. Compliance & governance

- `[x]` Control-framework mapping (ISO 27001, RBI, DPDP, PCI-DSS) with probes evidenced
  against live data, never more than a probe can actually support —
  `internal/server/compliance`
- `[x]` Data-inventory freshness and discovery-coverage probes (not just "does an
  inventory exist") — `compliance/probes.go`
- `[x]` Restore/backup verification as an explicit control (`-verify` walks every sealed
  value) — `internal/server/preflight`
- `[x]` Per-tenant retention with audited, batched deletion — `internal/server/retention`
- `[ ]` Exportable, scheduled evidence reports (PDF) for auditors — CSV exists per README;
  PDF export not built
- `[ ]` AI-governance framework (EU AI Act-shaped: which data went into which AI vendor,
  under what contract terms) — needs the egress proxy in pillar 3 to have data to evidence
- `[ ]` **Regulatory packs beyond India.** Everything evidenced today is ISO 27001, RBI,
  DPDP, PCI-DSS — the compliance-probe mechanism is real and reusable, but GDPR, CCPA, and
  LGPD have no control mappings. A genuinely global one-stop platform needs these as more
  packs against the same probes, not a rebuild.
- `[ ]` **Data-subject rights automation (DSAR).** "Find and export/erase everything the
  product holds about this person" — across events, evidence, discovery findings, and
  audit records — has no dedicated workflow. Retention deletes data past its window;
  nothing here answers a subject's own access or erasure request on demand.
- `[ ]` Automated breach-notification drafting (pre-filling the regulator-facing report a
  severe incident requires, e.g. DPDP's) — no code; the audit trail and risk score already
  hold everything such a draft would need

## 10. Identity, access & administration

- `[x]` Per-tenant OIDC with PKCE, tenant locked before redirect, JIT provisioning —
  `internal/server/oidc`
- `[x]` Device lifecycle: enrollment, certificate renewal, revoke vs. retire as distinct
  operations, quarantine sweep — `internal/server/enrollment`,
  `internal/server/maintenance`
- `[~]` Role-based access control — admin/auditor/analyst roles exist and are enforced;
  no fine-grained custom-role support
- `[ ]` HR/IAM risk-context feed (Okta, Entra, Workday) — leavers, PIPs, role changes as a
  risk-scoring input; no code
- `[ ]` API tokens / service accounts distinct from human sessions, scoped and rotatable —
  the dev-token shim exists; no first-class service-account model
- `[ ]` **End-user transparency / self-service.** Every decision here is administrator-
  facing. Nothing lets the person whose USB copy was blocked see their own history or
  understand why, beyond the on-screen message at the moment it happened. A visible,
  bounded "why was I blocked" view is what keeps a monitored workforce trusting the tool
  instead of treating it as silent surveillance — increasingly an RFP question in its own
  right, not just a nicety.

## 11. Platform & deployment

- `[x]` Forced row-level security, tested as a release gate — `internal/server/store`,
  `make test-isolation`
- `[x]` SaaS and customer-hosted private edition from the same images, including air-gapped
  install — `deploy/`, `deploy/airgap`
- `[x]` Per-tenant envelope encryption, local KEK or HashiCorp Vault Transit (BYOK) —
  `internal/server/kms`, `internal/server/pki`
- `[x]` Reproducible, signed release builds with SLSA provenance — `scripts/`,
  `.github/workflows/release.yml`
- `[x]` Stateless, horizontally-scaled replicas, concurrency-tested — `internal/server/store`
- `[ ]` AWS KMS / Azure Key Vault / PKCS#11 as key-manager backends — `pki.Wrapper` is a
  two-method interface; only Vault Transit is implemented
- `[ ]` Helm charts — compose is the supported path today; no cluster to test a chart
  against yet
- `[~]` **Disaster recovery beyond backup verification.** `-verify` proves a restored
  database is actually openable (a real, uncommon feature — see README's "after a
  restore" section), and stateless replicas make single-node loss a non-event. What is
  missing is the documented other half: a stated RTO/RPO, and a runbook for the ingest
  tier itself failing over, not only the database being restorable.

## 12. Integrations

- `[x]` SIEM forwarding (CEF/syslog, signed webhooks) with an SSRF guard —
  `internal/server/siem`
- `[ ]` Ticketing (Jira, ServiceNow)
- `[ ]` HR/IAM feed (pillar 10)
- `[ ]` Label interop with Purview/Workspace (pillar 1)

## 13. Production readiness & operations

"One-stop" and "solid" are different claims from "feature exists." This pillar is the gap
between a capability being coded and it being something a bank runs unsupervised. Every
item here is verified against the code, not assumed.

- `[~]` **Rate limiting.** Verified absent where the architecture diagram and ADR-0003
  claim it exists. `internal/server/agentapi/server.go`'s own comment says the agent
  listener "is not a substitute for rate limiting at the edge" — meaning there is none
  in-process, by design, deferred to infrastructure that is not part of this repository.
  The console API (`internal/server/api`) has no rate limiting at all: `POST
  /api/v1/session` and `/enroll` have no brute-force protection, a gap this catalogue
  already named once and repeats here because it belongs in both places — a security gap
  and an operational one.
- `[ ]` **Dependency and supply-chain scanning.** Eight direct dependencies is a real,
  deliberate discipline (stated repeatedly across ADRs and the air-gap install docs), but
  nothing in `.github/workflows/` runs `govulncheck`, a Dependabot equivalent, or an SBOM
  generation step against them or their transitive dependencies. A small dependency surface
  is not the same claim as a continuously scanned one.
- `[ ]` **Documented capacity and load-test results.** ARCHITECTURE.md states scaling
  targets and a two-tier (API/ingest) deployment specifically so each can be scaled
  independently; no benchmark suite or load-test results back a specific number today. The
  concurrency suite (`internal/server/store/concurrency_test.go`) proves correctness under
  contention, which is a different claim from throughput at scale.
- `[ ]` **Failure-mode testing beyond concurrency.** The concurrency suite is genuinely
  strong — real mutation-tested proof that specific race conditions are handled. Untested
  by the same rigor: a network partition between API and ingest tiers, the database running
  out of disk mid-write, or clock skew across replicas (`greatest(...)` in one licence-clock
  update is the one place a mitigation is visible; nothing exercises it against a
  deliberately skewed replica).
- `[ ]` **Data residency / multi-region hosting** for the SaaS edition. The private edition
  already solves this by letting a customer host anywhere; the SaaS edition has no
  per-region deployment story for a customer whose regulator requires it.
- `[ ]` **Independent security audit and a disclosed vulnerability-reporting process.** No
  `SECURITY.md`, no stated penetration-test cadence, no public disclosure policy — the kind
  of evidence a bank's own procurement security review asks for before the product's own
  compliance-probe mechanism becomes relevant to them at all.
- `[ ]` **SLA, support tiers, and an incident-communication process** for the SaaS edition
  — a status page, a defined response time by severity, a postmortem practice. Entirely an
  operational commitment, not code, and out of place to fake here; named so it is a known
  gap rather than a silent one.

---

## Deliberately out of scope, restated

These are product-boundary decisions, not gaps waiting to be filled — see
[docs/ARCHITECTURE.md](ARCHITECTURE.md) for the full reasoning on each:

- Network DLP / inline proxy / CASB as a standalone product surface (the AI-egress-proxy
  work in pillar 3 is the one exception already planned, and it is scoped to AI traffic first)
- Server-side DSPM in databases and object storage
- Email gateway (MTA-level) integration
- Native mobile endpoint agents
- Building an MDM/UEM rather than integrating with one
- Building a vulnerability scanner rather than, eventually, integrating with one — pillar 8 is
  the one pillar where "integrate instead of build" is the live open question, not yet
  decided either way

## How to use this file

Pick one `[ ]` item, or one whole pillar. Say so, and implementation starts against that
line — with the same standard the rest of this repository holds itself to: tested end to
end, honestly scoped, and never claiming a wider effect than the code actually has. This
file is updated in the same commit that changes an item's status, the same way
[docs/ROADMAP.md](ROADMAP.md) is.
