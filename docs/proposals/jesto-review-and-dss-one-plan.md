# DSS ONE plan: simple for the user, ready for the enterprise (revision 3)

Revision 3, 2026-11-23: adds the full market comparison (§3A, about 55 products incl. UI) and the items it adds to each phase (§4.1, §4.2). Revision 2 re-read the plan for ease of use and enterprise readiness. Revision 1 compared DSS ONE with Jesto Systems Manager feature by
feature; that comparison is kept as the appendix. This revision re-reads the plan from two
angles the first one under-weighted:

1. **The person using it.** What a new admin, a security analyst, an IT admin, an auditor and an
   employee on a laptop each have to do, and how many steps and pages that takes today.
2. **The enterprise buyer, end to end.** Buy → deploy to thousands of machines → configure →
   operate daily → prove to a regulator → run at scale with support. A gap anywhere on that line
   loses the deal, however good the console looks.

Ground rule (unchanged): **DSS ONE records policy events, not people.** No activity timelines,
session lists, process/CPU monitoring of staff, screenshots, keystrokes, geo-location or
productivity blocking. Remote connect only with the user's consent.

---

## 1. What revision 1 got wrong

| Revision 1 said | What the code shows (main @ a55b4fe) | Consequence |
|---|---|---|
| Start with the look (multi-colour theme) | A theme does not close any reason a bank says no | Theme moves inside "Simple by default", not first on its own |
| Device control (USB rules) in phase C | Windows minifilter and macOS Endpoint Security shims are design notes only: `deploy/shims/README.md` says "NOT FUNCTIONAL, NOT SIGNED, NEVER BUILT". Blocking works in the browser and on Linux (fanotify) only; USB/file/print on Windows are monitor-only | USB rules in the console would promise what the agent cannot do. Enforcement on Windows/macOS needs an EV certificate, Microsoft attestation signing, an Apple Developer ID and the Endpoint Security entitlement, each with **weeks of lead time**: procurement must start now |
| Agent install is solved by the one-line installer | No self-update, no tamper or uninstall protection, binaries unsigned, MSI never installed on a real fleet; the agent's control-channel transports (`internal/agent/client/client.go`) set no `Proxy`, so a corporate proxy is ignored | A bank's first pilot fails at "push to 500 machines through Intune behind our proxy" |
| Enterprise fit is mostly there | OIDC, SCIM users and groups, custom roles, change approvals, break-glass, SIEM, webhooks exist. Missing: SAML, passkeys/WebAuthn for admins, admin idle timeout, IP allow-list, scheduled reports | Each is a line on a security questionnaire |
| More features from Jesto | The console already has 3 pinned pages + 8 groups (~37 pages) | Adding pages makes it harder. Every new feature must land inside an existing job, not as a new sidebar item |

## 2. The user's point of view

### 2.1 Five people, five jobs

| Person | Their job | Today | Target |
|---|---|---|---|
| **New admin** (day 1) | Sign up, get devices in, see protection working | Token card on a separate Enrollment page; "Get started" is inside Organization; 3 starter policies | **First device protected and first test event seen in under 15 minutes, without docs.** A checklist on Home until done: add devices → turn on a starter pack (simulate) → trigger the test event → invite a colleague |
| **Security analyst** (daily) | Work the queue to zero | Incidents good (grouping, SLA, notes); Events separate; two "approvals" pages | **One inbox.** Incidents with an "All events" tab; a "Needs you" counter in the header covering exception requests, change approvals, failed rollouts, devices out of date |
| **Policy author** (weekly) | Say what to protect, try it safely, switch it on | Policies + Rollout + Classifiers + Fingerprints + Custom detectors + Datasets (in "More") | **Two pages:** *Policies* (template → simulate → enforce, publish and rollout status on the same page) and *Data types* (one library: built-in, your keywords, your records, your documents) |
| **IT admin** | Keep machines patched, healthy, compliant | Devices, Enrollment, Software, Inventory, 4 patch pages | **Devices** (with "Add devices" button, health, policy status) and **Patches** (one page, tabs) |
| **Auditor / DPO** | Prove control to a regulator | Compliance live checks, audit log, CSV/PDF export | **Reports**: a PDF pack per framework (DPDP, RBI, CERT-In, ISO, PCI, GDPR, HIPAA) on demand or on a schedule |
| **Employee** on the laptop | Get work done; understand a block | Browser messages only | Every block says **why, what to do instead, and how to ask for an exception** (one click, reason, time-boxed). A plain "what DSS ONE records on this device" notice |

### 2.2 Navigation: from ~37 items to 6 jobs + Settings

```
Home              overview, posture %, "Get started" checklist until done
Incidents         cases · All events · Exception requests
Protect           Policies (incl. publish & rollout) · Data types · Destinations · Device control*
Devices           Devices (Add devices, health, policy status) · Patches† · Software · Data at rest
Reports           Compliance packs · Audit log · Scheduled reports
Settings          one page, sections: Members & roles · Sign-in & SSO · Directory (SCIM) ·
                  Integrations (SIEM, ticketing, webhooks, notifications) · Security controls ·
                  Change approvals & break-glass · API & developers · Billing & usage
```
\* shown with an honest per-OS status until the OS enforcement exists. † only when the tenant holds Patcher.

Rules that keep it simple as it grows:
- **No new sidebar items.** New features become a tab, a section or a filter inside one of the six.
- **Every list has one primary action** on the right ("Add devices", "New policy", "Generate report").
- **Every empty page says what to do next** and links to it.
- **Two clicks to anything** from Home; the command palette (exists) finds any page or record.
- **One word per idea:** "Exception requests" (employee asks) vs "Change approvals" (admin second pair of eyes); "Data types" for everything that detects; "Publish" for shipping policy.
- **Safe by default:** new policies start in Simulate; risky capabilities start off; destructive actions name what they will do and ask once.

### 2.3 Look and feel (from revision 1, unchanged in substance)
Severity in colour **and** label (Low blue, Medium amber, High orange, Critical red) replacing the
four teal bands; a fixed 8-colour channel palette checked for contrast; sidebar section tints;
Home posture cards (devices protected, policies enforcing, patch compliance, incidents within SLA)
that click through to filtered lists; light and dark at parity; WCAG 2.1 AA.

## 3. Enterprise readiness, end to end

| Stage | What the buyer checks | Have | Gap to close |
|---|---|---|---|
| **Buy** | Security questionnaire, DPA, certifications, pen test, pricing | DPDP/ISO/RBI mapping of *customers'* controls; private edition & air-gap bundle | SOC 2 Type II / ISO 27001 of DSS ONE itself, annual third-party pen test, trust page (sub-processors, residency, DPA, security whitepaper) |
| **Deploy** | Silent mass install, MDM, proxy, offline, no reboot surprises | One-line installers, enrolment codes, MSI built | **Signed** MSI / pkg / deb / rpm; Intune, GPO/SCCM, Jamf guides and config profiles (macOS PPPC/Full Disk Access, system-extension approval); **proxy support** (system + explicit `HTTPS_PROXY`, PAC later); install verified on real Windows 10/11, macOS 13–15, Ubuntu/RHEL |
| **Protect** | Can it stop the leak on every OS, offline too | Browser block/warn/justify/redact, 14 AI assistants, Linux fanotify, Office/PDF/ZIP extraction, EDM, fingerprints, custom detectors, signed bundles with rings | **Windows minifilter + WFP and macOS Endpoint Security** for USB, file copy, print, network share; e-mail channel (Outlook/M365); cloud-sync folders; OCR for scans; encrypted-file condition |
| **Survive users** | Tamper, uninstall, update | Watchdog via service manager | **Tamper protection** (service/protected-process, config integrity), **uninstall code** per device, **self-update** shipped through the same rollout rings as policy, crash/health reporting already in rollout gates |
| **Identity & console security** | SSO, MFA, least privilege, session control | OIDC, email codes, TOTP, SCIM users & groups, custom roles, change approvals, break-glass, hash-chained audit | **SAML 2.0**, **passkeys/WebAuthn** for admins, enforce MFA per tenant, **idle timeout**, **IP allow-list**, admin session list & revoke |
| **Operate** | Daily triage, integrations, alert noise | Incidents with SLA/assign/notes, SIEM (CEF/syslog, Splunk HEC, webhooks), ticketing webhook, Slack/Teams/PagerDuty | Native Sentinel and ServiceNow/Jira, false-positive marking feeding tuning, bulk actions, "Needs you" queue |
| **Prove** | Regulator-ready evidence, retention, privacy of employees | Live compliance checks for 9 frameworks, masked evidence, audited views | **Scheduled PDF report packs**, retention per data type visible in Settings, employee transparency notice, DSAR export for an employee's records |
| **Scale & support** | Proven numbers, uptime, restore, support | Sandbox benchmarks (~4k events/s), HA Postgres, status page, platform support access | **A measured pilot** (≥500 real devices), published SLOs, tested backup restore and DR drill, support runbooks and in-product help links |

Deliberately not built (unchanged): session lists, activity timelines, process/CPU/RAM monitoring
of people, screenshots, keystroke logging, silent screen capture, productivity blocking,
geo-location.

## 3A. The market, compared (≈55 products)

Sources: four research notes in the shared notes folder, each claim with a vendor URL:
`market-research-endpoint-dlp.md` (12 leaders), `market-research-dlp-part2.md` (20 modern,
SSE, GenAI, DSPM and Indian DLP vendors), `market-research-dlp-part3-manageengine-and-others.md`
(ManageEngine in depth plus 20 more), `market-research-itops-part2.md` (16 patch and remote
tools), `market-research-mydlp-forcepoint-pages.md` (the two pages the owner named). Plus the
hands-on Jesto review (appendix). UI scores are 1–5 for ease of use, judged from docs, tours and
reviews (only Jesto was used hands-on).

### 3A.1 Endpoint DLP

Y = yes · P = partial · N = no · ? = not found. "Watches people" = ships employee monitoring.

| Product | USB/device | Clipboard | Browser upload | GenAI | Email | OCR | EDM / fingerprint | India IDs (checksum) | Warn / justify | Patch in same agent | SaaS + on-prem | Public price | Watches people | UI |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **DSS ONE today** | P (Windows monitor-only) | P | Y | Y (14 apps) | N | N | Y / Y | **Y** | Y (browser) | **Y** | **Y** (private + air-gap) | **Y** ₹50–110 | **N** | 3 |
| Microsoft Purview | Y | Y | Y | Y | Y | Y | Y / Y | P (no checksum pack, no DPDP template) | Y | via Intune | N | P (E5) | N | 2 |
| Forcepoint DLP | Y | Y | Y | Y | Y | Y | Y / Y | P | Y | N | Y | N | P (risk-adaptive) | 3 |
| Symantec / Broadcom | Y | Y | Y | P | Y | Y | Y / Y | P | Y | N | Y | N | N | 2 |
| Fortra Digital Guardian | Y | Y | Y | P | Y | ? | P | ? | Y | N | Y | N | P | 2 |
| Trellix DLP | Y | Y | Y | P | Y | ? | Y | ? | Y | N | Y | N | N | 2 |
| Netskope | Y | Y | Y | Y | Y | Y | Y / Y | ? | Y | N | N | N | N | 3 |
| CrowdStrike Data Protection | Y | Y | Y | Y | P | ? | ? | ? | Y | Falcon for IT | N | N | N | 4 |
| Zscaler / Palo Alto (SSE) | Y / P | P / Y | Y | Y | Y | ? | ? | ? | Y | N | N | N | N | 2 |
| Cyberhaven (lineage) | Y | Y | Y | Y | ? | Y | ? | ? | Y | N | N | N | P | 4 |
| Nightfall | Y | Y | Y | Y | Y | ? | N | ? | Y | N | N | N | N | 4 |
| Code42 Incydr | P | P | Y | P | P | N | N | N | Y | N | N | N | N | 4 |
| Proofpoint Endpoint DLP / ITM | Y | Y | Y | Y | Y | ? | ? | ? | P | N | ? | N | **Y** | 3 |
| Safetica | Y | Y | Y | Y | Y | ? | ? | ? | Y | N | Y | P | P | 3 |
| Netwrix / Endpoint Protector | Y | Y | Y | P | P | ? | ? | ? | ? | N | Y | P | N | 3 |
| GTB | Y | Y | Y | P | ? | Y | Y / Y | ? | ? | N | Y | N | N | 3 |
| FortiDLP (now FortiEndpoint) | Y | Y | Y | Y | Y | ? | P | ? | Y | N | N | N | N | 4 |
| Check Point Harmony | Y | P | Y | Y | ? | ? | ? | P | Y | P | Y | N | N | 3 |
| Trend Micro / Sophos / Cisco | Y | Y? / N / Y | Y | P / N / Y | Y | ? | ? | ? | Y | N | mixed | N | N | 3–4 |
| ESET / Kaspersky / Bitdefender (device control only) | Y | N | N / N / P | N | N / N / P | N | N | N | N | Y | Y | Y | N | 3–4 |
| Island / Chrome Enterprise Premium (browser) | N | Y | Y | Y | N | ? / Y | ? | ? | Y | N | N | N | P / N | 3–4 |
| Harmonic / Prompt Security (GenAI only) | N | Y / P | Y | Y | N | ? | N | ? | Y | N | N | N | N / P | 3–4 |
| Varonis / BigID (DSPM, at rest) | N | N | N | N | N | ? / Y | ? / P | ? | N | N | P | N | N | 2–3 |
| **ManageEngine** Endpoint DLP Plus / Endpoint Central | Y | P (not content-inspected) | Y | P | P (desktop Outlook) | N | P (similarity only) | ? | P (justify + false positive) | **Y** | **Y** (+ India DC) | **Y** (~$8/endpoint/yr DLP) | N | 3 (dense, dated) |
| Scalefusion Veltar (Pune) | Y | Y | P | ? | ? | ? | N | ? | N | Y | N | Y | N | 4 |
| Seqrite (Quick Heal) | Y | Y | Y | ? | ? | Y | N | Y | N | P | Y | Y (~₹550–1,550/yr) | N | 4 |
| Data Resolve inDefend / eScan | Y | ? / Y | Y | ? / Y | ? | ? / Y | ? | Y | N / P | N | ? / Y | N | **Y** | 2–3 |
| GajShield (network DLP) | N | N | Y | ? | Y | ? | ? | P | N | N | N | N | N | 3 |
| Jesto / TimeChamp | Y | Y | Y | Y | Y | N | N | N | Y (access requests) | Y | N | ? | **Y** | 3 (hands-on) |
| MyDLP / Comodo Dome | (discontinued: product page redirects; last post 2019) | | | | | | | | | | | | | |

### 3A.2 Patch, IT operations and remote access

| Product | 3rd-party catalogue | Rings | Known-exploited first | Reboot control | Scripts | Remote access with consent | Isolate | India region | Public price | UI |
|---|---|---|---|---|---|---|---|---|---|---|
| **DSS ONE today** | spec (winget) | Y (DLP rings; patch rings planned) | N | P | N | N | N | **Y** (hosted in India) | Y | 3 |
| ManageEngine Endpoint Central | Y | Y | Y | Y | Y | Y | P | **Y** | Y | 3 |
| NinjaOne / Kaseya | Y | Y | P | Y | Y | Y | P | ? | N | 4 / 3 |
| Intune + Autopatch | P | Y | P | Y | Y | Y (Remote Help) | Y (with MDE) | ? | Y | 2 |
| Action1 | Y | Y | Y | Y | Y | P | N | N (promised, not shipped) | Y (200 free) | 5 |
| Automox | Y | P | ? | Y | Y (Worklets) | P | N | ? | P | 4 |
| Tanium / Ivanti | ? / Y | Y | ? / Y | Y | Y / P | ? | ? | ? | N | 2 / 3 |
| Jamf / Iru (Kandji), macOS | Y | P | ? / P | Y | Y | ? | P | ? | Y / N | 3 / 5 |
| Atera / SuperOps / Hexnode | P / Y / Y | P / P / Y | ? / ? / P | Y | Y | Y (P/P/Y consent) | N | N | Y / P / P | 4 / 4 / 3 |
| TeamViewer / AnyDesk / ScreenConnect / Splashtop / RustDesk | – | – | – | – | P / N / P / P / N | **Y** | N | ? / N / ? / N / self-host | mostly Y | 3–4 |
| Defender / SentinelOne / Sophos (response) | – | – | – | – | Y | P | **Y** | ? | N | 3–4 |

### 3A.3 Console UI, compared

| Pattern | Who does it best | DSS ONE today | Take it as |
|---|---|---|---|
| To-do home ("what needs you") | Incydr Action Items, NinjaOne | Dashboard of numbers | Home "Needs you" list (Phase 1) |
| Plain first question | MyDLP "what do you want to protect?" (card, health, personal, financial, secrets) | 3 starter policies | First-run picker that switches on the matching template pack in Simulate (Phase 1) |
| Templates as a gallery, filter by country | Jesto (116), Forcepoint (2,000+ / 90 countries), ManageEngine country filter | 3 starters | Gallery with India first, count shown (Phase 3) |
| One screen of channels × setting | ManageEngine (Audit / Allow trusted / Justify / Block per channel) | Per-policy form | "Channels" view on Policies (Phase 3) |
| Detect ↔ Enforce toggle + lenient-to-strict slider | Lakera, Jesto | Mode field | Mode ladder control (Phase 3) |
| Effective policy for a user or device | Purview, Island | Not shown | "What applies here" on device and member pages (Phase 2) |
| Incident list with status tabs, slide-out preview, timeline + masked snippet + one-click actions | Incydr, Cyberhaven, Nightfall | List + detail page | Slide-out triage (Phase 4) |
| Device action bar | Defender, Jesto | Device detail | Action bar: sync policy, isolate, remote connect, collect logs (Phases 2, 8) |
| End-user remote prompt with verified technician card, timeout = deny, coloured screen frame + End button | Microsoft Remote Help, Splashtop, TeamViewer | – | Remote connect design (Phase 8) |
| Template-first blueprints for device setup | Kandji / Iru | – | Patch and device-control blueprints (Phases 5, 7) |
| Locked previews of modules the plan doesn't include | ManageEngine | Hidden | Show greyed with "Available on Team" (Phase 1) |
| Light, dark and system theme | Action1, SuperOps, Iru; Atera and Hexnode criticised for lacking dark | Light, dark and system already (sidebar toggle) | Keep; give light and dark the same care with the new palette (Phase 1) |
| AI assistant that drafts a policy | Forcepoint ARIA | – | Draft-only assistant that opens in Simulate, never publishes (Phase 3, later) |
| Worst patterns to avoid | ManageEngine "cluttered, steep learning curve"; Intune/Tanium depth-first menus; Jesto repeating one event a dozen times | – | §2.2 rules |

### 3A.4 What the comparison says

1. **The open position is real.** No product combines *no people tracking* + *India identifiers
   with checksums and DPDP evidence* + *warn/justify coaching* + *DLP and patching on one agent* +
   *SaaS and on-prem/air-gap* + *a published INR price*. ManageEngine is closest on bundle, price
   and India hosting, but its DLP is on-prem-first, has no EDM, does not inspect clipboard content,
   refreshes policy every 90 minutes and its console is the most criticised. Indian vendors are
   cheap but either lack coaching (Seqrite) or watch people (inDefend, eScan, Jesto).
2. **Price is already right.** DSS ONE ₹50–92/device/month (yearly) covers DLP + patch on one
   agent; ManageEngine's DLP alone is ~₹650–700/endpoint/year on top of ~₹1,300+ for Endpoint
   Central Security. Missing: a **permanent free tier** (ManageEngine 25 endpoints, Action1 200)
   and an **edition ladder** (Patch → + Device control → + DLP).
3. **Where DSS ONE trails everyone serious:** Windows/macOS blocking (every DLP vendor above has
   it), email, OCR, macOS agent at all (the site lists Windows and Linux only), tamper
   protection and self-update. These are Phase 0/2/5, and the market confirms they come first.
4. **Where the market is moving:** knowing where a file came from (Cyberhaven lineage; cheap
   version via Windows Mark-of-the-Web / macOS download source), personal vs corporate account on
   the same site (Gmail personal vs company Workspace), GenAI prompt redaction with "use the
   approved tool instead", developer channels (git push, AI coding tools), and coverage-gap alerts
   (extension missing, unsupported browser, macOS permission lapsed).
5. **Remote access must learn from 2024's breaches:** AnyDesk (stolen signing material),
   ScreenConnect (CVE-2024-1709 auth bypass), TeamViewer (corporate network breach). Never store
   connection secrets centrally, sign agent configuration, keep a "rotate all secrets" switch,
   publish a security bulletin page.

## 4. Phases, in order

Each phase ends with something a customer can see, and has a "done when" a user could check.

| # | Phase | Contents | Done when |
|---|---|---|---|
| **0** | **Start the long lead items now** (not code; runs alongside everything) | EV code-signing certificate + Microsoft Partner Center attestation; Apple Developer ID + Endpoint Security entitlement request; one real Windows, one macOS test machine where monitoring is acceptable; SOC 2 readiness and pen-test vendor chosen | Certificates and entitlement in hand; test machines enrolled |
| **1** | **Simple by default** (console) | Navigation to 6 jobs + Settings (§2.2); Home checklist and posture cards; "Needs you" counter; Data types library merging Classifiers, Fingerprints, Custom detectors, Datasets; Policies page carries publish and rollout status; Devices carries "Add devices"; multi-colour theme, light/dark parity, AA contrast | A new admin protects a first device and sees a test event in < 15 min unaided; every page reachable in ≤ 2 clicks; no page in a "More" group |
| **2** | **An agent you can roll out to 10,000 machines** | Proxy support; signed MSI/pkg/deb/rpm (as soon as Phase 0 certificates land; unsigned builds keep working meanwhile); Intune / GPO / Jamf guides and profiles; self-update through the rollout rings; tamper protection and uninstall code; per-device policy status and agent health on the device page; real-machine install tests in CI where possible | Silent install via Intune and Jamf behind a proxy on the test machines; an agent update rolls ring by ring and rolls back |
| **3** | **DLP that is easy to switch on** | Template library (~60, DPDP pack first, one sentence + Record/Warn/Block badge); three-step editor (What → Where & who → What happens) starting in Simulate with "would have blocked N"; mode ladder Log → Simulate → Warn → Justify → Block; structured justification reasons; destination groups with URL tester; honest per-channel, per-OS enforcement notes in the editor | A policy author goes template → simulate → enforce on one page; every block on the device explains itself and offers a request |
| **4** | **Exceptions and triage** | Exception requests from the block prompt, time-boxed, offline one-time codes; one inbox (Incidents + events + requests); false-positive marking, tags, bulk actions, escalate to manager; masked match text and optional pseudonymised names until a case opens | Analyst clears a day's queue from one page; employee gets an approved exception without a ticket |
| **5** | **Enforce on every OS** (needs Phase 0) | Windows minifilter + WFP shim, macOS Endpoint Security extension (user-mode halves exist); device control rules (class, vendor/product id, serial; Allow / Read-only / Block) wired to them; e-mail channel; cloud-sync folders; OCR | USB copy of a file with Aadhaar numbers is blocked on Windows and macOS, offline, with the user told why |
| **6** | **Enterprise fit and proof** | SAML, passkeys, enforced MFA, idle timeout, IP allow-list, admin sessions; scheduled compliance PDF packs; retention settings page; employee transparency notice and DSAR export; native Sentinel and ServiceNow/Jira; 500-device pilot with published numbers; backup-restore and DR drill; trust page; SOC 2 audit window opens | Security questionnaire answered "yes" on every line in §3 except certification dates |
| **7** | **Patching live** (can run in parallel with 3–6; separate product) | Configure the patch plane in production (needs the user's OK: object store, sealer); one Patches page with compliance %, severity/class/status filters; auto-approve rules, KEV first; rings reuse rollout; reboot policy with deferrals; third-party catalogue later | Patch compliance % on Home is real for the pilot fleet |
| **8** | **IT operations, consent-first** | Security Controls section first (every risky capability off until an owner enables it); remote connect (consent, reason, banner, disconnect, audited, no recording by default; §A.5); isolate device with expiry; script library with risk tiers; file retrieval tied to an incident; quiet FIM | A technician helps a user over remote connect with the user's consent, and the audit log shows who, why and how long |

### 4.1 Added to the phases from the market comparison (§3A)

| Phase | Addition | Seen at | Value / effort |
|---|---|---|---|
| 0 | **macOS agent** in scope from now (the site lists Windows and Linux only; every DLP leader covers macOS) | all leaders | H / H |
| 1 | First-run question "What do you want to protect?" (customer, card, health, financial, source code & secrets) switching on the matching pack in Simulate | MyDLP | H / L |
| 1 | Home as a to-do list ("Needs you"), status-tab counts on every list | Incydr, NinjaOne | H / L |
| 1 | Modules not in the plan shown greyed with "Available on Team" instead of hidden | ManageEngine | M / L |
| 2 | **Coverage-gap alerts:** extension missing or disabled, unsupported or incognito browser, WSL, macOS permission lapsed, device silent > N hours | Cyberhaven, Nightfall | H / L–M |
| 2 | "What applies here": effective policy for a device or member | Purview, Island | H / M |
| 2 | Signed agent configuration and a "rotate all agent secrets" switch | ScreenConnect / AnyDesk lessons | H / M |
| 3 | **Personal vs corporate account** on the same site (personal Gmail vs company Workspace, personal vs company OneDrive) | Netskope, Island, Cyberhaven | H / M |
| 3 | **Where the file came from:** Windows Mark-of-the-Web and macOS download source as policy conditions ("files downloaded from our CRM") | Cyberhaven (lineage, cheap version) | H / M |
| 3 | GenAI: redact with typed placeholders and offer "use the approved AI tool" link | Harmonic, Prompt Security | H / M |
| 3 | Channels × setting screen (Audit / Allow trusted / Justify / Block per channel) | ManageEngine | H / M |
| 3 | Template packs versioned apart from the agent, with a count shown and a country filter | Forcepoint, ManageEngine | M / L |
| 3 | Watchlist: put a group (e.g. "notice period") on a stricter policy for a set time, collecting nothing extra | Incydr, Forcepoint (risk-adaptive without tracking) | H / L |
| 3 | Stricter-on-repeat: three justified overrides of a rule in a day → that rule blocks for that user for 24 h | Forcepoint risk-adaptive, Safetica | M / L |
| 4 | "Trusted activity" list that stops events to approved destinations from reaching the queue | Incydr | H / L–M |
| 4 | End-user "Report as false positive" on the block message; warning-response report with tuning suggestions | Purview, ManageEngine, Nightfall | M / L |
| 4 | Short coaching notes in English and Hindi linked from the message | Incydr, Proofpoint | M / L |
| 5 | USB: allow writes only to encrypted drives; one-click "allow this serial" from an event; print watermark with user/time | ManageEngine, Endpoint Protector | M / M |
| 5 | Developer channels: git push, CLI uploaders, AI coding tools and MCP servers | Cyberhaven, Nightfall | H / H |
| 6 | Data-at-rest scan results sent as clean-up tasks to the file owner | Varonis, BigID | H / M |
| 6 | Evidence packs for SEBI and IRDAI next to RBI; outbound webhooks and response playbooks | Indian BFSI tenders | H / L–M |
| 6 | Step-up MFA with a typed reason for high-risk console actions | Action1, Intune | H / L |
| 7 | Ring promotion gated on success rate and time, auto-halt, "pull from outer rings"; expedite one known-exploited patch now | Intune Autopatch, Action1 | H / M |
| 7 | Detect / fix script contract with evaluation-only dry run | Automox Worklets | H / M |
| 7 | Register of compensating controls for vulnerabilities that cannot be patched | Ivanti, Tanium | M / L |
| 8 | Remote prompt with verified technician card, timeout = deny, coloured screen frame + End button; no hidden tray icon, no screen blanking; isolation with exceptions, offline release code, separate isolate/release rights | Remote Help, Splashtop, TeamViewer, MDE | H / M |

### 4.2 Go-to-market track (runs beside the phases; mostly not code)

| Item | Why (from the comparison) |
|---|---|
| **Permanent free tier** (e.g. 25 devices, patch + device visibility) and a trial that falls back to it | ManageEngine (25), Action1 (200) win SMBs this way |
| **Edition ladder on one agent:** Patch → + Device control → + DLP (Team) → Enterprise | ManageEngine sells exactly this, but its DLP and Endpoint Central agents cannot coexist; one agent is our advantage |
| **Trust page:** India hosting attested (region pinned at sign-up), DPDP/RBI mapping, sub-processors, security bulletin page, "what we never collect" list | No patch/remote competitor offers an attested India region; Action1 promised and has not shipped |
| **GeM listing** and Make-in-India preference (MeitY 2018 order); case study for a bank RFP (Indian Bank, South Indian Bank, Karnataka Gramin Bank tenders were 2025–26) | Government and BFSI buy through these |
| **Published comparison pages** (vs ManageEngine, vs Seqrite, vs Purview) built on §3A, claims linked | Buyers search for these |

Why this order: 1 makes everything after it easier to find and is pure console work; 2 and 3
remove the two reasons pilots stall (deployment and "how do I start"); 5 is gated by Phase 0
procurement, so starting 0 today is what keeps 5 from being months late; 7 and 8 add products
beside DLP and should not delay DLP's enterprise readiness.

## 5. How each phase is built

- Every phase lands as small commits on main behind the existing CI and auto-deploy; each push
  is asked for first. Production configuration (Temps, patch plane, secrets) is asked for first.
- Each phase is checked in the browser on production after deploy, page by page, with the
  "done when" line as the test.
- No people tracking, no Claude/Anthropic attribution in commits.

---

## Appendix: Jesto Systems Manager review (revision 1)

Reviewed 2026-11-23 in the browser, signed in to the trial workspace
`dataspacesecurity1.systemsmanager.app.timechamp.io` (build CI-20261118.1, agent v0.91.2). Every
page was opened read-only; nothing was saved, scanned, deployed or started.

### A.1 What Jesto has, page by page

| Area | Page | What it does | Notes |
|---|---|---|---|
| Fleet | Dashboard | Devices, online/offline, at-risk, DLP incidents and blocks (24h), critical alerts, pending actions; endpoint health; incidents over time and by type; risky accounts and devices; recent security events | "Risky accounts / devices" ranking is a good idea |
| Fleet | Agents | Device list with status filters (online, offline, isolated, pending approval), OS filter, seat-cap banner | Seat cap holds new devices in "Pending approval" |
| Fleet | Device page | Scan hardware/software/patches, browse/sync files, Remote Connect, Isolate; hardware and software inventory; system info incl. geo-location and ISP; sessions (remote, message, lock, log off); local accounts; per-device patches; command history | The most complete page in the product |
| Fleet | Sessions / Activity | Live user sessions; heartbeats and command queue | Sessions out of scope; command history useful for audit |
| Operations | Packages, Deployments, Patches, Scripts | Software catalogue; deployment jobs with rollbacks; patch compliance with severity/class/status filters, scheduled scans, auto-approve; script repository | Scans every ~20 h |
| Operations | Process Monitor | CPU/RAM/disk per device, kill process | Out of scope except disk-space alerts |
| Files | File Changes, File Retrieval | FIM watches; pull a file from an endpoint | FIM defaults very noisy (1,154 critical/day); retrieval needs strong audit |
| Security | Security Controls | Silent remote control off by default, uninstall password, console re-auth after idle | Good: risky things off until enabled |
| Security | DLP Overview, Alerts, Events | Events by detector/severity, top accounts/agents; alert inbox; event log with actions incl. "failed to enforce" | No grouping: the same block repeats a dozen times |
| Security | DLP Policies | 11 active, 116 templates in 10 groups, 21 detectors, 3-step editor | Best feature |
| Security | Domain Lists, Rulesets | Reusable website groups with URL tester; 21 regex rulesets | US-centric; no EDM or fingerprinting |
| Security | Access Requests | End users request exceptions per channel; approval pushes a policy refresh | DSS ONE has Approvals for browser/AI |
| Security | Classification, Compliance Reports | Labels; PCI, HIPAA, GDPR, ISO report buttons | No DPDP / RBI / CERT-In |
| System | Users, Roles, Device Groups, Assignment, Reports, Audit Log | 5 roles, ~110 permissions; new-device approval; saved/scheduled reports | Roles page shows platform-wide user counts to a one-user tenant (cross-tenant leak) |

Detectors (21): USB, clipboard, print, file integrity, disk encryption, app block, web block, VPN,
remote access tools, RDP sharing, Bluetooth, network sharing, AI platforms, chat platforms,
content scan at rest, category block, screen block, keyboard shortcuts, upload/download, e-mail,
auto-classify. Template groups: source code & secrets (11), AI usage (9), cloud storage (10),
e-mail & chat (10), removable media (6), remote access & file-transfer tools (26), sensitive data
(7), print & screen (8), risky software (8), productivity (21, out of scope for us).

### A.2 What Jesto does well
Template library by use case; three-step policy editor; honest enforcement limits in the editor;
domain lists with URL tester; one installer per OS; device page as IT hub; patch page basics;
Security Controls card; access requests tied to every blocking detector; "failed to enforce" shown
as an outcome.

### A.3 Where DSS ONE is ahead (keep and make visible)
Incidents that group bursts with SLA, assignment and evidence grants; exact data matching and
document fingerprinting; Indian identifiers with checksums; live compliance evidence for DPDP,
RBI, CERT-In and six more; signed bundles with staged rings, health and impact gates, rollback and
emergency stop; hash-chained audit; two-person approval and break-glass; database-enforced tenant
isolation; no people tracking.

### A.4 Feature backlog from the review (now placed in §4 phases)
D1 templates, D2 three-step editor, D3 mode ladder, D4 structured justification → Phase 3.
D6 exceptions, D10 triage → Phase 4. D5 device control → Phase 5. D7 destination groups,
D9 enforcement notes → Phase 3. D8 per-device policy status → Phase 2. D11 report packs → Phase 6.
P1–P6 patching → Phase 7. O1–O7 IT operations → Phase 8.

### A.5 Remote connect design (consent-first)
1. Separate permissions for view, control, file transfer, remote shell; off for every role until
   an owner enables remote connect in Security Controls.
2. Technician enters a reason (or incident/ticket id); the user sees name and reason; default deny
   after 60 s. Unattended access only for devices tagged server/kiosk, org-enabled, two-person
   approval.
3. Always-visible banner on the endpoint with a Disconnect button; view-only by default, control
   granted separately.
4. Audit entry with technician, device, reason, start/end, capabilities used, consent outcome.
   Recording off by default; if on, the user is told first and recordings expire.
5. WebRTC peer-to-peer with a TURN relay on the control plane, per-session keys, grant tokens and
   SDP never logged.
