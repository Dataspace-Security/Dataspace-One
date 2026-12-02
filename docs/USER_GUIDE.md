# Dataspace DLP — Feature & User Guide

What you can actually do with this product today, written for the person using it — an
admin setting it up, an analyst triaging what it finds, an auditor signing off on it —
rather than for the engineer building it. For the architecture and internals, see
[docs/ARCHITECTURE.md](ARCHITECTURE.md); for the engineering-level status of every
capability with file citations, see [docs/FEATURES.md](FEATURES.md) and
[docs/features/](features/).

**Where this product is today:** pre-alpha, monitor mode. Everything below that is marked
shipped works end to end — you can enroll a device, publish a policy, and watch scored
incidents arrive — but enforcement (actually blocking a copy, not just recording it) needs
a kernel-level component that has been built and reviewed but not yet run on real Windows
hardware. This guide says exactly that, feature by feature, rather than only at the top:
this codebase's whole discipline is refusing to claim more than what has actually been
verified, and this guide follows the same rule.

## Contents

- [What it is](#what-it-is)
- [Signing in and who can do what](#signing-in-and-who-can-do-what)
- [Creating a workspace](#creating-a-workspace)
- [First run — the welcome checklist](#first-run--the-welcome-checklist)
- [Finding sensitive data — detection & classification](#finding-sensitive-data--detection--classification)
- [Where data can leave — the channels it watches](#where-data-can-leave--the-channels-it-watches)
- [AI usage — prompts, uploads, and assistants](#ai-usage--prompts-uploads-and-assistants)
- [Policies — deciding what happens](#policies--deciding-what-happens)
- [Incidents — what an analyst actually works](#incidents--what-an-analyst-actually-works)
- [Fleet visibility — what's on a device](#fleet-visibility--whats-on-a-device)
- [Compliance & audit](#compliance--audit)
- [Integrations](#integrations)
- [Platform, licensing & deployment](#platform-licensing--deployment)
- [Mass deployment](#mass-deployment)
- [What isn't built yet](#what-isnt-built-yet)

## What it is

Dataspace DLP is an endpoint data-loss-prevention and data-security platform: one agent
installed on a Windows laptop, one control plane (the console you sign into), two ways to
run it — a multi-tenant hosted service, or a customer-hosted "private edition" installed
entirely inside your own network, including with no internet access at all.

The distinguishing design choice: **detection, classification, and the policy decision all
happen on the endpoint itself**, against a policy bundle cached locally, not by sending file
contents to a server to be inspected. The control plane's job is to hand out policy and
collect what happened — it is never in the path of deciding whether a copy is allowed. That
means the agent keeps working (and keeps enforcing whatever rules it already has) if it
temporarily loses contact with the server, and it means file contents never have to leave
your network for the product to make a decision about them.

## Signing in and who can do what

### Ways to sign in

The card is the work email and **Continue**. Every other door is drawn only when this
deployment can complete it, most of them under **More options**. The full list, including
what support checks when a code never arrives, is
[docs/help/signing-in-and-workspaces.md](help/signing-in-and-workspaces.md). As of release
2026.12.1 the doors are:

- **Work email and a 6-digit code.** The usual way in. Good for ten minutes, single-use.
  It signs in an account that already exists; it does not create one. Off until the
  server has an SMTP relay.
- **The workspace's own single sign-on.** Your own Google Workspace, Microsoft Entra ID,
  Okta, or a SAML provider, configured per workspace under Settings → Sign-in. The branded
  button appears after the work email matches a workspace that has that provider. Roles
  always come from this product's own records — an unrecognised person is refused unless
  the workspace has turned on auto-provisioning.
- **Continue with Google.** A deployment-wide button, separate from a workspace's own
  provider. It is absent until the operator sets a Google client id and secret, and a
  workspace still has to allow it. It never creates an account.
- **Email and password.** **More options**, and only on a private single-workspace
  install. The hosted service does not offer it.
- **Passkey** and **owner recovery.** **More options**, when that deployment has them.
  Recovery is how an owner gets in while the identity provider is down.
- **Service accounts.** For scripts, not for a person at this card — a bearer token an
  admin mints, shown once, that can be rotated or disabled. Every token has a mandatory
  expiry (up to ~400 days) and records when it was last used.

### Your own account

- **Active sessions.** Settings shows every place your own account is currently signed in —
  device/browser, IP, when it was last active — with an "End session" button on each one
  except the one you're using right now. If you spot a sign-in you don't recognise, you can
  kill just that one without signing yourself out everywhere.
- **My activity.** A plain-language history of your own recent actions in the product —
  "Blocked," not `block`; "Encrypted before it left," not `encrypt`. Reached from the
  sidebar's identity block, not the main navigation, because it's about you, not the fleet.
  This is not yet a channel for the *end user whose USB copy got blocked* to see their own
  history — that person typically has no console account at all; this is self-service for
  whoever is already signed in as an admin, analyst, or auditor.

### The three roles

- **Admin** — configures everything: SSO, policies, device groups, retention, users.
- **Analyst / investigator** — triages incidents, assigns them, queries a live device,
  decides pending approval requests. Cannot necessarily see the evidence behind a match
  unless separately granted that.
- **Auditor** — read-only across almost everything, including things an analyst can *act*
  on but an auditor can only *read* (an incident's own notes, decided approval requests,
  policy version history). The product draws this line deliberately: an auditor's whole job
  is reading what already happened, not acting on a live device.

The **owner** is an admin who can also change the plan and manage roles.

#### Custom roles (fine-grained permissions)

An owner can define **named roles** that *add* specific permissions to a person's built-in
role, through `/api/v1/rbac/roles` and `/api/v1/rbac/users/{id}/roles` (the catalogue is at
`/api/v1/rbac/permissions`). A custom role never removes access. The usual use is
separation of duties: give an analyst a role holding only `patch.approve` and a colleague a
role holding only `patch.deploy`, and neither can do the other's job. You can grant only
permissions you hold yourself, role names can't be `owner`, `admin`, `analyst` or `auditor`,
a removed assignment or deleted role takes effect on the person's next request, and every
change is audited. Identity-provider groups can carry a built-in role or a custom role too
(SCIM Groups; see `docs/features/10-identity-access-administration.md`). This is
UNVERIFIED: it was written without a Go toolchain and has not been built or tested.

## Creating a workspace

On a server started with sign-up enabled, **Create a workspace** under the sign-in card
asks for two things: your name and a work email. Personal mailboxes are refused. The
organisation name is taken from the email's domain, the first workspace keeps its data in
India, and the plan starts as a 15-day Team trial. You rename the workspace, change the
plan under Billing, or create another workspace in a different region after the code has
signed you in. The step-by-step, and the support checks for a code that never arrives, are
in [docs/help/signing-in-and-workspaces.md](help/signing-in-and-workspaces.md).

## First run — the welcome checklist

The first time an owner or admin signs in to a tenant that has nothing in it yet, the
dashboard hands over to **Get started** (`/welcome`) once. It is a four-step checklist, and
every tick on it is read from what the tenant has actually done rather than from a box
somebody clicked — so it is honest when you come back to it, and it can never say "done"
about something that was undone.

1. **Install the agent on your own laptop.** Mint an enrollment token (label, maximum
   uses, lifetime), copy it, and run the install command shown for Windows, macOS or
   Linux. The page checks every five seconds and ticks the step when the first device
   heartbeats.
2. **Publish a starter bundle in monitor mode.** Three starter policies for an Indian
   deployment — Aadhaar or PAN uploaded to the web, labelled files to removable media,
   Indian identifiers in AI prompts — all warn or log, none blocks. Create the ones you
   want, then publish bundle v1. They appear on the Policies page like any other rule.
3. **Watch the first signals.** The event count updates live, with links to Events and
   Incidents and to the two things that come next: enrolling the rest of the fleet and,
   when ready, turning on enforcement ring by ring.
4. **Invite your team.** Accounts come from your identity provider; the step links to
   sign-in settings and ticks once a second console user exists.

Two more facts sit under the steps without being steps: whether any device is in enforce
mode (monitor is the default and the right place to stay until you have read what a
policy would have stopped) and whether a SIEM or ticketing destination is configured.

The sidebar never goes away, so nothing on this page is the only way to do anything.
**Skip for now** records that *you* said not now — the next administrator who signs in
still sees the checklist until the tenant has finished it — and goes to the dashboard. The
checklist stays in the sidebar under Organization for whoever wants it back.

## Finding sensitive data — detection & classification

This is the foundation everything else sits on: what does a piece of content *contain*, and
how sensitive is it.

- **Pattern detectors with real validation.** Not just "looks like a number" — Aadhaar
  numbers, PAN, GSTIN, IFSC codes, UPI handles, and payment cards are checked against their
  actual checksum algorithms (Verhoeff, Luhn), plus AWS access keys, JWTs, and private keys.
  Every match is masked before it's stored as evidence (e.g. only the last few digits kept),
  so an analyst can correlate an alert with a record they already hold without the raw
  identifier sitting in the product's own database.
- **Confidence scoring, not a bare yes/no.** A match's confidence depends on how strong its
  validator is, whether surrounding words support it ("aadhaar: 1234...") or actively argue
  against it ("test", "sample", "0000"), and whether several weak signals corroborate each
  other. This is what keeps a precision number meaningful rather than flooding an analyst's
  queue with guesses.
- **A measured accuracy number, not a marketing one.** The detector set is checked against a
  26-document labelled test set on every single code change — currently 98.2% precision,
  100% recall — so a regression shows up in the build log, not three months later in
  someone's SOC.
- **Exact data matching (your own records).** Upload a CSV of your own customer names,
  account numbers, or policy numbers and the product indexes them (salted, never stored raw)
  so it can recognise "is this one of ours," not just "does this look like an identifier" —
  the only way to catch fields no generic pattern could ever describe.
- **Macro-document detection and disarming.** Recognises an Office file (.docm/.xlsm/.pptm)
  carrying an embedded VBA macro, and a policy can go further than just blocking it: it can
  strip the macro out and let a disarmed copy through the browser upload channel instead of
  stopping the file outright.
- **Signed content updates without a product release.** New payment providers, new document
  terms, new token shapes arrive as a signed "content pack" your vendor issues, verified
  independently by the server and by every single agent against a key baked into the agent
  binary — so a compromised control plane can withhold an update but cannot forge one. The
  Devices page has a Detection column showing exactly which devices are running the current
  content and which ones *rejected* a pack (a real signal something is wrong, not just a
  laptop that's been off).
- **User-applied labels (first slice).** An operator can mark a specific file Public,
  Internal, Confidential, or Restricted directly via a command-line tool, for the case
  detection genuinely cannot reach on its own — a document that's sensitive purely by
  context, with no regulated identifier in it at all. That label is honoured everywhere a
  label is decided (live policy, at-rest scanning, the preview scan tool) and the console
  marks it "via label floor" wherever it's shown, so an analyst always knows whether a
  Restricted file is a detector's finding or a human's own call. There's no button in the
  console for this yet — it's a command a terminal-comfortable operator runs today, not
  something an analyst clicks.

## Where data can leave — the channels it watches

- **File activity** — create, modify, rename, delete on watched directories.
- **USB / removable media** — identified by the device's hardware serial, not the volume
  label (which a user can simply reformat to dodge an allow-list).
- **Clipboard and print jobs.**
- **Browser uploads and pastes, and AI-assistant prompts** — via a browser extension
  (see the AI section below).
- **Disk-at-rest scanning.** A scheduled scan of what's already sitting on a laptop's disk,
  not just what moves. It's checkpointed and resumable — an interrupted scan picks up where
  it left off rather than restarting — and idle-aware, so it backs off while someone is
  visibly using the machine instead of competing with them for disk I/O.
- **Read vs. write rules on the same channel.** A policy can now say "allow *reading* from
  this USB drive, but block *writing* to it," instead of only an all-or-nothing rule per
  channel — useful for letting a contractor keep using their own reference files without
  letting them copy anything off.

Explicitly **not** covered today, by deliberate scope decision rather than oversight:
network/inline proxy DLP, an email gateway, cloud/SaaS API scanning (Drive, SharePoint,
Salesforce, Slack), database/object-storage scanning, mobile devices, print watermarking,
and tying a detected secret (an AWS key found in content) into an actual rotation workflow.

## AI usage — prompts, uploads, and assistants

The fastest-moving area of the product, because AI tools are becoming the primary way
sensitive data leaves a company, invisibly to a product built only around files and USB
drives.

- **Browser-based AI assistant interception.** Typed prompts and pasted text into ChatGPT,
  Claude, and other browser-tab AI assistants are intercepted at the moment of submission —
  the last point the text is still recallable, before it actually reaches the vendor. The
  list of recognised AI sites ships with the browser extension itself (so it works from the
  first install) and is kept current by the agent on every browser start, so a bank rolling
  out its own internal AI tool is covered on the next restart, not after a browser-store
  review cycle.
- **Redact-and-allow, not just block.** A policy can pair its verdict with "mask the
  sensitive part and let the rest through" instead of stopping the whole prompt — so a
  prompt asking about a customer's account gets the account number masked but the question
  itself still goes through. Today this works on the browser channel only (prompts and
  pastes), because answering with different content than was typed needs a synchronous
  connection back to whoever's waiting for the answer.
- **Desktop AI clients (partial).** A standalone app like the ChatGPT or Claude desktop
  client — not running inside a browser — is partially covered: if you copy something to
  the clipboard while one of those apps has keyboard focus, it's recorded as an AI-related
  event rather than disappearing into the generic clipboard channel. This is detective, not
  preventive — the copy has already happened by the time it's noticed, so a block verdict on
  this signal is recorded, not enforced — and it deliberately does not try to detect
  Copilot-inside-Word/Excel/Outlook, since those apps are in the foreground for ordinary
  office work constantly and would flood the signal with false positives.

**Not yet built:** a network proxy to catch scripts or tools calling an AI vendor's API
directly (bypassing the browser entirely — the single biggest remaining gap in this area),
inspecting what an AI assistant sends *back* to you (today only what you send it is
governed), local/self-hosted model runtimes (Ollama, LM Studio), autonomous browser-driving
AI agents, MCP/plugin traffic, and a policy model for an AI acting as its own actor rather
than a human typing.

## Policies — deciding what happens

A policy is a rule: match some condition (a channel, a data type, a destination, an
operation) and apply an action.

- **Signed, versioned, centrally distributed policy.** An admin publishes a policy and
  every connected device has it within seconds, verified against a cryptographic signature
  so trust doesn't depend on the network transport. Devices reject anything older than what
  they already hold, so a rollback attack can't quietly reintroduce a weaker rule.
- **Full version history.** Every edit is kept, not overwritten — click a policy's version
  number to see exactly what an earlier version said, open to any role (reading history
  isn't an admin-only act, changing it is).
- **Simulate before you publish.** Replay a candidate policy against events you've already
  collected — "would this rule have fired on last month's traffic" — before it goes live,
  instead of finding out from an incident it caused.
- **The verdicts you can set:**
  - `allow`, `log`, `warn` (tell the user, don't stop anything)
  - `justify` — refuse for now and ask the user for a business reason; if they give one, the
    operation proceeds and the reason is recorded. Commercially the most valuable verdict in
    the whole model: it gets you an audit trail without a help-desk ticket for every rule.
  - `block`, `quarantine`
  - `approve` — hold the operation and ask a human approver in the console to decide, for
    the browser-upload and AI-prompt channels specifically (the only two with a synchronous
    caller that can wait for an answer). The console's Approvals page shows a pending queue
    to decide and a "recently decided" history of who decided what, and why.
  - `encrypt` — recognised and validated, but not yet functional (see below).
  - Two composable modifiers that ride alongside any of the above rather than replacing it:
    **redact-and-allow** (mask the matched text, browser channel only) and **sanitize the
    attachment** (strip an embedded macro from an uploaded Office file and let the disarmed
    copy through, browser-upload channel only).
- **Scope a rule to a group of devices**, so "publish this policy to the branch laptops
  only" is a real, one-click option rather than everyone-or-nobody.
- **Working-hours-aware risk scoring.** Set your tenant's actual business hours and an event
  outside them scores as riskier automatically — configurable per tenant, not hard-coded.
- **Privileged-user risk weighting.** Name specific accounts you consider higher-risk (an IT
  admin, someone under notice) and their activity is scored higher automatically.

**Not yet built:** actual file encryption/rights-management behind the `encrypt` verdict —
so today it's a named option that does nothing yet, not a working feature.

## Incidents — what an analyst actually works

- **Deduplicated incidents with an explainable risk score.** Every point in a risk score
  traces back to a named, visible reason — what label the content carried, where it was
  headed, whether it was outside business hours, whether a privileged account did it, how
  severe the matched verdict was — never a black-box number nobody can explain to an
  auditor.
- **Case management.** Assign an incident to someone (which also marks it as being
  investigated, so it stops reading as unclaimed), an SLA timer that starts the moment it
  opens (four hours for high severity, a day for medium, five days for low), automatic
  escalation with an email to the assignee if nobody's acted by the deadline, and a
  resolved-then-reopened incident gets a fresh clock rather than inheriting one that already
  ran out.
- **Filtered, fast event search.** Filter the full event stream by channel, verdict, and
  more, built to stay fast as the list grows rather than slowing down the further back you
  page.
- **Data-flow visualisation.** A rolled-up view answering "where does our sensitive data
  actually go" — by label, channel, and destination, over a time window — as a different
  read of the same events rather than a separate collection process, and it distinguishes
  what was actually *stopped* from what merely matched a verdict while enforcement itself
  was off.
- **A tamper-evident audit log.** Every administrative action, every policy change, every
  credential operation is hash-chained, so the chain can be independently verified rather
  than merely trusted — both as a one-click check on the Audit page and as a standing
  compliance probe.
- **Early automatic ticketing (a first slice of "SOAR").** You can configure a destination
  to automatically file a ticket the moment an incident breaches its SLA, or the moment its
  risk score crosses a threshold you set — no analyst click required. This is two fixed
  triggers for one fixed action, not yet a general rules engine (no auto-quarantine, no
  notifying anyone beyond the assignee, no composing your own trigger+action pairs).

**Not yet built:** user/entity behaviour analytics (UEBA) — baselining what's normal for a
person or role and flagging deviation from it, rather than only content that trips a rule.

## Fleet visibility — what's on a device

- **Scheduled software inventory.** Every device reports what's installed and its version on
  a schedule, searchable in the console — the "what does this laptop actually have on it"
  question that a Fleet/osquery-class product answers as its most-used feature.
- **File-integrity monitoring.** Tripwire a specific set of security-critical files or
  paths; the agent reports exactly once when one actually changes or is deleted (not once
  per polling interval), and a path that's deleted and then replaced with different content
  is still caught rather than silently re-baselined.
- **Live ad-hoc device query.** Ask one specific device a specific question right now from
  its own page in the console (a Query button next to the other device actions) — today
  limited to a fixed, safe set of questions (device info: hostname, OS, agent version, mode,
  uptime), not arbitrary commands, by deliberate design: a device answering an operator's
  query is exactly the kind of capability you don't want abusable by a spoofed control
  plane.

**Not yet built:** YARA/IoC-based continuous malware scanning, and discovering devices on
the network that have never enrolled at all.

## Compliance & audit

- **Control-framework mapping with live evidence, across eight frameworks.** ISO 27001, RBI,
  India's DPDP, PCI-DSS, GDPR, CCPA, and LGPD. Every control is backed by a live probe
  against your actual running deployment — not a checkbox you tick yourself — and a control
  a probe genuinely cannot evidence (whether you've filed a required data-subject erasure
  request, for instance) is left explicitly unmapped rather than stretched to look covered.
- **Backup verification that actually opens the data.** A standard restore test proves the
  rows came back; this product's own `-verify` check additionally proves every encrypted
  value in the restored database is genuinely *openable* with your key — a real, uncommon
  guarantee most products settle for "the service started" instead of.
- **Per-tenant retention with audited deletion**, including who last changed the retention
  window and when.
- **Data-subject requests: find, export, and now erase.** Search everything the product
  holds about a named person by email — across events, incidents, notes, approval requests,
  and the audit log — export it, or permanently erase the identifying link (not the
  underlying investigation record itself) with a "type the name to confirm" safeguard before
  the button is even clickable, the only action in the console that asks for that. While a
  legal hold is on, an erasure request erases nothing: the person's data is kept, the
  request is recorded with what was kept, and a new request after the hold is released
  erases it.
- **Draft breach notifications.** One click on a severe incident assembles a starting-point
  report from data the product already holds — the incident record, the events behind it,
  its audit timeline — while leaving every fact it genuinely cannot know (which regulation
  applies, the deadline, how many people were affected) as an explicit `[TO COMPLETE]`
  field rather than guessing.
- **A point-in-time compliance archive.** A daily snapshot answering "how compliant were we
  on a specific past date" even after the underlying evidence has since aged out of
  retention — click any archived day to see that day's full control-by-control breakdown,
  frozen exactly as it was, not recalculated with today's data.
- **Export evidence as PDF or CSV**, ready to attach to an email or hand to an auditor
  directly from the Compliance page.

**Partial:** a published, genuine vulnerability-disclosure process with a private reporting
channel and stated response times exists — an independent third-party security audit does
not yet. **Not yet built:** an AI-specific governance framework (which data went to which AI
vendor, under what contract terms).

## Integrations

- **SIEM forwarding.** CEF or syslog, or signed webhooks, with protection against a
  destination URL being used to probe your own internal network (SSRF).
- **Ticketing (partial).** Not a native Jira or ServiceNow client — instead, a generic
  signed outbound webhook, the one shape every ticketing system already exposes one way or
  another (a native webhook trigger, or middleware like Zapier/Tines/n8n in front of it). An
  analyst can file a ticket from an incident's own page with one click, or set a destination
  to auto-file on SLA breach or a risk-score threshold as described above. It sends the
  incident's severity, status, score, channel, and a summary — never the underlying match
  evidence.

**Not yet built:** a feed of HR/IAM context (leavers, role changes from Okta/Entra/Workday)
as a risk-scoring input, and reading/writing labels a customer already has in Microsoft
Purview or Google Workspace rather than only this product's own taxonomy.

## Platform, licensing & deployment

- **Two deployment models, one image.** The exact same containers run the multi-tenant
  hosted service and a fully customer-hosted "private edition," including a genuinely
  complete air-gapped install path with no network dependency at all — pinned image
  digests, secrets delivered as files rather than environment variables, migrations run as
  their own step before the server ever starts.
- **Tenant isolation enforced at the database, not just in application code.** Every
  tenant-scoped table has row-level security forced on, and a structural test fails the
  build if a new table is ever added without it.
- **Encryption at rest, with your own key or a local one.** Every tenant's certificate
  authority, signing keys, and dataset salts are sealed with a key-encryption key you hold —
  either a local key you generate, or your own HashiCorp Vault (more backends planned, not
  yet built). The control plane refuses to start under a mismatched key rather than
  silently half-reading your data, and key rotation re-seals everything in place without
  forcing devices to re-enrol or bundles to be re-signed.
- **Reproducible, signed releases.** The same commit produces byte-identical binaries on any
  machine, checked on every change, with a signed build-provenance attestation on tagged
  releases — so you (or an auditor) can rebuild what was shipped and compare, rather than
  take it on trust.
- **Horizontally scaled, no special replica.** Every server replica runs the identical
  binary; there's no leader election and no coordinator, proven with tests that deliberately
  race replicas against each other rather than merely assume it works.
- **Licensing is a commercial control, not a security one** — it's honest about that in its
  own design. A lapsed or exhausted licence never stops the product protecting data that's
  already flowing; all it refuses is *enrolling new devices* past your term or seat count.
  Only the customer-hosted private edition is licensed at all — the hosted service handles
  entitlement through billing instead.
- **Prometheus metrics**, with a hard rule that no customer-identifying value (tenant, device
  ID, email) is ever allowed into a metric label, checked in code rather than left to
  convention.

**Partial:** disaster recovery has a written, drilled runbook and a real restore-and-verify
test that has actually been exercised once — but it has no stated recovery-time or
recovery-point target yet, because the drill ran on a small test database, not
production-scale data. **Not yet built:** AWS KMS / Azure Key Vault / PKCS#11 as alternative
key-manager backends, and Helm charts (Docker Compose is the supported path today).

## Mass deployment

Putting the agent on hundreds or thousands of machines uses the tools IT already runs, and
every route ends in the same command, so the settings have the same names everywhere: an
enrolment code (`TOKEN`), optionally a control plane address, a proxy and the browser
extension's update URL. Step-by-step guides, each with prerequisites, the silent install
command, detection rules, upgrades, uninstall under tamper protection, proxies, the browser
extension, checking the result in the console and where the logs are:

- **Windows with Microsoft Intune** — the MSI as a Win32 app: [docs/deploy/intune.md](deploy/intune.md)
- **Windows with Group Policy or Configuration Manager** — a startup script, Software
  Installation with a transform, an SCCM application, or a push from an admin workstation:
  [docs/deploy/gpo-sccm.md](deploy/gpo-sccm.md)
- **Linux** — deb and rpm packages enrolled from `/etc/dssone/agent.env`, with an Ansible
  example: [docs/deploy/linux.md](deploy/linux.md)
- **macOS with Jamf Pro**: [docs/deploy/jamf.md](deploy/jamf.md)
- **The browser extension** on every platform: [docs/deploy/browser-extension.md](deploy/browser-extension.md)

The index, with the paths, services and log locations on each platform and how agents
update themselves ring by ring once enrolled, is [docs/deploy/README.md](deploy/README.md).

**Partial:** none of these routes has been run against a real fleet yet. The Linux packages
are installed, started under systemd, upgraded and removed nightly in Ubuntu, Debian and
Rocky containers, and the MSI is built and its tables checked (its install test on a
Windows VM is written and has not had its first run), but enrolment from a package against a
real control plane has not been run. The binaries are
unsigned until the EV code-signing certificate and the Apple Developer ID arrive, so expect
SmartScreen and Gatekeeper warnings and allow-list by hash meanwhile. Agent self-update does
not yet work on the Linux packages; upgrade those with the package.

## What isn't built yet

Kept short on purpose — the sections above already say, feature by feature, what's real
today. In summary, the largest genuinely absent capabilities are:

| Area | What's missing |
| --- | --- |
| Network DLP | No inline/proxy inspection of general network traffic (deliberately out of scope as a separate product) |
| Email gateway | No mail-transport-level inspection (endpoint client only) |
| Cloud/SaaS scanning | No Drive, SharePoint, Salesforce, Slack, or Confluence API connectors |
| AI egress proxy | Can't catch a script or tool calling an AI vendor's API directly, bypassing the browser |
| File encryption / IRM | The `encrypt` verdict is recognised but does nothing yet |
| UEBA | No behavioural-anomaly detection layered on top of content-based rules |
| MDM/UEM | Deliberately not building one — the plan is integrating with your existing Jamf/Intune/Workspace ONE |
| Vulnerability management | Not started as its own pillar; recommended first slice is read-only CVE matching against the software inventory that already exists |
| Custom roles | Only the three fixed roles (admin/analyst/auditor) exist, not composable permissions |
| Independent security audit | The disclosure *process* exists; no third-party pentest has happened yet |

For the full, itemized engineering-level status of every capability — including what's
partially built and exactly what's missing from it — see
[docs/FEATURES.md](FEATURES.md).
