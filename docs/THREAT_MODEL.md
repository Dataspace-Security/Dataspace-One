# DSS One platform threat model (PRD 52)

Status: first issue, 2026-12-09. Owner: engineering. Review it whenever a new
component, integration or trust boundary is added (see "When to review").

This model covers the shipped code on `main`. The server ships
this file and shows it read-only in the console (Settings → Threat model) to
owners, administrators and auditors, so what they read is what the build
contains. Each mitigation
names where it lives so a reviewer can check it; a gap is called a gap.

## System and trust boundaries

```
 Endpoint (untrusted user, trusted agent)        Control plane (multi-tenant)            Outside
 ┌───────────────────────────────┐   mTLS   ┌──────────────────────────────┐        ┌──────────────┐
 │ dssone-agent (root/SYSTEM)    │◀────────▶│ agentapi  (device listener)  │        │ IdP (OIDC,   │
 │  sensors: fanotify, minifilter│          │ api       (console, cookies) │◀──────▶│ SAML, SCIM)  │
 │  shim, browser ext, print     │          │ ingest, patch, itops, ...    │        │ Entra, AWS,  │
 │  spool (encrypted), vault     │          │ Postgres (FORCE RLS)         │        │ Azure, GCP,  │
 │  patch engine                 │          │ object store (sealed blobs)  │        │ LDAP, SIEM,  │
 └───────────────────────────────┘          └──────────────────────────────┘        │ ticketing    │
        ▲ signed bundles, tickets, ops docs            ▲ console (browser)          └──────────────┘
        │ from the tenant signing key                  │ admins, partners, support
```

Boundaries that matter: user ↔ agent on the endpoint; agent ↔ control plane;
tenant ↔ tenant inside the control plane; partner ↔ customer; vendor support ↔
customer; control plane ↔ third-party integrations; operator files (patch
packages, KEV, intel) ↔ control plane.

## STRIDE per component

### Agent (endpoint service)

| Threat | Example | Mitigation in code | Residual |
|---|---|---|---|
| Spoofing | A fake server feeds the agent commands | mTLS with the device certificate; every authority-bearing document is Ed25519-signed under the tenant key pinned at enrolment (`config.Identity.BundleSigningKey`): policy bundles, ops documents (`protocol.SignedOpsSettings`), retrieval, remote-session and quarantine grants (`protocol/quarantine.go`) | Pinning trusts first enrolment (TOFU) |
| Tampering | User edits spool, policy cache or quarantine vault | Spool and quarantine vault are AES-256-GCM under the agent's at-rest key (`agent/quarantine/vault.go`, entry id as AAD); release re-checks SHA-256; tamper protection (`docs/TAMPER_PROTECTION.md`) | A local administrator owns the machine; tamper protection raises cost, not impossibility |
| Repudiation | User denies a blocked copy | Events carry device, user, policy and verdict; audit chain on the server | — |
| Information disclosure | Evidence leaves the device | Only redacted match evidence and counts are sent; file content leaves only by a signed retrieval grant naming one path | Retrieval is a deliberate capability, off by default |
| Denial of service | Malformed file crashes the decision loop | `handle()` recovers panics per observation; decision budget fails open (`verdict.Server` 2 s, 64 in flight); fanotify gate allows on any error (`agent/appcontrol/start_linux.go`) | Fail-open is a deliberate availability choice |
| Elevation of privilege | Command makes the root agent run arbitrary code | Commands have no authority of their own: scripts, remote sessions, isolation, retrieval and quarantine each need a capability switch in the signed ops document plus a signed grant; patch installs need a signed ticket, payload hash, approval and entitlement (`agent/patch/command.go`) | — |

### Sensors (fanotify, Windows minifilter, macOS ES, browser extension, print)

| Threat | Mitigation | Residual |
|---|---|---|
| Bypass by a process the sensor does not see | Linux gates opens and execs on every real mount; coverage page reports hook health (`server/coverage/gaps.go`) | The Windows minifilter and macOS Endpoint Security shim are built and tested in CI and packaged for signing, but not yet signed; until a signed build is installed, those platforms monitor only |
| Sensor deadlock (the agent waits on itself) | Own PID never gated; hashing reads through the event descriptor (no re-entry) | Large executables (>256 MB) matched by path and name only |
| Clipboard out of the service's sight (Windows, Linux, macOS) | A session helper (`dssone-session` on Windows, `dssone-agent session` on Linux and macOS) in each person's session asks the agent about every copy over a first-instance pipe; the agent names the person from the client's token and decides; a block is cleared only if no newer copy exists (ADR 0021) | A paste in the gap before the answer gets through (reported); a person can end their own helper, which the service reports as tampering (`session_helper_missing`) and restarts within about a minute on all three systems, copies in between unchecked; on a Wayland desktop with no X display a copy into an AI app is recorded as a clipboard copy |
| Bluetooth, messaging-app and screenshot exfiltration (Linux) | A home-filesystem gate decides each document a Bluetooth sender or messaging app opens, with a prefilter that lets every other process through; screenshots are read with OCR once saved, and Block moves them to the vault. Both run only while a policy names the channel (ADR 0022) | Linux only; text typed or pasted into an app and clipboard-only screenshots are not seen; an unlisted sender is not seen |
| Extension tampering | Extension is a managed install; agent cross-checks it | A user with admin rights can remove it; reported as a coverage gap |
| Policy context spoofed on the endpoint (PRD 3.2: time, network, location, owner) | The facts are read by the agent itself, never from the user: device-local time from the decision clock (never earlier than the signed bundle's compile time or the last server time, `agent/decision/clock.go`), network from the device's own interfaces against the corporate subnets, DNS suffixes and VPN interface prefixes in the signed bundle (`agent/netctx`, no network probe), the file owner from the OS (`agent/fileowner`). A fact the agent cannot establish is unknown and satisfies no condition; the console offers "not known to be on the corporate network" for rules that must also catch the unknown case. Context leaves never make fail-closed less likely (`FailClosedPossible`) | A local administrator can change the time zone, add an interface named like a VPN prefix, or join a network in a corporate range, and so move between "on" and "off" the corporate network or "inside" and "outside" business hours; prefer subnets over interface names, and write restrictive rules as "not on the corporate network" rather than relying on "off". An agent older than these conditions reads a context node as empty and matches nothing there, so a restricting rule with a context condition does not fire on it (no minimum agent version is enforced yet) |

### Update channel (agent self-update, patch distribution, intel)

| Threat | Mitigation | Residual |
|---|---|---|
| **Forged updates** | Patch tickets signed with patch keys pinned at enrolment; payload SHA-256 in the ticket; install only from the staged two-phase flow; Authenticode checked at intake and on the agent for EXE/MSIX; manifest fuzzed in CI (`FuzzParse`, `FuzzVerify`, `FuzzExtractSafe`) | MSI, MSU, deb, rpm, apk, pacman and pkg rely on the ticket hash, not on vendor signatures at install |
| Downgrade / replay | Tickets name package, version and device; verification proves installed version from inventory | — |
| **Poisoned vulnerability feeds** | Intel snapshots are Ed25519-signed with a domain-separated prefix (`patch/intel/intel.go`); the server can fetch the KEV catalogue itself from cisa.gov over verified TLS (`server/patch/kev_fetch.go`); every import records its source, SHA-256 and who did it; a catalogue under half the size of the last is refused unless forced (CISA only adds); bad files keep the previous catalogue | CISA does not sign the file, so an uploaded copy is only as good as where the administrator got it; air-gapped deployments must upload |
| Patch relay or peer serves bad or stolen bytes | Relay assignment comes from the signed ops document; peers and relay verify each other's device certificates against the workspace CA, the peer also the relay's device id; every byte is checked against the signed ticket and a bad relay is skipped; a gateway fetches only approved packages assigned to its site, audited; device-to-device sharing is per site, with the same checks, and peers are never gateways (ADR 0023) | A relay is a machine at the site: anyone who controls it sees the package bytes it caches (vendor patches, internal packages) |
| Repository updates scan used to install | `repo_update` items are information only; nothing installs from a host's live repository | — |

### Control plane (API, ingest, patch, itops, storage)

| Threat | Mitigation | Residual |
|---|---|---|
| **Tenant data leakage** | Postgres FORCE row-level security on every tenant table, asserted by `store/isolation_test.go` (tenant-scoped list plus partner and organisation tables); cross-tenant reads only via the system role after an explicit check (partners, organisations, workspace switching) | A missing table in the isolation list is a test gap: new tables must be added there |
| Partner over-reach | Partner users re-checked on every request (link and staff scope); `partnerRefused` blocks acts that persist access; all partner acts audited in the customer's trail | — |
| Vendor support abuse | Customer-approved, time-boxed grants (0127); actions audited in the customer trail | — |
| Injection | Parameterised SQL throughout (pgx); CSV exports formula-safe; logos served with nosniff and sandbox CSP | — |
| Encrypted files (encrypt verdict) | Per-workspace key, sealed on the server and on each device; AES-256-GCM chunked format that detects reordering, truncation and tampering; opening only through the running agent (Unix socket, or a first-instance Windows named pipe whose caller is named from its token), recorded with that user; owner recovery with step-up, reason and audit (ADR 0020) | Any enrolled device with root can open the workspace's files; rotation protects new files only |
| **Evidence store theft** | Match evidence is masked on the endpoint and then sealed under the deployment KEK at ingest (`ingest.sealEvidence`, `store.SealedEvidencePrefix`); if sealing fails it is dropped, never stored in the clear; retrieved files and secrets are sealed too; reading evidence needs `may_view_evidence` and is audited | Rows stored before sealing was added stay masked-only until they expire. A dump plus the KEK opens everything; keep the KEK in a KMS |
| Repudiation | Per-tenant audit hash chain (`store/audit.go`, `prev_hash`/`row_hash`), verifiable | — |
| DoS | Per-tenant ingest throttle, batch caps, dead-letter store capped at 10 k per tenant | No global WAF in the code; deploy behind one |
| Forged event envelope (PRD 50: correlation id, severity, source component, OS, provenance) | Every envelope field is optional and treated as the endpoint's claim (`ingest/envelope.go`): correlation id, source component and OS are kept only if identifier-shaped (letters, digits, `. _ : -`, bounded length) and dropped otherwise; a severity that is not one of the four words is replaced by the server's derivation, and the policy's configured severity overrides the agent's; an agent can never claim `admin_entered` provenance (stored as observed); OS falls back to the device record; the database checks the same vocabularies and bounds (0450). Correlation ids are matched exactly under RLS, so an id another tenant's agent used finds nothing | An enrolled agent can still group its own events under one correlation id, or raise its own events' severity, which only affects that device's events |
| Incident lifecycle bypass (PRD 51) | One transition table (`store/incident_lifecycle.go`) checked under a row lock for the console, bulk, SIEM inbound and ticket paths; resolving needs a resolution and a closed verdict changes only by reopening; every status change is written by a trigger (0451) to an append-only `incident_status_history` (select and insert only, RLS, in the isolation test) with the signed-in person or named system actor and reason | A direct database writer with the application role could still update `incidents.status`; the trigger records that too, attributed to "system" |
| Context facts the server sends a device (PRD 3.2: user risk bands, compliance flags, site) | Inside the ops document, signed under the tenant key the agent pinned (`protocol.SignedOpsSettings`), so only the control plane can say a user is high risk or a device non-compliant; only the risk bands of users seen on that device in the last 30 days are sent (at most 64), never the workspace's; a fact the server lacks is left out, not guessed (`store.DeviceContext`) | Anyone who can read the device's ops document (a local administrator) learns the risk band of the people who use that machine. A failure to compute the context leaves it out of the document rather than withholding isolation orders |
| Forged policy context or label source on an event (PRD 3.2, 1.4) | They decide nothing on the server -- the verdict was taken on the device -- and are checked at ingest (`ingest/lifecycle.go`): label source and risk band kept only from their vocabularies, compliance keys only from the known checks, country only as two letters, offset bounded to +/-14 h, strings bounded; the database bounds the stored JSON (0490) | An enrolled agent can make the simulator replay its own events under a different context, or write a label history for its own files that it did not observe |
| Label downgrade without review (PRD 1.4) | Lowering or clearing a label from the console needs a justification (`api/classification.go` labelChangeGate); when the workspace puts `label.downgrade` behind two-person approval the request is sealed and held, and replayed through the same handler as the approver once a different person approves (`p8GateReplay`); every change, the justification and the approval are kept in an append-only `label_history` (insert and select only for the application role, RLS, in the isolation test) | A label floor written by hand on the endpoint (`dssonectl label`, a `.dlplabel` file) is not gated; the next event records the new label and the history shows it came from the device |
| Label inheritance poisoning (PRD 1.4) | Inheritance only raises a label, never lowers it, and is keyed on the content hash the agent computed itself; it is off unless the workspace turns it on (signed bundle) | The tracker is in memory (4096 files) and a restart forgets it; a copy whose bytes differ from the source (a save-as in another format) does not inherit |

### Integrations (IdP, SCIM, cloud and directory connectors, SIEM, ticketing, webhooks)

| Threat | Mitigation | Residual |
|---|---|---|
| Stolen connector secrets | Sealed at rest; read-only scopes documented (`docs/deploy/unmanaged-discovery.md`) | — |
| LDAP credential sniffing | `ldap://` requires StartTLS; custom CA supported (`discovery/cloud/ldap.go`) | — |
| Personalised installer links (`/dl/<code>/...`) | The code binds the device to one workspace, group and site; the route checks the code's form and enrolment checks the token (unrevoked, unexpired, uses left); the one-device flow mints single-use codes; no-store and no-referrer on every response; a Windows stamp keeps the Authenticode signature valid, and signed macOS and .rpm files are not changed (ADR 0024) | A link is as secret as its code: anyone holding it can enrol a device into that workspace until the token is spent or revoked |
| Agent push over SSH (`-agent-push`, Linux and Windows OpenSSH) | Off by default; host key fingerprint confirmed before any credential is sent; credential used once, never stored or logged; single-use one-hour enrolment code on stdin only, revoked on failure; loopback, link-local and metadata addresses refused; step-up and audit (`server/agentpush`) | A control plane able to SSH into the fleet is a high-value target: enable only where needed, with a dedicated install account |
| SIEM or SOAR posting back (`POST /api/v1/siem-inbound/{name}`) | Status changes follow the same transition table as the console and are recorded in the status history as the SIEM's ("SIEM (name)"); "closed" resolves then closes. An API key carrying only `siem:inbound` (hashed, expiring, revocable, rate-limited, under the workspace's IP allow-list; the scope cannot be combined with another) reaches that one path and nothing else, and only for the destination it is named after (`siem-in-<name>`), so one SIEM cannot act or be audited as another; console sessions are refused there; the destination must exist; nothing is written until the whole message is checked; isolation asks the same step-up as the console; each act is checked against the key account's role as the console's own routes are, so isolation and app-control hashes also need the owner's grant of those operations permissions and the isolation switch; alerts are deduplicated on the SIEM's id; inputs are bounded (200 hashes, 200 domains, 4000-character notes); every act is audited with `via=siem_inbound` and the destination (`api/siem_inbound.go`) | Whoever holds the key can open incidents, close them and, if granted, isolate devices: it is as sensitive as the SIEM's own admin credentials |
| Webhook SSRF / spoofing | Outbound targets validated; signed deliveries | — |
| Malicious directory data | Synced groups stored separately and unioned; names length-limited | — |

### Console (browser)

| Threat | Mitigation | Residual |
|---|---|---|
| Guessable recovery codes | Codes come from `crypto/rand` and are 16 symbols (80 bits), stored hashed; failed tries count towards lockout. Per-user codes were clock-seeded `math/rand` until 1d4af050, and on a single-workspace install an email plus one code signs in, so migration 0426 revoked every code that existed; the console tells each affected person and offers a new set (Settings → Sign-in & SSO), and now shows codes once when an authenticator is set up (it had silently discarded them) | Owner (workspace) recovery codes were always `crypto/rand`, 12 symbols, and stay valid |
| **Stolen admin sessions** | HttpOnly, SameSite=Lax, Secure cookies; `Sec-Fetch-Site` check on cookie writes; MFA (TOTP, passkeys); step-up for sensitive acts; sessions re-validated server-side every request; break-glass needs two people | A session stolen from an unlocked browser is usable until it expires or is revoked |
| XSS | React escaping; the one raw-HTML use is the chart component's generated CSS (`components/ui/chart.tsx`), not data | — |
| Clickjacking | Frame-ancestors headers | — |

## Top threats (PRD 52) at a glance

| Threat | Main control | Status |
|---|---|---|
| Forged updates | Signed tickets + pinned keys + payload hash | Mitigated; vendor signatures only for EXE/MSIX |
| Agent privilege escalation | Signed grants + capability switches; no unsigned command runs | Mitigated |
| Tenant data leakage | FORCE RLS + isolation test | Mitigated; keep the table list current |
| Stolen admin sessions | Cookie flags, MFA, step-up, server-side checks | Mitigated, residual risk accepted |
| Poisoned vulnerability feeds | Signed intel; KEV fetched from cisa.gov, provenance recorded, shrink guard | Mitigated as far as CISA allows (the feed is unsigned) |
| Evidence store theft | Masking on the endpoint, KEK sealing at ingest | Mitigated |

## Secure development lifecycle

| Practice | Where | Status |
|---|---|---|
| Design review | ADRs in `docs/adr/` for each trust change | In place |
| Threat model review | The pull request template asks which trust-relevant areas a change touches; the `threat-model` job in `security.yml` warns on a pull request that changes migrations, the protocol, agent commands and sensors, connectors, parsers or access paths without updating this document | In place (warns, does not block) |
| Code review | Pull requests | In place |
| SAST | `go vet`, gosec and Semgrep (`.github/workflows/security.yml`). gosec blocks on every rule at medium severity and high confidence, plus the high-risk rules at medium confidence; each finding was fixed or carries `#nosec <rule> -- reason`. G304 (variable file paths) is excluded with its reason. Semgrep is report-only | Triage fixed clock-seeded recovery codes (1d4af050). Code-quality rules (G104 unchecked errors, G115 integer conversions) are in the report, not the gate |
| DAST | OWASP ZAP baseline against staging when `STAGING_URL` is set (`.zap/baseline.conf` fails on missing security headers and cookie flags) | Unauthenticated baseline only; an authenticated scan is still to do |
| Dependency scanning | `.github/workflows/vulnerabilities.yml` (govulncheck, npm audit) | In place |
| Fuzzing of file parsers | CI fuzzes the manifest, safe extraction, signature verify, event intake, and the content extractors: Office, OpenDocument and nested ZIP members, PDF text, fonts and CMaps, PDF images and fax wrapping, and the file sniffers (`internal/extract/fuzz_test.go`). A review of integer conversions in parsers bounded PDF image sizes and CMap growth (bf37c474) | In place; the first local runs (about 4.6 M inputs) found nothing |
| Race detection | `go test -race` for store, ingest, collectors, verdict | In place |
| Performance gate (Rule 21) | `TestAgentDecisionBudget`: inspection throughput, p95 latency and retained heap on the decision path, its own CI step | In place |
| Penetration test | — | Gap: external test before each major release |
| Disclosure | `SECURITY.md` (private GitHub advisories) | In place; no public bug bounty yet |

## When to review

Review this document, and add rows, when any of these change: a new agent
command or capability; a new signed document type; a new table (add it to the
isolation test too); a new integration or connector; a new role, partner or
support path; a new file parser; anything that moves data off the endpoint.
