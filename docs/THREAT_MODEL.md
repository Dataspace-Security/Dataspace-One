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
| Tampering / information disclosure (PAC) | A hostile or hijacked proxy auto-config file (WPAD spoofing, a compromised PAC server) steers the agent's traffic to an attacker's proxy, or a crafted PAC tries to hang or exploit the agent that runs it | The PAC runs in a pure-Go interpreter for the PAC subset of JavaScript (`agent/client/pac`): no eval, regular expressions, global object or I/O beyond the PAC DNS helpers (2 s per lookup); every run is bounded by a step budget, call depth, string and array limits and a 5 s context, and anything outside the subset is a compile error (fuzzed by `FuzzCompileAndRun`). The file is fetched directly with a 10 s timeout and a 1 MiB cap. WPAD tries only `wpad` and `wpad.<this machine's domain>`, never a walk up the domain tree. https URLs are shown to the script as scheme://host:port/ only. Proxy credentials in the PAC setting are accepted only with an https or file PAC URL and are never sent to the PAC server. A PAC that cannot be fetched or run means DIRECT, then the static proxy. Control-plane traffic stays mutual TLS, so a steered proxy sees ciphertext and cannot impersonate the server | Whoever controls the PAC (or answers for `wpad` on an http PAC URL) decides which proxy the agent uses and, with credentials configured, which host receives them; use an https PAC URL |
| Elevation of privilege | Command makes the root agent run arbitrary code | Commands have no authority of their own: scripts, remote sessions, isolation, retrieval and quarantine each need a capability switch in the signed ops document plus a signed grant; patch installs need a signed ticket, payload hash, approval and entitlement (`agent/patch/command.go`) | — |

### Sensors (fanotify, Windows minifilter, macOS ES, browser extension, print)

| Threat | Mitigation | Residual |
|---|---|---|
| Bypass by a process the sensor does not see | Linux gates opens and execs on every real mount; coverage page reports hook health (`server/coverage/gaps.go`) | The Windows minifilter and macOS Endpoint Security shim are built and tested in CI and packaged for signing, but not yet signed; until a signed build is installed, those platforms monitor only |
| Sensor deadlock (the agent waits on itself) | Own PID never gated; hashing reads through the event descriptor (no re-entry) | Large executables (>256 MB) matched by path and name only |
| Clipboard out of the service's sight (Windows, Linux, macOS) | A session helper (`dssone-session` on Windows, `dssone-agent session` on Linux and macOS) in each person's session asks the agent about every copy over a first-instance pipe; the agent names the person from the client's token and decides; a block is cleared only if no newer copy exists (ADR 0021) | A paste in the gap before the answer gets through (reported); a person can end their own helper, which the service reports as tampering (`session_helper_missing`) and restarts within about a minute on all three systems, copies in between unchecked; on a Wayland desktop with no X display a copy into an AI app is recorded as a clipboard copy |
| Bluetooth, messaging-app and screenshot exfiltration (Linux) | A home-filesystem gate decides each document a Bluetooth sender or messaging app opens, with a prefilter that lets every other process through; screenshots are read with OCR once saved, and Block moves them to the vault. Both run only while a policy names the channel (ADR 0022) | Linux only; text typed or pasted into an app and clipboard-only screenshots are not seen; an unlisted sender is not seen |
| Extension tampering | Extension is a managed install; agent cross-checks it | A user with admin rights can remove it; reported as a coverage gap |

### Update channel (agent self-update, patch distribution, intel)

| Threat | Mitigation | Residual |
|---|---|---|
| **Forged updates** | Patch tickets signed with patch keys pinned at enrolment; payload SHA-256 in the ticket; install only from the staged two-phase flow; Authenticode checked at intake and on the agent for EXE/MSIX; manifest fuzzed in CI (`FuzzParse`, `FuzzVerify`, `FuzzExtractSafe`) | MSI, MSU, deb, rpm, apk, pacman and pkg rely on the ticket hash, not on vendor signatures at install |
| Downgrade / replay | Tickets name package, version and device; verification proves installed version from inventory | — |
| Misstated patch record (PRD 6, Rule 6) | Someone between acquisition and approval claims a package can be rolled back, needs no restart, or fixes other CVEs than it does | Manifest schema 2 puts cves, reboot and the declared recovery inside the Ed25519-signed manifest (`patch/manifest/record.go`); schema 1 bundles still verify and are shown as "not declared", with the recovery the agent can actually perform. Validation refuses a declared uninstall the agent cannot do; a declared non-uninstall recovery blocks rollback deployments on the server and on the agent; operator CVE edits never replace the signed list; the approval audit records the recovery and reboot the approver was shown. Migration 0460 adds the columns to `patch_packages`, which keeps its row-level security | The record is what the acquisition source said (MSRC, the Update Catalog, winget) or the kind's default: a vendor that misstates its own restart or recovery behaviour is not caught. Agents older than schema 2 refuse schema 2 manifests; agent-upgrade bundles are built as schema 1 for that reason |
| Ansible rollout leaks the enrolment code | The code ends up in Ansible output, on a command line, or left on disk | The role (`deploy/ansible`) writes the code only into `/etc/dssone/agent.env` (root, 0600) while the machine is not enrolled, handles it only in `no_log` tasks, passes it to `dssone-agent install` in the environment, and deletes the file once enrolled; `deploy/ansible_test.go` checks all of that | The code sits on the controller in group_vars; it must be vault-encrypted |
| **Poisoned vulnerability feeds** | Intel snapshots are Ed25519-signed with a domain-separated prefix (`patch/intel/intel.go`); the server can fetch the KEV catalogue itself from cisa.gov over verified TLS (`server/patch/kev_fetch.go`); every import records its source, SHA-256 and who did it; a catalogue under half the size of the last is refused unless forced (CISA only adds); bad files keep the previous catalogue | CISA does not sign the file, so an uploaded copy is only as good as where the administrator got it; air-gapped deployments must upload |
| Patch relay or peer serves bad or stolen bytes | Relay assignment comes from the signed ops document; peers and relay verify each other's device certificates against the workspace CA, the peer also the relay's device id; every byte is checked against the signed ticket and a bad relay is skipped; a gateway fetches only approved packages assigned to its site, audited; device-to-device sharing is per site, with the same checks, and peers are never gateways (ADR 0023) | A relay is a machine at the site: anyone who controls it sees the package bytes it caches (vendor patches, internal packages) |
| Repository updates scan used to install | `repo_update` items are information only; nothing installs from a host's live repository unless an administrator brings one in as a native package (next row) | — |
| Native-source installs (PRD 7.5, 7.6, 7.12: apt, dnf, yum, zypper, snap, flatpak, Windows Update, fwupd) | A native package has no payload, so the ticket cannot bind a hash. It binds the source, name and pinned version inside the signed package instead; the server creates the row quarantined (`server/patch/native.go`, intake permission, audited) and it needs the normal approvals and deployment. `manifest.ValidateNative` holds every value to a strict shape on the server and again on the agent from the verified ticket (no leading "-", so nothing reads as an option); a ticket naming a hash, a package with a file, or a malformed pin fails `VerifyTicket` with `ErrHashBinding`. The agent runs the tool with no shell and the version pinned, the Windows Update id reaches PowerShell only through the environment, licence terms are never accepted by the agent, and the result is "installed" only when the version read back from dpkg/rpm, snap, flatpak, fwupd or a fresh WUA search is the pin (Rule 1). fwupd flashes only a dual-image device or one whose vendor recovery the package declares, on AC power with at least 30% charge, and an unreadable power state holds the flash. Strict (older) agents are never sent a native ticket, and devices that do not report the source get the target as not applicable | The bytes come from the device's configured source and are protected by that source's own signatures (apt/dnf repository keys, snap assertions, flatpak OSTree signatures, Microsoft's signed content through WUA, LVFS signatures): whoever controls a device's repository configuration controls what that version name means there. The server never downloads or inspects the payload (vendor-first by design) |
| WUfB and ConfigMgr co-existence (PRD 7.5) | The ring deferrals reach a device only in its signed ops document (`protocol.WUfBPolicy`, 0510) and are range-checked again on the agent; the agent writes only the four documented Windows Update policy values and records what it wrote under its own key, so turning WUfB off removes only values still holding what the agent wrote, never a Group Policy or Intune value; the values in force are reported with who set them. ConfigMgr data is read locally from WMI and only ever narrows what DSS One installs (a KB ConfigMgr deployed, or every OS patch when the tenant defers to it) | A local administrator or a GPO can change the values back; the report shows "other" and the agent re-applies within six hours. A forged ConfigMgr inventory can only make DSS One install less on that device |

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
| Configuration baseline remediation (PRD 7.20) | A rule id names code in the agent's fixed catalogue (`internal/baseline`, `agent/osbaseline`); the server sends ids and a bounded threshold, never a command, and an unknown id runs nothing. A change runs only for an order in the signed ops document, approved by a person holding `baseline.manage` with a reason (audited, 0511), once per order id; it is reported applied only when the rule passes when read again. Inputs reach PowerShell through the environment and programs without a shell; Linux changes are drop-in files the agent owns (sshd is validated with `sshd -t` first and the file removed if refused). Rollback restores the value the device recorded before the change. Results and drift are tenant tables with forced RLS (in the isolation test); drift is insert-only; a device can settle only its own open orders | Report-only rules (disk encryption, Linux firewall) are not changed by design. An approved change acts with the agent's privileges; a wrong approval (for example SSH root login off on a machine managed only as root) is undone by a rollback order, not prevented |
| Incident lifecycle bypass (PRD 51) | One transition table (`store/incident_lifecycle.go`) checked under a row lock for the console, bulk, SIEM inbound and ticket paths; resolving needs a resolution and a closed verdict changes only by reopening; every status change is written by a trigger (0451) to an append-only `incident_status_history` (select and insert only, RLS, in the isolation test) with the signed-in person or named system actor and reason | A direct database writer with the application role could still update `incidents.status`; the trigger records that too, attributed to "system" |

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
