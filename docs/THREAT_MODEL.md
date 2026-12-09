# DSS One platform threat model (PRD 52)

Status: first issue, 2026-12-09. Owner: engineering. Review it whenever a new
component, integration or trust boundary is added (see "When to review").

This model covers the shipped code on `docs/dss-patcher`. Each mitigation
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
| Bypass by a process the sensor does not see | Linux gates opens and execs on every real mount; coverage page reports hook health (`server/coverage/gaps.go`) | Windows minifilter and macOS ES shim are not built or signed; those platforms monitor only |
| Sensor deadlock (the agent waits on itself) | Own PID never gated; hashing reads through the event descriptor (no re-entry) | Large executables (>256 MB) matched by path and name only |
| Extension tampering | Extension is a managed install; agent cross-checks it | A user with admin rights can remove it; reported as a coverage gap |

### Update channel (agent self-update, patch distribution, intel)

| Threat | Mitigation | Residual |
|---|---|---|
| **Forged updates** | Patch tickets signed with patch keys pinned at enrolment; payload SHA-256 in the ticket; install only from the staged two-phase flow; Authenticode checked at intake and on the agent for EXE/MSIX; manifest fuzzed in CI (`FuzzParse`, `FuzzVerify`, `FuzzExtractSafe`) | MSI, MSU, deb, rpm, apk, pacman and pkg rely on the ticket hash, not on vendor signatures at install |
| Downgrade / replay | Tickets name package, version and device; verification proves installed version from inventory | — |
| **Poisoned vulnerability feeds** | Intel snapshots are Ed25519-signed with a domain-separated prefix (`patch/intel/intel.go`); KEV import is size- and shape-checked, CVE ids normalised, failure keeps the previous catalogue (`server/patch/kev.go`) | KEV import is not signed: an admin uploading a doctored file changes prioritisation. Gap: verify the CISA feed's signature or fetch over pinned TLS |
| Repository updates scan used to install | `repo_update` items are information only; nothing installs from a host's live repository | — |

### Control plane (API, ingest, patch, itops, storage)

| Threat | Mitigation | Residual |
|---|---|---|
| **Tenant data leakage** | Postgres FORCE row-level security on every tenant table, asserted by `store/isolation_test.go` (tenant-scoped list plus partner and organisation tables); cross-tenant reads only via the system role after an explicit check (partners, organisations, workspace switching) | A missing table in the isolation list is a test gap: new tables must be added there |
| Partner over-reach | Partner users re-checked on every request (link and staff scope); `partnerRefused` blocks acts that persist access; all partner acts audited in the customer's trail | — |
| Vendor support abuse | Customer-approved, time-boxed grants (0127); actions audited in the customer trail | — |
| Injection | Parameterised SQL throughout (pgx); CSV exports formula-safe; logos served with nosniff and sandbox CSP | — |
| **Evidence store theft** | Retrieved files and secrets sealed with the deployment KEK (`pki.Sealer`); evidence access needs `may_view_evidence` and is audited | Event match evidence is **redacted, not encrypted** (`protocol.Event.Evidence` comment). A database dump exposes masked values and metadata |
| Repudiation | Per-tenant audit hash chain (`store/audit.go`, `prev_hash`/`row_hash`), verifiable | — |
| DoS | Per-tenant ingest throttle, batch caps, dead-letter store capped at 10 k per tenant | No global WAF in the code; deploy behind one |

### Integrations (IdP, SCIM, cloud and directory connectors, SIEM, ticketing, webhooks)

| Threat | Mitigation | Residual |
|---|---|---|
| Stolen connector secrets | Sealed at rest; read-only scopes documented (`docs/deploy/unmanaged-discovery.md`) | — |
| LDAP credential sniffing | `ldap://` requires StartTLS; custom CA supported (`discovery/cloud/ldap.go`) | — |
| Webhook SSRF / spoofing | Outbound targets validated; signed deliveries | — |
| Malicious directory data | Synced groups stored separately and unioned; names length-limited | — |

### Console (browser)

| Threat | Mitigation | Residual |
|---|---|---|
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
| Poisoned vulnerability feeds | Signed intel; checked KEV import | Partly: KEV is unsigned |
| Evidence store theft | KEK sealing for files; redaction for match evidence | Partly: evidence redacted, not encrypted |

## Secure development lifecycle

| Practice | Where | Status |
|---|---|---|
| Design review | ADRs in `docs/adr/` for each trust change | In place |
| Code review | Pull requests | In place |
| SAST | `go vet` in CI | Partial: add gosec or Semgrep |
| DAST | — | Gap: add an authenticated ZAP run against staging |
| Dependency scanning | `.github/workflows/vulnerabilities.yml` (govulncheck, npm audit) | In place |
| Fuzzing of file parsers | CI fuzzes the manifest, safe extraction, signature verify and event intake | Partial: add extractors (Office, PDF, archives) |
| Race detection | `go test -race` for store, ingest, collectors, verdict | In place |
| Penetration test | — | Gap: external test before each major release |
| Disclosure | `SECURITY.md` (private GitHub advisories) | In place; no public bug bounty yet |

## When to review

Review this document, and add rows, when any of these change: a new agent
command or capability; a new signed document type; a new table (add it to the
isolation test too); a new integration or connector; a new role, partner or
support path; a new file parser; anything that moves data off the endpoint.
