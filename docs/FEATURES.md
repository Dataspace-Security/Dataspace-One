# Features: the catalogue

The index of every capability, by area. Each area has its own file in
[`docs/features/`](features/): what is shipped and where it lives, what is partial and
exactly what is missing. This file is the table of contents and the counts. For what a
person can do with it, read the [user guide](USER_GUIDE.md); for what blocks on which
operating system, the generated [support matrix](SUPPORT_MATRIX.md).

Three products on one agent and one console: **DLP**, **Patcher** and **Vulnerability**,
sold as the DLP, Patch & Vulnerability and Unified editions
([features/25-editions.md](features/25-editions.md)).

Status per item, used the same way in every file under `docs/features/`:

- `[x]` **Shipped.** Real code, tested, on `main`. "Tested" means unit, integration and
  database tests in CI; it does not mean run on a real customer fleet. Each file says what
  has not been run for real.
- `[~]` **Partial.** Part of it works; the file says which part does not.
- `[ ]` **Not started.** No area has an item left here.

## Before you read the counts: enforcement per operating system

Linux enforces USB, network-share, Bluetooth, messaging-app, file-transfer, Remote Desktop
drive and application-launch rules through fanotify. On Windows and macOS the kernel components (the
minifilter and the Endpoint Security extension) build in CI but are **not signed or
loaded**, so those channels are recorded, not stopped; after-the-fact actions (moving a file
to the vault, ending a program about a second after it starts) are what those systems do.
The browser, AI prompts, email, the clipboard, print, git push and a paste into a Remote
Desktop session are enforced in user mode on all three. Signing needs Microsoft (filter
altitude, EV certificate, attestation signing) and Apple (Endpoint Security entitlement,
Developer ID, notarisation): [ENFORCEMENT_SHIMS.md](ENFORCEMENT_SHIMS.md).

## Areas

| # | Area | Shipped | Partial |
| --- | --- | --- | --- |
| 1 | [Detection & classification](features/01-detection-classification.md) | 13 | 2 |
| 2 | [Data channels](features/02-data-channels.md) | 19 | 6 |
| 3 | [AI-native DLP](features/03-ai-native-dlp.md) | 16 | 1 |
| 4 | [Policy & enforcement](features/04-policy-enforcement.md) | 17 | 1 |
| 5 | [Incident response & risk](features/05-incident-response-risk.md) | 18 | 0 |
| 6 | [Fleet visibility & endpoint security](features/06-fleet-visibility.md) | 12 | 1 |
| 7 | [Device management (MDM/UEM)](features/07-device-management-mdm-uem.md) | 4 | 1 |
| 8 | [Vulnerability & patch management](features/08-vulnerability-patch-management.md) | 25 | 1 |
| 9 | [Compliance & governance](features/09-compliance-governance.md) | 13 | 1 |
| 10 | [Identity, access & administration](features/10-identity-access-administration.md) | 12 | 0 |
| 11 | [Platform & deployment](features/11-platform-deployment.md) | 10 | 1 |
| 12 | [Integrations](features/12-integrations.md) | 11 | 2 |
| 13 | [Production readiness & operations](features/13-production-readiness-operations.md) | 15 | 1 |
| 15 | [Cloud and database connectors](features/15-cloud-database-connectors.md) | 6 | 2 |
| 16 | [Approvals and workflows](features/16-approvals-workflows.md) | 8 | 2 |
| 17 | [Reports and insights](features/17-reports-insights.md) | 13 | 1 |
| 18 | [App control and device groups](features/18-app-control-device-groups.md) | 8 | 2 |
| 19 | [Servers and infrastructure patching](features/19-servers-infrastructure-patching.md) | 8 | 2 |
| 20 | [Containers, Kubernetes and cloud-managed updates](features/20-containers-kubernetes-cloud.md) | 9 | 2 |
| 21 | [Insider risk, remediation and self-service](features/21-insider-risk-self-service.md) | 9 | 2 |
| 22 | [Privacy controls](features/22-privacy-controls.md) | 7 | 1 |
| 23 | [Identity: directory sign-in, JIT, organisation, branding](features/23-identity-directory-org.md) | 7 | 1 |
| 24 | [Self-hosting](features/24-self-hosting.md) | 10 | 2 |
| 25 | [Editions](features/25-editions.md) | 3 | 1 |
| | **Total** | **273** | **36** |

Areas 15 to 25 were added in December 2026; the matching items in areas 1 to 13 are marked
"Added December 2026" in their files. The console and account pages (area 14) describe the
product surface rather than counted capabilities:
[account lifecycle](features/14-account-lifecycle.md),
[sign-up](features/14-self-serve-sign-up.md), [plans and billing](features/14-plans-and-billing.md),
[notifications](features/14-notifications.md), [webhooks](features/14-webhooks.md),
[console](features/14-console-ux.md) and [search](features/14-console-search-command-palette.md).
The patch capability checklist is [features/patch-parity.md](features/patch-parity.md).

## What is genuinely left

Not code that is missing so much as steps that need someone outside the codebase:

- **Signing** the Windows minifilter and installers (Microsoft) and the macOS extension and
  binaries (Apple). Until then, the per-OS limits above.
- **Certifications and an independent penetration test.** The disclosure process exists;
  no third-party test has happened.
- **Live-tenant verification** of the connectors (Microsoft 365, Google Drive, Dropbox, Box,
  EDR, vCenter, Proxmox, network devices, cloud providers): each is tested against a fake of
  the vendor's documented API.
- **A 100,000-endpoint load test**, soak and chaos tests. Sizing figures are a model.
- **Real-fleet runs** of the Windows and macOS code paths and of the installers through
  Intune, GPO/SCCM and Jamf.

The largest remaining product gaps are listed on the public
[What is not built](../web/site/docs-src/not-built.md) page.

## Deliberately out of scope

These are product-boundary decisions, not gaps waiting to be filled (reasons in
[ARCHITECTURE.md](ARCHITECTURE.md)):

- Network DLP as a general inline proxy or CASB. The agent's AI proxy is scoped to named AI
  APIs, and cloud files are covered by API connectors after the fact.
- An email gateway (mail-transport inspection). Email is covered at the client: webmail and
  the Outlook add-in.
- Native mobile agents.
- Building an MDM rather than reading one (pillar 7).
- A network vulnerability scanner. Vulnerability assessment runs in the agent against a
  signed catalogue the workspace imports.

## How to use this

Pick one `[~]` item from any area's file and say so; implementation starts against that
line, tested end to end and scoped honestly. Each area file and this index's counts are
updated in the same commit that changes an item's status. The audit that drove the December
2026 work, item by item with commits, is [PRD_GAP_AUDIT.md](PRD_GAP_AUDIT.md).
