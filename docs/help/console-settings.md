# Console help: Settings

Settings (`/settings`) is a grid of tiles under headings. Every tile is below with what it
does and who sees it. Other sections: [Home and Incidents](console-home-incidents.md),
[Protect](console-protect.md), [Devices](console-devices.md), [Reports](console-reports.md).
"Admins" means owners and admins.

## People & sign-in

| Page | Who | What you can do |
|---|---|---|
| Members (`/members`) | Admins | Invite people, set their role, end their sessions. |
| Roles (`/roles`) | Admins | Built-in roles and custom roles that add permissions, and who holds them. |
| Sign-in & SSO (`/settings/sign-in`) | Admins | The workspace's identity provider (Google, Entra ID, Okta, SAML), allowed domains, two-step codes, and the LDAP / Active Directory card (owner only). See [signing in](signing-in-and-workspaces.md). |
| Organisation (`/settings/organization`) | Everyone but employees | This company's other workspaces, grouped under one name. |
| Partner access (`/settings/partner-access`) | Admins | Let a managed service provider work here, and revoke it. |
| Partner customers (`/partner`) | Partner workspaces | Your customers, and the way into each. |
| Directory (SCIM) (`/scim-groups`) | Admins | Users and groups pushed from your directory, and the role each group carries. |
| Approval policies (`/settings/approval-policies`) | Admins edit; analysts and auditors read | Who approves each kind of request: stages, quorum, SLA, escalation, emergency. |
| Sign-in history (`/settings/sign-ins`) | Owners, admins, auditors see everyone; others their own | Every sign-in and refusal: time, method, result, second factor, address, browser. |
| Organisation structure (`/settings/structure`) | Everyone but employees | Business units, departments and locations, and the devices and people in each. |

## Integrations

| Page | Who | What you can do |
|---|---|---|
| File encryption (`/settings/file-encryption`) | Admins | The workspace key behind the Encrypt verdict, rotation, and an owner's recovery of an encrypted file (step-up and a reason, audited). |
| App control (`/settings/app-control`) | Admins | Rules, learning results, local administrators, privileged and portable launches, enforcement per device, unauthorised software. See [app control](../features/18-app-control-device-groups.md) for what blocks on which system. |
| Device groups (`/settings/device-groups`) | Admins | Static groups, and dynamic groups whose rule picks their devices. |
| Servers (`/settings/servers`) | Admins | Server inventory, clusters, dependencies and rolling patch runs. |
| Ring sizes (`/settings/ring-sizes`) | Admins | What share of the fleet each rollout ring reaches. |
| Refused events (`/settings/dead-letters`) | Admins | Events devices sent that the server refused, kept 30 days, and replaying them once the cause is fixed. |
| SIEM (`/siem`) | DLP with the SIEM feature | Send events to Splunk, Sentinel, Elastic, QRadar, Wazuh, LogScale or syslog, and receive updates back. |
| MDM (`/settings/mdm`) | Admins | Read Intune or Jamf posture. Does not enrol, lock or wipe. |
| Containers and cloud (`/settings/containers`) | Admins | Image findings, SBOMs, signatures, base-image advice, rebuilds, Kubernetes clusters and provider-managed updates. |
| Container images (`/settings/images`) | Admins | Read a registry catalogue or a Kubernetes pod list (names only). |
| Cloud (`/settings/cloud`) | Admins | Read managed database and Kubernetes names. |
| People leaving (`/settings/leavers`) | Admins | Read the email addresses of people who are leaving (used, for example, to flag files whose owner is leaving). Does not write to a directory. |
| Secret names (`/settings/secrets`) | Admins | Read secret names from a secrets manager. Does not read values or rotate them. |
| Indexed repositories (`/settings/indexed`) | Admins | Read the names of repositories a coding assistant indexed. |
| AI host tiers (`/settings/ai-hosts`) | Admins | Label an AI host enterprise or consumer, for policies. |
| MCP processes (`/settings/mcp`) | Admins | Name MCP server processes. |
| Screen a sample (`/settings/screen`) | Admins | Run the detectors on a text sample; the sample is not stored. |
| Vector indexes (`/settings/vectors`) | Admins | Read vector index names. |
| Cloud and database connectors (`/settings/connectors`) | Everyone reads; admins act | Microsoft 365, Google Drive, Dropbox, Box and PostgreSQL, inspected after the fact. See [connectors](../features/15-cloud-database-connectors.md). |
| Cloud locations (`/settings/saas`) | Admins | Read drive and site names. |
| Ticketing (`/ticketing`) | DLP with the ticketing feature | ServiceNow, Jira, Freshservice, Zendesk, or a webhook. |
| Playbooks (`/playbooks`) | Everyone reads | When an incident matches: notify, ticket, assign, tag. |
| Workflows (`/workflows`) | Owners, admins, analysts | Schedules and events, conditions, actions with risk levels R0 to R4, dry runs and run history. See [workflows](../features/16-approvals-workflows.md). |
| Connected tools (`/integrations/tools`) | Everyone reads | Defender, CrowdStrike, SentinelOne, vCenter, Proxmox, Hyper-V, Zabbix, and every integration's health. |
| Notifications (`/notifications`) | Everyone | Email, Slack, Teams and PagerDuty routes. Your own preferences are at `/notifications/settings`; the inbox is the bell. |
| Integration health (`/settings/integrations`) | Owners, admins, auditors | Every integration's last success and failure; OAuth clients and event streams. |

## Break-glass

| Page | Who | What you can do |
|---|---|---|
| Just-in-time access (`/access`) | Everyone (their own); owners, admins and auditors (everyone's) | Ask for more access for 15 to 480 minutes; a second person approves; it ends on its own. |
| Break-glass (`/break-glass`) | Everyone (their own) | Emergency access, time-boxed and audited. See [the runbook](../runbooks/break-glass.md). |

## Security controls

| Page | Who | What you can do |
|---|---|---|
| Security controls (`/settings/security`) | Owners, admins, auditors read | Tamper protection, uninstall codes, rotating agent secrets, the enforcement kill switch, app-control mode and the Windows policy choice. |
| Threat model (`/settings/threat-model`) | Owners, admins, auditors | Each threat to the platform, the mitigation in the code, and what remains. |
| Risk scoring (`/settings/risk-scoring`) | Everyone reads; admins change | Working hours, privileged users, and how long an open incident has. |

## Data & privacy

| Page | Who | What you can do |
|---|---|---|
| Retention & legal hold (`/settings/retention`) | Everyone reads | How long each kind of data is kept, the legal hold that freezes deletion, and data-subject search, export and erasure. |
| Policy context (`/settings/policy-context`) | Admins | Business hours, the corporate network (subnets, DNS suffixes, VPN), sites and patch age that policy conditions compare against. |
| Classification (`/settings/classification`) | Owners, admins, analysts | Label by who or what wrote a file, label inheritance, labels due for review, and each file's label history. |
| Employee notice & privacy (`/settings/employee-notice`) | Admins | What employees are told, pseudonyms and four-eyes reveal, monitoring-scope exclusions, records of processing. See [privacy](../features/22-privacy-controls.md). |

## API & developers, billing

| Page | Who | What you can do |
|---|---|---|
| API & developers (`/developers`) | Admins | API keys, service accounts and webhooks. |
| Billing & plan (`/billing`) | Admins | Plan, editions, invoices and payment method. |
| Usage (`/usage`) | Admins | Devices, events and storage against your limits. |
| Branding and quotas (`/settings/branding`) | Owners, admins, auditors | Your product name, colours and logo; the device, API-call and storage quotas. |

The support-bundle card (owner only) is on the Settings page itself: choose the sections,
give consent, and download a redacted zip for support.
