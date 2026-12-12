import { v2Enabled } from "./v2flag";
import {
  Globe,
  Activity,
  Archive,
  BadgeInfo,
  FileStack,
  FileSearch,
  ClipboardCheck,
  Bell,
  ClipboardList,
  Code2,
  CreditCard,
  Database,
  FileBarChart,
  Lightbulb,
  FileCog,
  FingerprintPattern,
  Gauge,
  SlidersHorizontal,
  GitBranch,
  History,
  Home,
  Inbox,
  KeyRound,
  Laptop,
  Box,
  Cloud,
  UserMinus,
  Library,
  Network,
  Package,
  Radio,
  Rocket,
  ScanText,
  ScreenShare,
  Settings as SettingsIcon,
  Shield,
  ShieldCheck,
  ShieldAlert,
  Siren,
  SquareTerminal,
  Table2,
  Ticket,
  Usb,
  Hourglass,
  Users,
  UsersRound,
  Wrench,
  Workflow,
  type LucideIcon,
  Building2,
  Handshake,
  Layers,
  Lock,
  Ban,
  ListChecks,
} from "lucide-react";
import type { OnboardingState } from "./api";

/**
 * The navigation model, as data: six jobs and Settings.
 *
 *   Home · Incidents · Protect · Devices · Reports · Settings
 *
 * The sidebar lists only the sections. Each section's pages are tabs across
 * the top of the page (components/SectionTabs.tsx), so every page is two
 * clicks from anywhere: the section, then the tab. New features become a tab
 * or a filter inside one of these, never a new sidebar entry.
 *
 * Gating is unchanged in kind from the folding-group sidebar it replaced:
 *  - roles: a page (or a whole section) that names roles is not listed for
 *    anyone else (groupsFor). The routes stay reachable by path; the server
 *    is what refuses.
 *  - entitlement: a page that `requires` a product or feature the tenant does
 *    not hold is shown greyed with "Available on Team" (or "with Patcher")
 *    rather than hidden, so a buyer can see what the next plan adds. Until the
 *    account has loaded it is not shown at all, so nothing flashes in and out.
 *
 * Kept out of the components so the rules are plain functions the tests can
 * call without rendering.
 */

/**
 * A product/feature entitlement gate on a page.
 *
 * `product` is the key the server's account response carries ("dlp" |
 * "patcher"): the page is open only when the tenant holds that product. With
 * `feature`, that product's feature must also be on in the tenant's effective
 * set.
 */
export interface Requires {
  product: string;
  feature?: string;
}

export interface NavItem {
  to: string;
  label: string;
  icon: LucideIcon;
  /** Match the path exactly rather than as a prefix. Only "/" needs it. */
  end?: boolean;
  /** Not open unless the tenant holds the product (and feature). */
  requires?: Requires;
  /** What a greyed item says when `requires` fails: "Available on Team". An
   *  item with a gate and no `locked` text is hidden instead. */
  locked?: string;
  /** Roles that see the page. Omitted means everyone. */
  roles?: readonly string[];
  /** Other paths that belong to this page: an old address that redirects to
   *  it, or a detail route that lives beside it rather than under it. */
  also?: readonly string[];
  /** Tabs inside the page (Data types, Patches). */
  children?: readonly NavItem[];
  /** The browser tab's name for the page, where the tab label is too short
   *  to stand alone ("Requests" is the "Exception requests" page). */
  title?: string;
  /** Settings only: the heading this page sits under on the Settings page. */
  group?: string;
  /** Settings only: one line under the link. */
  hint?: string;
}

export interface NavSection {
  id: SectionId;
  label: string;
  icon: LucideIcon;
  /** Where the sidebar link goes. */
  to: string;
  end?: boolean;
  /** Roles that see the section. Omitted means everyone. */
  roles?: readonly string[];
  items: readonly NavItem[];
}

export type SectionId =
  "home" | "incidents" | "protect" | "devices" | "reports" | "settings";

/** Kept for callers that still say "group": a section is the group now. */
export type NavGroup = NavSection;

const ADMINS = ["owner", "admin"] as const;

export const SECTIONS: readonly NavSection[] = [
  {
    id: "home",
    label: "Home",
    icon: Home,
    to: "/",
    end: true,
    items: [
      {
        to: "/",
        label: "Home",
        icon: Home,
        end: true,
        // The guided first run lives under Home: it is how Home's own
        // checklist is worked through.
        also: ["/welcome"],
      },
    ],
  },
  {
    id: "incidents",
    label: "Incidents",
    icon: ShieldAlert,
    to: "/incidents",
    items: [
      // The tabs read as the sidebar and the palette name the pages
      // (Incidents / Events / Requests). The Requests page keeps the
      // mockup's longer heading and browser-tab name, "Exception requests".
      // All activity first: everything the agents checked, flagged or not,
      // per agent (?device=), and the People & risk view (insider-risk
      // indicators and the timelines they open, PRD 4/5).
      {
        to: "/activity",
        label: "All activity",
        icon: ListChecks,
        also: ["/insider-risk", "/timeline"],
      },
      { to: "/incidents", label: "Incidents", icon: ShieldAlert },
      { to: "/events", label: "Events", icon: Activity },
      ...(v2Enabled()
        ? [
            {
              to: "/approval-inbox",
              label: "Requests",
              title: "Requests",
              icon: Inbox,
              also: [
                "/requests",
                "/approvals",
                "/my-requests",
                "/service-requests",
                "/change-approvals",
                "/patches/approvals",
              ],
            },
          ]
        : [
            {
              to: "/requests",
              label: "Requests",
              title: "Requests",
              icon: Inbox,
            },
            // The approval workflow engine's unified inbox (PRD 17): changes,
            // device requests, automation and people's own requests, with their
            // stage progress. Every role: anyone may ask, and sees their own.
            { to: "/approval-inbox", label: "Approvals", icon: Inbox },
            {
              // PRD 40: what people asked for in the self-service portal.
              to: "/service-requests",
              label: "Self-service",
              title: "Self-service requests",
              icon: Ticket,
              roles: ["owner", "admin", "analyst", "auditor"],
            },
          ]),
    ],
  },
  {
    id: "protect",
    label: "Protect",
    icon: Shield,
    to: "/policies",
    items: [
      {
        to: "/policies",
        label: "Policies",
        icon: FileCog,
        also: ["/bundles", "/policy-templates"],
      },
      // v2: Releases replaces Publish & rollout; its settings moved to
      // Settings > Rollout. With v2 off the old page stays.
      ...(v2Enabled()
        ? []
        : [{ to: "/rollout", label: "Publish & rollout", icon: Rocket }]),
      // v2 release model (flag): every change moving to the fleet.
      ...(v2Enabled()
        ? [{ to: "/releases", label: "Releases", icon: Rocket }]
        : []),
      {
        to: "/data-types",
        label: "Data types",
        icon: Library,
        also: ["/classifiers", "/fingerprints", "/detectors", "/datasets"],
        children: [
          {
            to: "/data-types",
            label: "All data types",
            icon: Library,
            end: true,
            also: ["/classifiers"],
          },
          {
            to: "/data-types/fingerprints",
            label: "Your documents",
            icon: FingerprintPattern,
            also: ["/fingerprints"],
          },
          {
            to: "/data-types/detectors",
            label: "Your patterns",
            icon: ScanText,
            also: ["/detectors"],
          },
          {
            to: "/data-types/datasets",
            label: "Your records",
            icon: Table2,
            also: ["/datasets"],
          },
        ],
      },
      { to: "/destinations", label: "Destinations", icon: Globe },
      { to: "/device-control", label: "Device control", icon: Usb },
      {
        // Watchlist and stricter-on-repeat. Lists user refs, so the same
        // readers as the server allows: admins and the auditor.
        to: "/adaptive",
        label: "Adaptive",
        icon: Hourglass,
        roles: ["owner", "admin", "auditor"],
      },
    ],
  },
  {
    id: "devices",
    label: "Devices",
    icon: Laptop,
    to: "/devices",
    items: [
      {
        to: "/devices",
        label: "Devices",
        icon: Laptop,
        also: ["/enrollment"],
      },
      {
        // The Patcher pillar, one page. Needed, Deployments, Catalogue,
        // Automation, and Trend are tabs inside the page, not a second
        // row under Devices. Gated on the whole product: a tenant without
        // Patcher sees it greyed, never opens it. The old sub-pages
        // (/patches/catalog, approve, deploy) redirect to their tab (App.tsx).
        to: "/patches/needed",
        label: "Patches",
        icon: Wrench,
        also: [
          "/patches",
          "/patches/deployments",
          "/patches/catalogue",
          "/patches/automation",
          "/patches/reports",
        ],
        requires: { product: "patcher" },
        locked: "Available with Patcher",
      },
      {
        // Infrastructure updates (pages/InfraUpdates.tsx): databases, web
        // servers and middleware, microcode, hypervisors and network
        // devices. Part of Patcher, gated the same way.
        to: "/infrastructure/database",
        label: "Infrastructure updates",
        icon: Database,
        also: [
          "/infrastructure",
          "/infrastructure/web",
          "/infrastructure/microcode",
          "/infrastructure/hypervisor",
          "/infrastructure/network",
        ],
        requires: { product: "patcher" },
        locked: "Available with Patcher",
      },
      { to: "/devices/coverage", label: "Coverage", icon: Shield },
      { to: "/software", label: "Software", icon: Package },
      { to: "/vulnerabilities", label: "Vulnerabilities", icon: Shield },
      {
        // The script library and run history (pages/Scripts.tsx). Readers
        // as the server allows: those who may run scripts, and the auditor.
        to: "/scripts",
        label: "Scripts",
        icon: SquareTerminal,
        roles: ["owner", "admin", "auditor"],
      },
      { to: "/inventory", label: "Data at rest", icon: Database },
      // PRD 39: act on what discovery found; preview, run, history, undo.
      {
        to: "/remediation",
        label: "Remediation",
        icon: Lock,
        roles: ["owner", "admin", "analyst", "auditor"],
      },
      // Quiet file-integrity monitoring: a daily summary of changes to the
      // system files devices watch, once the owner switches it on (the
      // server answers 403 without fim.view, and the page says so).
      { to: "/fim", label: "File integrity", icon: FileSearch },
      // Configuration baselines: CIS-style checks, drift and approved
      // remediations. Configuration, not patching (Rule 12).
      { to: "/baselines", label: "Baselines", icon: ClipboardCheck },
      // Remote connect's history; a session's own page sits under it.
      { to: "/remote", label: "Remote sessions", icon: ScreenShare },
    ],
  },
  {
    id: "reports",
    label: "Reports",
    icon: FileBarChart,
    to: "/compliance",
    items: [
      { to: "/compliance", label: "Compliance", icon: ClipboardList },
      {
        // Reports (PRD 19): executive and operational reports, the custom
        // builder, saved reports, schedules and links. The server answers
        // to export.read (owner, admin, auditor by default).
        to: "/reports",
        label: "Reports",
        icon: FileBarChart,
        roles: ["owner", "admin", "auditor"],
      },
      {
        // Insights (PRD Part H): what to fix first, behaviour indicators
        // for review, remediation proposals, data exposure, platform
        // health, fleet optimisation, compliance evidence and executive
        // trends. Analysts see the behaviour tab only.
        to: "/insights",
        label: "Insights",
        icon: Lightbulb,
        roles: ["owner", "admin", "auditor", "analyst"],
      },
      { to: "/audit", label: "Audit log", icon: History },
      { to: "/data-flow", label: "Data flow", icon: GitBranch },
      {
        // One PDF per framework, on demand or on a schedule, and the
        // history of every pack produced. Same readers as the server
        // allows: administrators and the auditor.
        to: "/report-packs",
        label: "Report packs",
        icon: FileStack,
        roles: ["owner", "admin", "auditor"],
      },
    ],
  },
  {
    id: "settings",
    label: "Settings",
    icon: SettingsIcon,
    to: "/settings",
    end: true,
    items: [
      {
        to: "/members",
        label: "Members",
        icon: Users,
        roles: ADMINS,
        group: "People & sign-in",
        hint: "Who can sign in, and what each person may do.",
      },
      {
        // Fine-grained RBAC. A custom role holding rbac.manage can still
        // reach /roles by its path; the list follows the reads.
        to: "/roles",
        label: "Roles",
        icon: UsersRound,
        roles: ADMINS,
        group: "People & sign-in",
        hint: "Built-in and custom roles, and who holds them.",
      },
      {
        to: "/settings/sign-in",
        label: "Sign-in & SSO",
        icon: KeyRound,
        roles: ADMINS,
        group: "People & sign-in",
        hint: "Identity provider, allowed domains, two-step codes.",
      },
      {
        // 0421: customer organisation -- several workspaces grouped.
        to: "/settings/organization",
        label: "Organisation",
        icon: Building2,
        roles: ["owner", "admin", "analyst", "auditor"],
        group: "People & sign-in",
        hint: "This company's other workspaces, grouped under one name.",
      },
      {
        // 0425: the encrypt verdict's keys and an owner's file recovery.
        to: "/settings/file-encryption",
        label: "File encryption",
        icon: Lock,
        roles: ADMINS,
        group: "Integrations",
        hint: "Keys for the Encrypt action, and recovering an encrypted file.",
      },
      {
        // 0420: app control -- applications stopped when they start.
        to: "/settings/app-control",
        label: "App control",
        icon: Ban,
        roles: ADMINS,
        group: "Integrations",
        hint: "Applications stopped or recorded when they start.",
      },
      {
        // 0571: dynamic device groups -- members chosen by a rule.
        to: "/settings/device-groups",
        label: "Device groups",
        icon: Layers,
        roles: ADMINS,
        group: "Integrations",
        hint: "Static groups, and dynamic groups whose rule picks their devices.",
      },
      {
        // 0572: servers -- clusters, dependencies and rolling patch runs.
        to: "/settings/servers",
        label: "Servers",
        icon: Layers,
        roles: ADMINS,
        group: "Integrations",
        hint: "Clusters, dependencies and rolling patching of servers.",
      },
      {
        // v2: the rules releases follow (moved off Publish & rollout).
        to: "/settings/rollout",
        label: "Rollout",
        icon: Rocket,
        roles: ADMINS,
        group: "Integrations",
        hint: "Ring gates, the promotion window and freezes, and the release channel.",
      },
      {
        // 0415: percentage rollout -- how much of the fleet each ring holds.
        to: "/settings/ring-sizes",
        label: "Ring sizes",
        icon: Layers,
        roles: ADMINS,
        group: "Integrations",
        hint: "What share of the fleet each rollout ring reaches.",
      },
      {
        // 0414: events the server refused, kept 30 days and replayable.
        to: "/settings/dead-letters",
        label: "Refused events",
        icon: Inbox,
        roles: ADMINS,
        group: "Integrations",
        hint: "Events endpoints sent that were refused, and replaying them.",
      },
      {
        // PRD 45: which managed service providers may work here.
        to: "/settings/partner-access",
        label: "Partner access",
        icon: Handshake,
        roles: ADMINS,
        group: "People & sign-in",
        hint: "Let a managed service provider work here, and revoke it.",
      },
      {
        // PRD 45: a partner's customers (explains itself elsewhere).
        to: "/partner",
        label: "Partner customers",
        icon: Building2,
        group: "People & sign-in",
        hint: "If this workspace is a partner: your customers, and the way into each.",
      },
      {
        to: "/scim-groups",
        label: "Directory (SCIM)",
        icon: Network,
        roles: ADMINS,
        group: "People & sign-in",
        hint: "Users and groups pushed from your directory.",
      },
      {
        to: "/siem",
        label: "SIEM",
        icon: Radio,
        requires: { product: "dlp", feature: "siem" },
        locked: "Available on Team",
        group: "Integrations",
        hint: "Send events to Splunk, Sentinel, Elastic, QRadar, Wazuh or syslog.",
      },
      {
        to: "/settings/mdm",
        label: "MDM",
        icon: Laptop,
        roles: ADMINS,
        group: "Integrations",
        hint: "Read Intune or Jamf posture. Does not enrol, lock, or wipe.",
      },
      {
        to: "/settings/containers",
        label: "Containers and cloud",
        icon: Box,
        roles: ADMINS,
        group: "Integrations",
        hint: "Image findings, SBOMs, signatures, clusters, managed-service updates and offline bundles.",
      },
      {
        to: "/settings/images",
        label: "Container images",
        icon: Box,
        roles: ADMINS,
        group: "Integrations",
        hint: "Read a registry catalogue or a Kubernetes pod list. Does not SSH.",
      },
      {
        to: "/settings/cloud",
        label: "Cloud",
        icon: Cloud,
        roles: ADMINS,
        group: "Integrations",
        hint: "Read managed database and Kubernetes names. Does not install packages.",
      },
      {
        to: "/settings/leavers",
        label: "People leaving",
        icon: UserMinus,
        roles: ADMINS,
        group: "Integrations",
        hint: "Read email addresses of people who are leaving. Does not write to a directory.",
      },
      {
        to: "/settings/secrets",
        label: "Secret names",
        icon: KeyRound,
        roles: ADMINS,
        group: "Integrations",
        hint: "Read secret names. Does not read values or rotate them.",
      },
      {
        to: "/settings/indexed",
        label: "Indexed repositories",
        icon: Library,
        roles: ADMINS,
        group: "Integrations",
        hint: "Read repository names a coding assistant indexed. Does not read file bytes.",
      },
      {
        to: "/settings/ai-hosts",
        label: "AI host tiers",
        icon: Globe,
        roles: ADMINS,
        group: "Integrations",
        hint: "Label an AI host enterprise or consumer. Does not read a vendor contract.",
      },
      {
        to: "/settings/mcp",
        label: "MCP processes",
        icon: SquareTerminal,
        roles: ADMINS,
        group: "Integrations",
        hint: "Name MCP server processes. Does not read tool-call arguments.",
      },
      {
        to: "/settings/screen",
        label: "Screen a sample",
        icon: ScanText,
        roles: ADMINS,
        group: "Integrations",
        hint: "Run detectors on a text sample. The sample is not stored.",
      },
      {
        to: "/settings/vectors",
        label: "Vector indexes",
        icon: Database,
        roles: ADMINS,
        group: "Integrations",
        hint: "Read vector index names. Does not read vectors or embedded text.",
      },
      {
        // PRD 2.7 and 1.1. Every role: the findings are inventory, readable
        // like the data map; adding connectors and acting is Owner/Admin
        // on the page itself.
        to: "/settings/connectors",
        label: "Cloud and database connectors",
        icon: Cloud,
        group: "Integrations",
        hint: "Inspect Microsoft 365, Google Drive, Dropbox, Box and database tables for sensitive data, after the fact.",
      },
      {
        to: "/settings/saas",
        label: "Cloud locations",
        icon: Cloud,
        roles: ADMINS,
        group: "Integrations",
        hint: "Read drive and site names. Does not read the files in them.",
      },
      {
        to: "/ticketing",
        label: "Ticketing",
        icon: Ticket,
        requires: { product: "dlp", feature: "ticketing" },
        locked: "Available on Team",
        group: "Integrations",
        hint: "ServiceNow, Jira, Freshservice, Zendesk, or a webhook: a ticket for every new incident.",
      },
      {
        // Settings › Integrations, not a sidebar entry: every step uses a
        // channel, destination or webhook configured beside it.
        to: "/playbooks",
        label: "Playbooks",
        icon: Workflow,
        group: "Integrations",
        hint: "When an incident matches: notify, ticket, assign, tag.",
      },
      {
        // Automation workflows (PRD 18): schedules and events, conditions,
        // and catalogue actions with R0-R4 risk levels. Beside Playbooks,
        // which stay the small incident-only rule. One run's page is
        // /workflows/runs/:id. Readers are those who triage incidents.
        to: "/workflows",
        label: "Workflows",
        icon: Workflow,
        roles: ["owner", "admin", "analyst"],
        group: "Integrations",
        hint: "On a schedule or an event: conditions, then actions with a risk level R0-R4.",
      },
      {
        // PRD Part D 20: EDR, virtualization and monitoring connections.
        // Their health is in the one Integration health list below, not
        // here: the nav names one health page.
        to: "/integrations/tools",
        label: "Connected tools",
        icon: Workflow,
        group: "Integrations",
        hint: "Defender, CrowdStrike, SentinelOne, vCenter, Proxmox, Hyper-V, Zabbix.",
      },
      {
        // The bell's inbox; its preferences (each person's own, so every
        // role) are /notifications/settings, which the Settings tile, the
        // integrations tab and the palette's "Notification settings" open
        // (NOTIFICATION_SETTINGS below).
        to: "/notifications",
        label: "Notifications",
        icon: Bell,
        group: "Integrations",
        hint: "Email, Slack, Teams and PagerDuty. The inbox itself is the bell.",
      },
      {
        // Approval policies (PRD 17): stages, parallel approvers, SLA and
        // escalation per request type. Edited by owners and admins
        // (approval.configure); read by those who decide or audit.
        to: "/settings/approval-policies",
        label: "Approval policies",
        icon: Workflow,
        roles: ["owner", "admin", "analyst", "auditor"],
        group: "People & sign-in",
        hint: "Who approves each kind of request: stages, SLA, escalation, emergency.",
      },
      {
        // PRD 16: time-boxed access through a second person's approval.
        // Everyone reads their own; owners, admins and auditors everyone's.
        to: "/access",
        label: "Just-in-time access",
        icon: Hourglass,
        group: "Break-glass",
        hint: "Ask for more access for a while; another person approves it and it ends on its own.",
      },
      {
        // PRD 16: every sign-in attempt, how and from where.
        to: "/settings/sign-ins",
        label: "Sign-in history",
        icon: History,
        group: "People & sign-in",
        hint: "Who signed in when, how, from where, and whether a second factor followed.",
      },
      {
        // PRD 15: business units, departments and locations.
        to: "/settings/structure",
        label: "Organisation structure",
        icon: Building2,
        roles: ["owner", "admin", "analyst", "auditor"],
        group: "People & sign-in",
        hint: "Business units, departments and locations, and the devices in each.",
      },
      {
        // PRD 15: the workspace's own look, and its quotas.
        to: "/settings/branding",
        label: "Branding and quotas",
        icon: SlidersHorizontal,
        roles: ["owner", "admin", "auditor"],
        group: "Billing & usage",
        hint: "Your product name, colours and logo; the limits this workspace works within.",
      },
      {
        // PRD 20: integration health, OAuth clients, event streams.
        to: "/settings/integrations",
        label: "Integration health",
        icon: Activity,
        roles: ["owner", "admin", "auditor"],
        group: "Integrations",
        hint: "Every integration's last success and failure; OAuth clients and event streams.",
      },
      {
        // Every role: without breakglass.view a caller reads their own
        // grants, and the auditor's read-only view is the reason the page
        // exists for that role at all.
        to: "/break-glass",
        label: "Break-glass",
        icon: Siren,
        group: "Break-glass",
        hint: "Emergency access, time-boxed and audited. Two-person approvals wait on Requests.",
      },
      {
        // Read by administrators and auditors, like the audit log; the
        // switch, codes and acknowledging need the kill-switch permission,
        // and rotating is the owner's (internal/server/api/tamper.go).
        to: "/settings/security",
        label: "Security controls",
        icon: Shield,
        roles: ["owner", "admin", "auditor"],
        group: "Security controls",
        hint: "Tamper protection, uninstall codes, rotating agent secrets.",
      },
      {
        // The platform's threat model (docs/THREAT_MODEL.md, built into the
        // server), read-only; the same readers as Security controls.
        to: "/settings/threat-model",
        label: "Threat model",
        icon: ShieldCheck,
        roles: ["owner", "admin", "auditor"],
        group: "Security controls",
        hint: "Each threat to the platform, the mitigation in the code, and what remains.",
      },
      {
        // Readable by every role, as the working-hours and privileged-users
        // APIs are; changing them is the owner's and administrator's.
        to: "/settings/risk-scoring",
        label: "Risk scoring",
        icon: SlidersHorizontal,
        // Same heading as tamper and uninstall codes. Security controls
        // itself draws no tab strip (NO_STRIP_PATHS); this page is the
        // section of that job an owner opens from the grid.
        group: "Security controls",
        hint: "Working hours, privileged users, and how long an open incident has.",
      },
      {
        // One tile: the retention windows and the legal hold are two cards
        // of the same page; the Settings grid links to the page and its
        // live hold state, never a dead #legal-hold anchor.
        to: "/settings/retention",
        label: "Retention & legal hold",
        icon: Archive,
        group: "Data & privacy",
        hint: "How long each kind of data is kept, and the hold that freezes deletion.",
      },
      {
        // PRD 3.2: what time, network, location and compliance conditions
        // compare against.
        to: "/settings/policy-context",
        label: "Policy context",
        icon: Network,
        roles: ADMINS,
        group: "Data & privacy",
        hint: "Business hours, the corporate network, sites and patch age that policy conditions use.",
      },
      {
        // PRD 1.4: classification rules, review and label history.
        to: "/settings/classification",
        label: "Classification",
        icon: Layers,
        roles: ["owner", "admin", "analyst"],
        group: "Data & privacy",
        hint: "Label by who wrote a file, label inheritance and review, and each file's label history.",
      },
      {
        to: "/settings/employee-notice",
        label: "Employee notice & privacy",
        icon: BadgeInfo,
        roles: ADMINS,
        group: "Data & privacy",
        hint: "What employees are told, and how much of a person the console shows.",
      },
      {
        to: "/developers",
        label: "API & developers",
        icon: Code2,
        roles: ADMINS,
        group: "API & developers",
        hint: "API keys, service accounts and webhooks.",
      },
      {
        to: "/billing",
        label: "Billing & plan",
        // The page's own title (the mockup's); the tab beside Usage and the
        // Settings tile keep the shorter label.
        title: "Billing & usage",
        icon: CreditCard,
        roles: ADMINS,
        group: "Billing & usage",
        hint: "Plan, invoices and payment method.",
      },
      {
        to: "/usage",
        label: "Usage",
        icon: Gauge,
        roles: ADMINS,
        group: "Billing & usage",
        hint: "Devices, events and storage against your limits.",
      },
    ],
  },
];

/** The order Settings headings appear in. */
export const SETTINGS_GROUPS: readonly string[] = [
  "People & sign-in",
  "Integrations",
  "Break-glass",
  "Security controls",
  "Data & privacy",
  "API & developers",
  "Billing & usage",
];

/** Kept under its old name: the sidebar's groups are the six sections. */
export const GROUPS = SECTIONS;

/** What the sidebar knows beyond the role, for items that come and go. */
export interface NavContext {
  /** The first-run checklist, once the Shell has asked for it. */
  onboarding?: Pick<OnboardingState, "complete" | "dismissed">;
  /**
   * The tenant's per-product effective feature set, from the server's
   * account response (account.products). Undefined means the account has
   * not loaded yet: a gated page is then not shown at all, rather than shown
   * greyed and then opened, or the other way round.
   */
  products?: Record<string, Record<string, boolean>>;
}

/**
 * Whether the tenant satisfies a `requires` gate. The product must be present
 * in the account's product map; when a feature is named too, that feature
 * must be on. Absent product data fails the gate.
 */
export function holdsRequirement(
  req: Requires | undefined,
  ctx: NavContext,
): boolean {
  if (!req) return true;
  const product = ctx.products?.[req.product];
  if (!product) return false;
  if (req.feature === undefined) return true;
  return product[req.feature] === true;
}

export type ItemState = "open" | "locked" | "hidden";

/**
 * How a page shows right now: open (a link), locked (greyed, with the plan
 * that includes it) or hidden.
 */
export function itemState(item: NavItem, ctx: NavContext): ItemState {
  if (holdsRequirement(item.requires, ctx)) return "open";
  // Not loaded yet: say nothing until the server has.
  if (ctx.products === undefined) return "hidden";
  return item.locked ? "locked" : "hidden";
}

/** Whether `item` is listed at all (open or greyed). */
export function showsItem(item: NavItem, ctx: NavContext): boolean {
  return itemState(item, ctx) !== "hidden";
}

/** `section`'s items that are listed, in order. */
export function visibleItems(
  section: Pick<NavSection, "items">,
  ctx: NavContext,
): NavItem[] {
  return section.items.filter((it) => showsItem(it, ctx));
}

/** Whether a section shows at all: it must list at least one page. */
export function showsGroup(section: NavSection, ctx: NavContext): boolean {
  return visibleItems(section, ctx).length > 0;
}

const forRole = (role: string) => (x: { roles?: readonly string[] }) =>
  !x.roles || x.roles.includes(role);

/**
 * The sections a role may see, in sidebar order, each holding only the pages
 * that role is listed. Settings is there for every role -- an analyst still
 * has integrations, change approvals and break-glass -- but holds less.
 */
export function groupsFor(role: string): NavSection[] {
  return SECTIONS.filter(forRole(role))
    .map((s) => ({ ...s, items: s.items.filter(forRole(role)) }))
    .filter((s) => s.items.length > 0);
}

/** Every route an item stands for: its own, and the ones in `also`. */
function pathsOf(item: NavItem): string[] {
  return [item.to, ...(item.also ?? [])];
}

function under(base: string, path: string, exact: boolean): boolean {
  if (exact || base === "/") return path === base;
  return path === base || path.startsWith(base + "/");
}

/**
 * Whether `path` is the page `item` stands for. Prefix match, so a detail
 * route under a page still lights its tab; "/" is exact because every path
 * starts with it, and an `end` item is exact for its own path but still
 * prefix-matches its `also` paths.
 */
export function matches(item: NavItem, path: string): boolean {
  if (under(item.to, path, !!item.end)) return true;
  return (item.also ?? []).some((p) => under(p, path, false));
}

/** How specific a match is, so "/data-types/fingerprints" beats
 *  "/data-types" when both match. 0 for no match. */
function matchLength(item: NavItem, path: string): number {
  let best = 0;
  for (const p of pathsOf(item)) {
    const exact = p === item.to && !!item.end;
    if (under(p, path, exact)) best = Math.max(best, p.length + 1);
  }
  return best;
}

/** The item of `items` that `path` belongs to, most specific first. */
export function itemFor(
  items: readonly NavItem[],
  path: string,
): NavItem | undefined {
  let hit: NavItem | undefined;
  let len = 0;
  for (const it of items) {
    const l = matchLength(it, path);
    if (l > len) {
      hit = it;
      len = l;
    }
  }
  return hit;
}

/** The section `path` belongs to, or undefined for a page outside them. */
export function sectionOf(path: string): NavSection | undefined {
  if (path === "/settings") return SECTIONS.find((s) => s.id === "settings");
  let hit: NavSection | undefined;
  let len = 0;
  for (const s of SECTIONS) {
    for (const it of s.items) {
      const l = matchLength(it, path);
      if (l > len) {
        hit = s;
        len = l;
      }
    }
  }
  return hit;
}

/** The id of the section holding `path`. */
export function groupOf(path: string): string | undefined {
  return sectionOf(path)?.id;
}

/** Every page in the model, sections' items and their tabs, flattened. */
export function allItems(
  sections: readonly NavSection[] = SECTIONS,
): NavItem[] {
  return sections.flatMap((s) =>
    s.items.flatMap((it) => [it, ...(it.children ?? [])]),
  );
}

/** Pages that are reached by path or from a corner of the shell, not listed
 *  anywhere in the sections, and what to call them. */
const UNLISTED_TITLES: Readonly<Record<string, string>> = {
  "/welcome": "Get started",
  "/settings": "Settings",
  "/devices/add": "Add devices",
  "/my-activity": "My activity",
  "/my-requests": "My requests",
  "/workspaces": "Workspaces",
  "/signup": "Create a workspace",
  "/status": "Status",
};

/**
 * The browser tab's title for `path`: "Incidents · DSS ONE". Home is just
 * the product name.
 */
export function pageTitle(path: string): string {
  const brand = "DSS ONE";
  if (path === "/" || path === "") return brand;
  const exact = UNLISTED_TITLES[path];
  if (exact) return `${exact} · ${brand}`;
  const section = sectionOf(path);
  let name: string | undefined;
  if (section) {
    const item = itemFor(section.items, path);
    const child = item?.children ? itemFor(item.children, path) : undefined;
    name =
      child && child.to !== item?.to
        ? `${child.label} · ${item!.label}`
        : (item?.title ?? item?.label);
  }
  name ??= Object.entries(UNLISTED_TITLES).find(([to]) =>
    path.startsWith(to + "/"),
  )?.[1];
  return name ? `${name} · ${brand}` : brand;
}

/** The notification preferences page: quiet hours, routing, the delivery
 *  channels and "Send me a test". Not a nav item of its own (the inbox is);
 *  the Settings tile, the integrations tab and the palette link here. */
export const NOTIFICATION_SETTINGS = {
  to: "/notifications/settings",
  label: "Notification settings",
  hint: "Email, Slack, Teams and PagerDuty alerts, quiet hours and routing.",
} as const;
