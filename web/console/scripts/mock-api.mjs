#!/usr/bin/env node
/**
 * A stand-in control plane, for looking at the console without one.
 *
 * Serves the built console (web/console/dist) as a single-page app and
 * answers the GET endpoints the Dashboard, Incidents, Approvals, Devices,
 * Events and Rollout pages read, with fixture rows shaped like the design
 * boards: tenant Acme India, 142 devices, bundle v41, monitor mode. Writes
 * are accepted and forgotten, so Approve, Retire and Halt can be clicked to
 * see their inline states without changing anything.
 *
 * Not part of CI and imported by nothing: `tsconfig.json` includes only
 * `src/`, `prettier --check` runs over `src/`, and no package script names
 * this file. It exists to screenshot the phone and tablet layouts against
 * their boards (design/console/boards/Phone*.dc.html, TabletOverview) and to
 * eyeball a page by hand:
 *
 *   npm run build && node scripts/mock-api.mjs [port]      # default 4173
 *   MOCK_ROLE=auditor node scripts/mock-api.mjs             # another role
 */
import { createServer } from "node:http";
import { readFile, stat } from "node:fs/promises";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";

const DIST = fileURLToPath(new URL("../dist/", import.meta.url));
const PORT = Number(process.argv[2] ?? process.env.PORT ?? 4173);
const ROLE = process.env.MOCK_ROLE ?? "admin";

const now = Date.now();
const ago = (hours) => new Date(now - hours * 3600_000).toISOString();
const ahead = (hours) => new Date(now + hours * 3600_000).toISOString();

/* --- Fixtures ------------------------------------------------------------ */

const session = {
  user_id: "u-samiran",
  tenant_id: "acme-india",
  email: "samiran@acme.in",
  role: ROLE,
  may_view_evidence: ROLE !== "analyst",
  expires_at: ahead(8),
};

const tenant = {
  id: "t-acme",
  slug: "acme-india",
  name: "Acme India",
  edition: "enterprise",
};

const license = {
  licensed: false,
  deployment: "service",
  bound: false,
  in_grace: false,
  seats_used: 0,
  seats_max: 0,
  over_seats: false,
  clock_behind: false,
};

const summary = {
  devices: 142,
  devices_quarantined: 1,
  devices_seen_today: 131,
  incidents_open: 12,
  incidents_opened: 5,
  incidents_investigating: 3,
  incidents_resolved_week: 9,
  incidents_overdue: 2,
  risk_bands: { low: 41, medium: 27, high: 9, critical: 3 },
  events_day: 1284,
  events_block_day: 47,
  policies_enabled: 6,
  bundle_version: 41,
  // The trend behind the Overview's events card: one count per hour.
  range: "24h",
  events_series: [
    12, 8, 5, 4, 3, 6, 14, 41, 88, 112, 97, 84, 76, 91, 103, 95, 80, 62, 44, 29,
    18, 11, 7, 4,
  ],
};

const capability = { in_enforce: 0, blocking: 0, silent: 0, monitoring: 142 };

const inc = (
  id,
  score,
  status,
  user,
  device,
  channel,
  events,
  seenAgo,
  overdue,
  assigned,
) => ({
  id: `inc-${id}-0000-4000-8000-000000000000`,
  status,
  severity: score >= 60 ? "high" : score >= 40 ? "medium" : "low",
  risk_score: score,
  channel,
  device_id: device,
  user_ref: user,
  policy_id: "pol-1",
  policy_version: 41,
  first_seen: ago(seenAgo + 0.4),
  last_seen: ago(seenAgo),
  event_count: events,
  assigned_to: assigned ? "u-arjun" : undefined,
  assigned_email: assigned || undefined,
  sla_due_at: overdue ? ago(1) : ahead(6),
  escalated_at: overdue ? ago(0.5) : undefined,
  ...(status === "resolved"
    ? {
        resolution: "true_positive",
        resolved_by: "u-samiran",
        resolved_email: "samiran@acme.in",
        resolved_at: ago(2),
      }
    : {}),
});

const incidents = [
  inc(
    "a",
    84,
    "new",
    "priya.n@acme.in",
    "IN-LT-0417",
    "browser_upload",
    14,
    0.07,
    false,
  ),
  inc(
    "b",
    67,
    "new",
    "arjun.m@acme.in",
    "IN-LT-0092",
    "ai_prompt",
    6,
    0.3,
    false,
  ),
  inc(
    "c",
    61,
    "investigating",
    "finance-share",
    "IN-DT-0210",
    "usb",
    3,
    1,
    true,
    "arjun.m@acme.in",
  ),
  inc(
    "d",
    58,
    "new",
    "neha.s@acme.in",
    "IN-LT-0509",
    "browser_upload",
    9,
    1.2,
    false,
  ),
  inc(
    "e",
    38,
    "new",
    "devika.r@acme.in",
    "IN-LT-0331",
    "clipboard",
    2,
    2,
    false,
  ),
  inc(
    "f",
    34,
    "investigating",
    "ops-kiosk-03",
    "ops-kiosk-03",
    "cloud_sync",
    5,
    2.5,
    true,
    "samiran@acme.in",
  ),
  inc(
    "g",
    17,
    "resolved",
    "rahul.k@acme.in",
    "IN-LT-0128",
    "print",
    1,
    3,
    false,
    "samiran@acme.in",
  ),
];

const notes = [
  {
    id: "note-1",
    incident_id: incidents[0].id,
    author_email: "arjun.m@acme.in",
    body: "Spoke to the user; the upload was a KYC batch going to a personal Drive. Asking for the files to be deleted.",
    created_at: ago(0.2),
  },
];

const approvalsPending = [
  {
    id: "ap1",
    device_id: "IN-LT-0092",
    dedupe_key: "k1",
    channel: "ai_prompt",
    actor_user: "arjun.m@acme.in",
    message:
      "Send a prompt to chat.openai.com containing 4 customer records (name, PAN, phone) to draft a renewal email.",
    requested_at: ago(0.04),
    status: "pending",
  },
  {
    id: "ap2",
    device_id: "IN-LT-0509",
    dedupe_key: "k2",
    channel: "browser_upload",
    actor_user: "neha.s@acme.in",
    message:
      "Upload onboarding_batch_12.xlsx (Aadhaar ×5, verified) to sharepoint.partner-bank.example.",
    requested_at: ago(0.2),
    status: "pending",
  },
];

const approvalsDecided = [
  {
    id: "ap0",
    device_id: "IN-LT-0417",
    dedupe_key: "k0",
    channel: "browser_upload",
    actor_user: "priya.n@acme.in",
    message: "Upload kyc_summary_q3.pdf to drive.google.com",
    requested_at: ago(1.2),
    status: "approved",
    decided_at: ago(1),
    decided_by: "u-samiran",
    decided_by_email: "samiran@acme.in",
    note: "Shared drive owned by compliance.",
  },
  {
    id: "ap-1",
    device_id: "IN-LT-0331",
    dedupe_key: "k-1",
    channel: "ai_prompt",
    actor_user: "devika.r@acme.in",
    message: "Prompt with 2 PAN numbers to gemini.google.com",
    requested_at: ago(3.2),
    status: "denied",
    decided_at: ago(3),
    decided_by: "u-arjun",
    decided_by_email: "arjun.m@acme.in",
  },
];

const dev = (
  id,
  host,
  os,
  osv,
  agent,
  ext,
  spool,
  lost,
  bundle,
  ring,
  pinned,
  seenAgo,
  retired,
) => ({
  ID: `dev-${id}`,
  TenantID: tenant.id,
  MachineID: `m-${id}`,
  Hostname: host,
  OS: os,
  OSVersion: osv,
  AgentVersion: agent,
  Mode: "monitor",
  BundleVersion: bundle,
  RolloutRing: ring,
  RingPinned: pinned,
  EnrolledAt: ago(24 * 42),
  LastSeenAt: ago(seenAgo),
  ExtensionOK: ext === "attached",
  RetiredAt: retired ? ago(24 * 30) : null,
  RetirementReason: retired ? "Laptop reported stolen in Pune" : undefined,
  RetiredByEmail: retired ? "samiran@acme.in" : undefined,
  ShimHealthy: false,
  ContentVersion: bundle >= 40 ? 7 : 6,
  ContentRejected: false,
  SpoolDepth: spool,
  SpoolBytes: spool * 2048,
  EventsDropped: lost,
  InsecureTransport: false,
});

const devices = [
  dev(
    "d1",
    "IN-LT-0417",
    "Windows",
    "11",
    "0.9.3",
    "attached",
    0,
    0,
    41,
    3,
    false,
    0.03,
  ),
  dev(
    "d3",
    "IN-DT-0210",
    "Windows",
    "10",
    "0.9.2",
    "none",
    71,
    0,
    40,
    2,
    false,
    0.7,
  ),
  dev(
    "d4",
    "IN-LT-0331",
    "macOS",
    "15.1",
    "0.9.3",
    "attached",
    0,
    0,
    41,
    3,
    false,
    1,
  ),
  dev(
    "d5",
    "IN-LT-0128",
    "Windows",
    "11",
    "0.9.3",
    "attached",
    0,
    0,
    41,
    0,
    true,
    1,
  ),
  dev(
    "d6",
    "ops-kiosk-03",
    "Windows",
    "10 LTSC",
    "0.9.1",
    "none",
    100,
    2140,
    38,
    3,
    false,
    72,
  ),
  dev(
    "d8",
    "IN-LT-0044",
    "Windows",
    "11",
    "0.9.3",
    "stale",
    0,
    0,
    41,
    3,
    false,
    6,
  ),
  dev(
    "d9",
    "IN-LT-0271",
    "Ubuntu",
    "24.04",
    "0.9.3",
    "attached",
    0,
    0,
    41,
    2,
    false,
    9,
  ),
  dev(
    "d11",
    "IN-LT-0002",
    "Windows",
    "10",
    "0.8.4",
    "none",
    0,
    0,
    0,
    3,
    false,
    24 * 120,
    true,
  ),
];

const content = {
  distributing: { version: 7, released: ago(24 * 9) },
  fleet: { reporting: 131, on_version: 128, behind: 3, rejected: 0 },
};

const ev = (
  id,
  agoH,
  op,
  path,
  user,
  device,
  kind,
  dest,
  channel,
  matches,
  verdict,
  score,
  incId,
  factors,
) => ({
  id: `evt-${id}`,
  event_id: `e-${id}`,
  device_id: device,
  incident_id: incId !== undefined ? incidents[incId].id : undefined,
  occurred_at: ago(agoH),
  received_at: ago(agoH),
  channel,
  operation: op,
  actor_user: user,
  object_path: path,
  label: score >= 60 ? "RESTRICTED" : score > 0 ? "CONFIDENTIAL" : undefined,
  destination_kind: kind,
  destination_detail: dest,
  ...(kind === "removable"
    ? { destination_vid: "0781", destination_pid: "5583" }
    : {}),
  matches,
  verdict,
  enforced: false,
  risk_score: score,
  risk_factors: factors.map(([reason, points]) => ({
    name: reason.toLowerCase().replace(/\W+/g, "_"),
    points,
    reason,
  })),
});

const events = [
  ev(
    1,
    0.3,
    "upload",
    "C:/Users/priya/Downloads/kyc_batch_q3 (1).xlsx",
    "priya.n",
    "IN-LT-0417",
    "external",
    "drive.google.com",
    "browser_upload",
    {
      aadhaar: { count: 12, confidence: 0.98 },
      pan: { count: 4, confidence: 0.95 },
    },
    "block",
    84,
    0,
    [
      ["Policy severity: high", 40],
      ["16 verified identifiers", 24],
      ["Outside approved SaaS", 12],
      ["Repeat within 17 min", 8],
    ],
  ),
  ev(
    2,
    0.5,
    "ai_prompt",
    "prompt",
    "priya.n",
    "IN-LT-0417",
    "external",
    "chat.openai.com",
    "ai_prompt",
    { aadhaar: { count: 2, confidence: 0.97 } },
    "block",
    72,
    0,
    [
      ["Policy severity: high", 40],
      ["2 identifiers", 20],
      ["AI destination", 12],
    ],
  ),
  ev(
    3,
    0.9,
    "ai_prompt",
    "prompt",
    "arjun.m",
    "IN-LT-0092",
    "external",
    "chat.openai.com",
    "ai_prompt",
    { pan: { count: 6, confidence: 0.96 } },
    "block",
    67,
    1,
    [
      ["Policy severity: high", 40],
      ["EDM: our own records", 20],
      ["AI destination", 7],
    ],
  ),
  ev(
    4,
    1.6,
    "upload",
    "/Users/neha/Desktop/onboarding.zip",
    "neha.s",
    "IN-LT-0509",
    "personal",
    "wetransfer.com",
    "browser_upload",
    { aadhaar: { count: 5, confidence: 0.93 } },
    "block",
    58,
    3,
    [
      ["Policy severity: high", 40],
      ["5 identifiers", 12],
      ["Personal destination", 6],
    ],
  ),
  ev(
    5,
    2.2,
    "paste",
    "2 PAN numbers",
    "devika.r",
    "IN-LT-0331",
    "personal",
    "web.whatsapp.com",
    "clipboard",
    { pan: { count: 2, confidence: 0.9 } },
    "warn",
    38,
    4,
    [
      ["Policy severity: medium", 25],
      ["2 identifiers", 8],
      ["Personal destination", 5],
    ],
  ),
  ev(
    6,
    3,
    "attach",
    "vendor_list.xlsx",
    "kiran.b",
    "IN-LT-0044",
    "personal",
    "gmail.com",
    "email",
    { ifsc: { count: 3, confidence: 0.88 } },
    "log",
    29,
    undefined,
    [
      ["Policy severity: low", 15],
      ["3 identifiers", 8],
      ["Personal destination", 6],
    ],
  ),
  ev(
    7,
    16,
    "copy",
    "D:/finance/payroll_sep.xlsx",
    "finance-share",
    "IN-DT-0210",
    "removable",
    "SanDisk Ultra · 4C530001",
    "usb",
    {
      pan: { count: 9, confidence: 0.97 },
      ifsc: { count: 3, confidence: 0.9 },
    },
    "block",
    61,
    2,
    [
      ["Policy severity: high", 40],
      ["12 identifiers", 15],
      ["Outside working hours", 6],
    ],
  ),
  ev(
    8,
    19,
    "print",
    "audit_binder.pdf",
    "rahul.k",
    "IN-LT-0128",
    "printer",
    "HP LaserJet 4F",
    "print",
    {},
    "log",
    17,
    6,
    [
      ["Policy severity: low", 15],
      ["Label CONFIDENTIAL", 2],
    ],
  ),
  ev(
    9,
    50,
    "copy",
    "photos/",
    "rahul.k",
    "IN-LT-0128",
    "removable",
    "Kingston DataTraveler",
    "usb",
    {},
    "allow",
    0,
    undefined,
    [],
  ),
  ev(
    10,
    70,
    "save",
    "\\\\fs01\\board\\board_pack.pptx",
    "samiran",
    "IN-LT-0001",
    "share",
    "\\\\fs01\\board",
    "network_share",
    {},
    "log",
    21,
    undefined,
    [
      ["Policy severity: low", 15],
      ["Label RESTRICTED", 6],
    ],
  ),
  ev(
    11,
    90,
    "upload",
    "q2_summary.docx",
    "kiran.b",
    "IN-LT-0044",
    "external",
    "dropbox.com",
    "browser_upload",
    { pan: { count: 1, confidence: 0.8 } },
    "warn",
    33,
    undefined,
    [
      ["Policy severity: medium", 25],
      ["1 identifier", 8],
    ],
  ),
  ev(
    12,
    120,
    "ai_prompt",
    "prompt",
    "neha.s",
    "IN-LT-0509",
    "external",
    "claude.ai",
    "ai_prompt",
    {},
    "allow",
    0,
    undefined,
    [],
  ),
];

const removable = {
  vendors: [
    { vid: "0781", events: 41, endpoints: 6, products: 2, last_seen: ago(16) },
    { vid: "0951", events: 12, endpoints: 3, products: 1, last_seen: ago(50) },
  ],
  unidentified: { events: 3, endpoints: 1, last_seen: ago(200) },
};

const rings = [
  { ring: 0, name: "internal", devices: 2, pinned: 1 },
  { ring: 1, name: "canary", devices: 7, pinned: 0 },
  { ring: 2, name: "early", devices: 35, pinned: 0 },
  { ring: 3, name: "broad", devices: 100, pinned: 0 },
  { ring: 4, name: "general", devices: 142, pinned: 0 },
];

const rollout = {
  active: {
    id: "ro-41",
    bundle_id: "b-41",
    bundle_version: 41,
    ring: 2,
    ring_name: "early",
    status: "rolling",
    started_at: ago(5),
    ring_entered_at: ago(0.67),
    auto_promote: true,
  },
  assessment: {
    ring: 2,
    health: {
      ring: 2,
      devices: 35,
      reporting: 33,
      on_version: 35,
      total_crashes: 3,
      crashed_devices: 2,
      verdict_timeouts: 14,
      max_rss_bytes: 104 * 1024 * 1024,
      avg_cpu_percent: 1.4,
    },
    promote: false,
    reason: "2 agents crashed in this ring",
    soaked: true,
  },
  rings,
  recent: [
    {
      id: "ro-41",
      bundle_id: "b-41",
      bundle_version: 41,
      ring: 2,
      ring_name: "early",
      status: "rolling",
      started_at: ago(5),
      ring_entered_at: ago(0.67),
      auto_promote: true,
    },
    {
      id: "ro-40",
      bundle_id: "b-40",
      bundle_version: 40,
      ring: 4,
      ring_name: "general",
      status: "complete",
      started_at: ago(24 * 6),
      ring_entered_at: ago(24 * 4),
      completed_at: ago(24 * 4),
      auto_promote: true,
    },
    {
      id: "ro-39",
      bundle_id: "b-39",
      bundle_version: 39,
      ring: 1,
      ring_name: "canary",
      status: "halted",
      halt_reason: "agents restarting on the finance laptops",
      started_at: ago(24 * 12),
      ring_entered_at: ago(24 * 12),
      auto_promote: true,
    },
  ],
  enforcement: { disabled: false },
};

// What the shell itself reads on every page (the workspace switcher, the
// bell, the account and platform strips, the sidebar's checklist), and the
// Members page: enough rows to see every state the row menu offers.
const workspaces = [
  {
    id: "t-acme",
    slug: "acme-india",
    name: "Acme India",
    region: "ap-south-1",
    plan: "team",
    role: ROLE,
    seats: { used: 142, max: 200 },
    reporting: 131,
    open_incidents: 12,
    overdue_incidents: 2,
    enforcement: "monitor",
    current: true,
  },
  {
    id: "t-acme-eu",
    slug: "acme-europe",
    name: "Acme Europe",
    region: "eu-central-1",
    plan: "team",
    role: "admin",
    seats: { used: 38, max: 50 },
    reporting: 36,
    open_incidents: 1,
    overdue_incidents: 0,
    enforcement: "enforce",
    current: false,
  },
];

const notifications = [
  {
    id: "n-1",
    kind: "incident.critical",
    title: "Critical incident opened",
    body: "priya.n on the usb channel, Aadhaar ×5 in a spreadsheet.",
    link: "/incidents",
    created_at: ago(0.4),
  },
  {
    id: "n-2",
    kind: "approval.requested",
    title: "Approval requested",
    body: "arjun.m wants to upload onboarding_batch_12.xlsx to a partner site.",
    link: "/approvals",
    created_at: ago(3),
  },
  {
    id: "n-3",
    kind: "rollout.halted",
    title: "Rollout of v41 halted",
    body: "Ring 2 health check: 3 of 40 devices failed to apply the bundle.",
    link: "/rollout",
    created_at: ago(27),
    read_at: ago(20),
  },
];

const users = [
  {
    id: "u-samiran",
    email: "samiran@acme.in",
    display_name: "Samiran Dutta",
    role: "owner",
    may_view_evidence: true,
    disabled: false,
    auth: "sso",
    last_seen_at: ago(0.1),
  },
  {
    id: "u-priya",
    email: "priya.n@acme.in",
    display_name: "Priya Natarajan",
    role: "admin",
    may_view_evidence: true,
    disabled: false,
    auth: "sso",
    last_seen_at: ago(5),
  },
  {
    id: "u-arjun",
    email: "arjun.m@acme.in",
    role: "analyst",
    may_view_evidence: false,
    disabled: false,
    auth: "email_code",
    last_seen_at: ago(50),
  },
  {
    id: "u-neha",
    email: "neha.s@acme.in",
    display_name: "Neha Sharma",
    role: "admin",
    may_view_evidence: true,
    disabled: true,
    auth: "sso",
    last_seen_at: ago(400),
  },
];

const invitations = [
  {
    id: "i-rahul",
    email: "rahul.k@acme.in",
    role: "analyst",
    invited_by: "u-samiran",
    invited_by_email: "samiran@acme.in",
    created_at: ago(30),
    expires_at: ahead(138),
    expired: false,
  },
  {
    id: "i-ey",
    email: "dlp-audit@ey.example",
    role: "auditor",
    invited_by: "u-priya",
    invited_by_email: "priya.n@acme.in",
    created_at: ago(300),
    expires_at: ago(132),
    expired: true,
  },
];

const oidcConfig = {
  issuer: "https://login.microsoftonline.com/acme/v2.0",
  provider: "microsoft",
  client_id: "acme-dlp",
  allowed_domains: ["acme.in"],
  provision_users: true,
  default_role: "analyst",
  secret_set: true,
};

const account = {
  mode: "active",
  banner: null,
  write_allowed: true,
  enroll_allowed: true,
  plan: "team",
  dunning_step: 0,
  tenant: "Acme India",
  slug: "acme-india",
};

const platformStatus = {
  overall: "ok",
  updated_at: ago(0),
  region: "India · ap-south-1",
  components: [],
  incidents: [],
};

const onboarding = {
  complete: true,
  dismissed: false,
  mode: "monitor",
  steps: [],
};

/* --- Routing ------------------------------------------------------------- */

function api(method, url) {
  const p = url.pathname;
  const q = url.searchParams;
  if (method === "DELETE" && p === "/api/v1/session") return [204];
  if (method !== "GET") return [200, {}];
  if (p === "/api/v1/session") return [200, session];
  if (p === "/api/v1/tenant") return [200, tenant];
  if (p === "/api/v1/license") return [200, license];
  if (p === "/api/v1/summary") return [200, summary];
  if (p === "/api/v1/enforcement/capability") return [200, capability];
  if (p === "/api/v1/content") return [200, content];
  if (p === "/api/v1/incidents") {
    const status = q.get("status");
    return [
      200,
      {
        incidents: status
          ? incidents.filter((i) => i.status === status)
          : incidents,
      },
    ];
  }
  let m = p.match(/^\/api\/v1\/incidents\/([^/]+)\/notes$/);
  if (m) return [200, { notes: notes.filter((n) => n.incident_id === m[1]) }];
  if (p === "/api/v1/approvals") return [200, { approvals: approvalsPending }];
  if (p === "/api/v1/approvals/decided")
    return [200, { approvals: approvalsDecided }];
  if (p === "/api/v1/devices") return [200, { devices }];
  if (p === "/api/v1/devices/quarantined")
    return [200, { devices: [devices[4]] }];
  m = p.match(/^\/api\/v1\/devices\/([^/]+)$/);
  if (m) {
    const device = devices.find((d) => d.ID === m[1]);
    return device
      ? [200, { device, live_certificates: 1 }]
      : [404, { error: "no such device" }];
  }
  if (p === "/api/v1/events/removable") return [200, removable];
  if (p === "/api/v1/events") {
    let rows = events;
    const since = q.get("since");
    const before = q.get("before");
    const incidentId = q.get("incident_id");
    const channel = q.get("channel");
    const verdict = q.get("verdict");
    const minRisk = Number(q.get("min_risk") ?? 0);
    if (since) rows = rows.filter((e) => e.occurred_at >= since);
    if (before) rows = rows.filter((e) => e.occurred_at < before);
    if (incidentId) rows = rows.filter((e) => e.incident_id === incidentId);
    if (channel) rows = rows.filter((e) => e.channel === channel);
    if (verdict) rows = rows.filter((e) => e.verdict === verdict);
    if (minRisk) rows = rows.filter((e) => e.risk_score >= minRisk);
    const limit = Number(q.get("limit") ?? 100);
    const page = rows.slice(0, limit);
    const next = rows.length > limit ? page.at(-1).occurred_at : undefined;
    return [200, { events: page, next_before: next }];
  }
  if (p === "/api/v1/rollouts") return [200, rollout];
  if (p === "/api/v1/workspaces") return [200, { workspaces }];
  if (p === "/api/v1/me/notifications") {
    const rows = q.get("unread")
      ? notifications.filter((n) => !n.read_at)
      : notifications;
    const limit = Number(q.get("limit") ?? 50);
    return [
      200,
      {
        notifications: rows.slice(0, limit),
        unread: notifications.filter((n) => !n.read_at).length,
      },
    ];
  }
  if (p === "/api/v1/users") return [200, { users }];
  if (p === "/api/v1/invitations") return [200, { invitations }];
  if (p === "/api/v1/auth/oidc/config") return [200, oidcConfig];
  if (p === "/api/v1/account") return [200, account];
  if (p === "/api/v1/status") return [200, platformStatus];
  if (p === "/api/v1/onboarding") return [200, onboarding];
  return [404, { error: `mock: no fixture for ${method} ${p}` }];
}

const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".map": "application/json",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".woff2": "font/woff2",
  ".woff": "font/woff",
  ".ico": "image/x-icon",
};

async function serveStatic(url, res) {
  const rel = normalize(decodeURIComponent(url.pathname)).replace(
    /^(\.\.[/\\])+/,
    "",
  );
  let file = join(DIST, rel);
  try {
    const s = await stat(file);
    if (s.isDirectory()) file = join(file, "index.html");
  } catch {
    // Any route the app owns falls back to the shell, as the Go server does.
    file = join(DIST, "index.html");
  }
  try {
    const body = await readFile(file);
    res.writeHead(200, {
      "Content-Type": TYPES[extname(file)] ?? "application/octet-stream",
    });
    res.end(body);
  } catch {
    res.writeHead(404, { "Content-Type": "text/plain" });
    res.end("not built: run npm run build first");
  }
}

createServer(async (req, res) => {
  const url = new URL(req.url, `http://127.0.0.1:${PORT}`);
  if (url.pathname.startsWith("/api/")) {
    const [status, body] = api(req.method, url);
    if (status === 204) {
      res.writeHead(204);
      res.end();
      return;
    }
    res.writeHead(status, { "Content-Type": "application/json" });
    res.end(JSON.stringify(body));
    return;
  }
  await serveStatic(url, res);
}).listen(PORT, "127.0.0.1", () => {
  console.log(`mock console at http://127.0.0.1:${PORT} (role ${ROLE})`);
});
