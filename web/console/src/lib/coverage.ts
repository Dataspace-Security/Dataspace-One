import { request } from "./api";

/**
 * Device protection, "what applies here" and coverage gaps.
 *
 * The server derives every gap (internal/server/coverage) so the device page,
 * the Devices filter, Home's "Needs you" and the alert sweep can never
 * disagree about which devices have one. This file turns the server's facts
 * into the words the device page shows: one line per thing an admin can check,
 * each with a "how to fix" when it is not right.
 *
 * Every fact here is something an agent reports about itself. Nothing on
 * these pages says what a person did on a machine.
 */

/* --- Types: mirror internal/server/api/device_coverage.go ---------------- */

export type GapKind =
  | "silent"
  | "extension_missing"
  | "user_mode"
  | "insecure_transport"
  | "content_rejected"
  | "cannot_block"
  | "platform_cannot_block"
  | "ocr_unavailable"
  | "unchecked_activity"
  | "identity_copied"
  | "missed_checkins"
  | "unsupported_agent"
  | "slow_decisions"
  | "cloned"
  | "av_exclusion_missing";

export interface CoverageGap {
  kind: GapKind;
  /** "info" is a fact worth showing, not a problem: never alerted on, and
   *  it does not make a device one "with gaps" (OCR unavailable). */
  severity: "critical" | "warning" | "info";
  title: string;
  detail: string;
  fix: string;
}

export interface AppliedPolicy {
  id: string;
  name: string;
  version: number;
  severity?: string;
  stage: "simulate" | "notify" | "enforce";
  verdict: string;
  intended_verdict?: string;
  channels: string[];
  data_types: string[];
  scope: string;
  inherited?: boolean;
  applies: "yes" | "conditional" | "no";
  reasons?: string[];
}

export interface DeviceProtection {
  device: {
    id: string;
    hostname: string;
    os: string;
    os_version?: string;
    agent_version?: string;
    device_group_id?: string;
    device_group_name?: string;
    retired: boolean;
    quarantined: boolean;
  };
  policy: {
    running: number;
    due: number;
    latest: number;
    scope: string;
    inherited?: boolean;
    ring: number;
    ring_name: string;
    waiting_on_ring: boolean;
    rolling?: { version: number; ring: number; ring_name: string };
  };
  enforcement: {
    mode: string;
    hook_attached: boolean;
    can_block: boolean;
    platform_note?: string;
    emergency_stop: boolean;
  };
  extension: {
    reporting: boolean;
    browsers: string[];
    inventory_reported: boolean;
    /** What the agent found set up for the extension; absent from older
     *  agents. Browsers are "chrome", "edge", "chromium", "brave". */
    install?: {
      policy?: string[];
      native_host?: string[];
      /** Windows: "yes" or "no" for domain/Entra/MDM/CBCM-managed. */
      managed?: string;
      user_scope?: boolean;
    };
  };
  content: { running: number; distributing: number; rejected: boolean };
  health: {
    reported: boolean;
    last_seen_at: string | null;
    enrolled_at: string;
    spool_depth: number;
    spool_bytes: number;
    events_dropped: number;
    /** The agent refused the last event. Queued events are still on disk. */
    spool_blocked?: boolean;
    crashes: number;
    verdict_timeouts: number;
    /** Loss counters since the agent started (0403). Absent on an older
     *  server. */
    eval_errors?: number;
    spool_write_failures?: number;
    watch_overflows?: number;
    verdict_fail_open?: number;
    browser_missed?: number;
    user_mode: boolean;
    insecure_transport: boolean;
    /** Whether tesseract was found to read scanned images and image-only
     *  PDFs; absent from agents that do not report it. */
    ocr?: "available" | "unavailable";
    /** Antivirus and EDR products the agent found (Rule 22), with whether
     *  each excludes DSS One where the agent can tell. */
    security_products?: {
      id: string;
      name: string;
      running?: boolean;
      exclusions: "ok" | "missing" | "unknown";
      missing?: string[];
    }[];
  };
  gaps: CoverageGap[];
  silent_hours: number;
  applies: {
    bundle_version: number;
    source: "running" | "due" | "none";
    contents_recorded: boolean;
    scope?: string;
    inherited?: boolean;
    policies: AppliedPolicy[];
  };
}

export interface CoverageList {
  silent_hours: number;
  live: number;
  with_gaps: number;
  by_kind: Partial<Record<GapKind, number>>;
  devices: {
    device_id: string;
    hostname: string;
    os: string;
    gaps: CoverageGap[];
  }[];
}

export interface MemberPolicies {
  user_id: string;
  email: string;
  names_person: AppliedPolicy[];
  scopes: {
    scope: string;
    device_group_id?: string;
    bundle_version: number;
    contents_recorded: boolean;
    policies: AppliedPolicy[];
  }[];
}

export const coverageApi = {
  deviceProtection: (deviceID: string) =>
    request<DeviceProtection>(`/api/v1/devices/${deviceID}/protection`),
  coverageGaps: () => request<CoverageList>("/api/v1/devices/coverage"),
  memberPolicies: (userID: string) =>
    request<MemberPolicies>(`/api/v1/members/${userID}/policies`),
  coverageSettings: () =>
    request<{
      silent_hours: number;
      updated_at?: string;
      /** The tenant's minimum supported agent version, "" for none. */
      min_agent_version?: string;
      /** The platform operator's floor, "" for none. */
      platform_min_agent_version?: string;
      /** The newer of the two: agents below it are "unsupported". */
      effective_min_agent_version?: string;
    }>("/api/v1/coverage/settings"),
  setCoverageSettings: (silentHours: number) =>
    request<{ silent_hours: number }>("/api/v1/coverage/settings", {
      method: "PUT",
      body: JSON.stringify({ silent_hours: silentHours }),
    }),
};

/* --- Gaps --------------------------------------------------------------- */

const GAP_LABELS: Record<GapKind, string> = {
  silent: "not checking in",
  extension_missing: "no browser extension",
  user_mode: "user-mode install",
  insecure_transport: "insecure transport",
  content_rejected: "refused content",
  cannot_block: "cannot block",
  platform_cannot_block: "macOS cannot block",
  ocr_unavailable: "OCR unavailable",
  unchecked_activity: "unchecked activity",
  identity_copied: "identity copied",
  missed_checkins: "missed check-ins",
  unsupported_agent: "unsupported agent",
  slow_decisions: "slow decisions",
  cloned: "cloned",
  av_exclusion_missing: "antivirus not excluding DSS One",
};

/** A gap kind in two or three words, for a chip or a count. */
export function gapLabel(kind: string): string {
  return GAP_LABELS[kind as GapKind] ?? kind.replace(/_/g, " ");
}

/** The ids of the devices that have at least one gap. */
export function gappedIds(list?: CoverageList): Set<string> {
  return new Set((list?.devices ?? []).map((d) => d.device_id));
}

/** "3 no browser extension, 1 cannot block": the kinds, biggest first. */
export function gapBreakdown(list: CoverageList, max = 3): string {
  const parts = Object.entries(list.by_kind)
    .filter(([, n]) => (n ?? 0) > 0)
    .sort(([a, x], [b, y]) => (y ?? 0) - (x ?? 0) || a.localeCompare(b))
    .map(([kind, n]) => `${n} ${gapLabel(kind)}`);
  if (parts.length <= max) return parts.join(", ");
  return `${parts.slice(0, max).join(", ")} and ${parts.length - max} more`;
}

/* --- The device page's checklist ---------------------------------------- */

export type ItemTone = "good" | "warning" | "critical" | "neutral";

export interface ProtectionItem {
  key: string;
  /** What is being checked, in plain words. */
  label: string;
  /** Its state on this device. */
  value: string;
  tone: ItemTone;
  /** A sentence more, when the value needs one. */
  note?: string;
  /** What to do, when it is not right. */
  fix?: string;
}

const HOUR_MS = 60 * 60 * 1000;

function sinceWords(ms: number): string {
  const minutes = Math.round(ms / 60_000);
  if (minutes < 2) return "just now";
  if (minutes < 120) return `${minutes} minutes ago`;
  const hours = Math.round(ms / HOUR_MS);
  if (hours < 48) return `${hours} hours ago`;
  return `${Math.round(hours / 24)} days ago`;
}

function gapFix(p: DeviceProtection, kind: GapKind): string | undefined {
  return p.gaps.find((g) => g.kind === kind)?.fix;
}

function policyItem(p: DeviceProtection): ProtectionItem {
  const { running, due, latest, waiting_on_ring, ring_name, scope } = p.policy;
  const label = "Policy version";
  const scopeWords = p.policy.inherited
    ? `${scope}, inherited by ${p.device.device_group_name ?? "its group"}`
    : scope;
  if (latest <= 0)
    return {
      key: "policy",
      label,
      value: "Nothing published",
      tone: "neutral",
      note: `No policy bundle has been published for ${scopeWords}.`,
      fix: "Switch on a policy and publish it from Policies.",
    };
  if (running <= 0)
    return {
      key: "policy",
      label,
      value: due > 0 ? `None yet, v${due} due` : "None yet",
      tone: "warning",
      note:
        due > 0
          ? `It has not reported running a bundle. v${due} is waiting for its next check-in.`
          : `v${latest} is in a rollout that has not reached the ${ring_name} ring.`,
      fix:
        due > 0
          ? "Check the agent is running and can reach this server."
          : "Promote the rollout on Rollout, or wait for it to widen.",
    };
  if (running >= latest)
    return {
      key: "policy",
      label,
      value: `v${running}, the latest`,
      tone: "good",
      note: `From ${scopeWords}. This is the last bundle offered to it.`,
    };
  if (waiting_on_ring && running >= due)
    return {
      key: "policy",
      label,
      value: `v${running}, v${latest} waiting on its ring`,
      tone: "neutral",
      note: `v${latest} is still rolling out and has not reached the ${ring_name} ring. This device keeps v${running} until it does.`,
      fix: "Nothing to fix. Promote the rollout on Rollout to deliver it sooner.",
    };
  return {
    key: "policy",
    label,
    value: `v${running}, behind v${due}`,
    tone: "warning",
    note: `v${due} is available to it and has not been picked up.`,
    fix: "It picks up the latest on its next check-in. If it has checked in since, restart the agent.",
  };
}

function enforcementItem(p: DeviceProtection): ProtectionItem {
  const e = p.enforcement;
  const label = "Can it block?";
  if (e.mode !== "enforce")
    return {
      key: "enforcement",
      label,
      value: "Monitor mode: records only",
      tone: "neutral",
      note: "It records what each policy would do and blocks nothing.",
      fix: e.platform_note
        ? undefined
        : "Set the device to enforce when its policies have proved themselves in Simulate.",
    };
  if (e.emergency_stop)
    return {
      key: "enforcement",
      label,
      value: "No: the emergency stop is engaged",
      tone: "critical",
      note: "Nothing is blocked anywhere while the stop is engaged.",
      fix: "Release the emergency stop on Rollout once it is safe.",
    };
  if (e.can_block)
    return {
      key: "enforcement",
      label,
      value: "Yes: enforcing, hook attached",
      tone: "good",
    };
  const platform = p.gaps.find((g) => g.kind === "platform_cannot_block");
  if (platform)
    return {
      key: "enforcement",
      label,
      value: "No: macOS cannot block yet",
      tone: "warning",
      note: e.platform_note,
      fix: platform.fix,
    };
  return {
    key: "enforcement",
    label,
    value: "No: set to enforce, no hook attached",
    tone: "critical",
    note: "File and USB operations go ahead and are only recorded. Browser uploads and pastes can still be stopped through the extension.",
    fix: gapFix(p, "cannot_block"),
  };
}

const BROWSER_NAMES: Record<string, string> = {
  chrome: "Chrome",
  edge: "Edge",
  chromium: "Chromium",
  brave: "Brave",
};

function browserList(names: string[] | undefined): string {
  const words = (names ?? []).map((n) => BROWSER_NAMES[n] ?? n);
  if (words.length === 0) return "none";
  if (words.length === 1) return words[0]!;
  return `${words.slice(0, -1).join(", ")} and ${words[words.length - 1]}`;
}

/**
 * "Install policy: Chrome and Edge. Native host: Brave, Chrome, Chromium and
 * Edge." What the agent found set up, or undefined when it has not said.
 */
export function extensionInstallWords(p: DeviceProtection): string | undefined {
  const i = p.extension.install;
  if (!i) return undefined;
  const policy = i.user_scope
    ? "none (a per-user install cannot write it)"
    : browserList(i.policy);
  return `Install policy: ${policy}. Native host: ${browserList(i.native_host)}.`;
}

function extensionItem(p: DeviceProtection): ProtectionItem {
  const x = p.extension;
  const label = "Browser extension";
  const setup = extensionInstallWords(p);
  if (x.reporting)
    return {
      key: "extension",
      label,
      value: "Reporting",
      tone: "good",
      note: setup,
    };
  const fix = gapFix(p, "extension_missing");
  if (!fix && x.inventory_reported && x.browsers.length === 0)
    return {
      key: "extension",
      label,
      value: "No browser installed",
      tone: "neutral",
      note: "Its software inventory lists no web browser, so there is nothing to put the extension in.",
    };
  return {
    key: "extension",
    label,
    value: "Not reporting",
    tone: "warning",
    note: [
      "Uploads and pastes in the browser are not inspected on this machine.",
      setup,
    ]
      .filter(Boolean)
      .join(" "),
    fix:
      fix ??
      "Install the DSS ONE extension in every browser on the machine, by group policy or MDM.",
  };
}

function contentItem(p: DeviceProtection): ProtectionItem {
  const c = p.content;
  const label = "Detection content";
  if (c.rejected)
    return {
      key: "content",
      label,
      value: "Refused the pack, running built-in",
      tone: "critical",
      fix: gapFix(p, "content_rejected"),
    };
  if (c.distributing === 0)
    return { key: "content", label, value: "Built-in detectors", tone: "good" };
  if (c.running === c.distributing)
    return { key: "content", label, value: `v${c.running}`, tone: "good" };
  return {
    key: "content",
    label,
    value: `${c.running > 0 ? `v${c.running}` : "Built-in"}, behind v${c.distributing}`,
    tone: "warning",
    fix: "It fetches the current pack on its next check-in. If it has checked in since, restart the agent.",
  };
}

function checkInItem(p: DeviceProtection, now: Date): ProtectionItem {
  const label = "Last check-in";
  const silent = p.gaps.find((g) => g.kind === "silent");
  if (!p.health.last_seen_at)
    return {
      key: "checkin",
      label,
      value: "Never",
      tone: silent ? "warning" : "neutral",
      note: silent
        ? silent.detail
        : "Enrolled recently; it appears here on its first check-in.",
      fix: silent?.fix,
    };
  const ago = now.getTime() - new Date(p.health.last_seen_at).getTime();
  return {
    key: "checkin",
    label,
    value: sinceWords(ago),
    tone: silent ? "warning" : "good",
    note: silent
      ? `Longer than the ${p.silent_hours}-hour limit. ${silent.detail}`
      : undefined,
    fix: silent?.fix,
  };
}

function deliveryItem(p: DeviceProtection): ProtectionItem {
  const h = p.health;
  const label = "Event delivery";
  if (h.events_dropped > 0)
    return {
      key: "delivery",
      label,
      value: `${h.events_dropped.toLocaleString()} events lost`,
      tone: "critical",
      note: "Discarded when its spool filled. Block and quarantine records are never discarded, so what is missing is telemetry.",
      fix: "Check the machine can reach this server; the spool fills when it cannot. The count stops growing once it drains.",
    };
  if (h.spool_blocked)
    return {
      key: "delivery",
      label,
      value: `${h.spool_depth.toLocaleString()} queued, cannot accept another`,
      tone: "warning",
      note: "The spool is full of events that must be kept. The last event was refused. Nothing was deleted to make the number smaller.",
      fix: "Check the machine can reach this server so the queued events can leave.",
    };
  if (h.spool_depth > 0)
    return {
      key: "delivery",
      label,
      value: `${h.spool_depth.toLocaleString()} queued`,
      tone: "warning",
      note: "Held on the machine until it can deliver. Normal for a laptop that was offline.",
      fix: "Nothing to do unless it keeps growing; then check the machine can reach this server.",
    };
  return { key: "delivery", label, value: "Delivered", tone: "good" };
}

function stabilityItem(p: DeviceProtection): ProtectionItem {
  const { crashes, verdict_timeouts } = p.health;
  const label = "Agent stability";
  const unchecked = p.gaps.find((g) => g.kind === "unchecked_activity");
  if (unchecked)
    return {
      key: "stability",
      label,
      value: unchecked.title,
      tone: "warning",
      note: unchecked.detail,
      fix: unchecked.fix,
    };
  if (crashes === 0 && verdict_timeouts === 0)
    return {
      key: "stability",
      label,
      value: "No crashes or timeouts",
      tone: "good",
    };
  const parts = [];
  if (crashes > 0)
    parts.push(`${crashes} crash${crashes === 1 ? "" : "es"} recovered`);
  if (verdict_timeouts > 0)
    parts.push(
      `${verdict_timeouts} decision timeout${verdict_timeouts === 1 ? "" : "s"}`,
    );
  return {
    key: "stability",
    label,
    value: parts.join(", "),
    tone: "warning",
    note:
      verdict_timeouts > 0
        ? "A timeout means the agent took too long to decide and let the operation through."
        : undefined,
    fix: "Usually a heavily loaded machine. If it keeps rising, collect the agent log and contact support.",
  };
}

function installItem(p: DeviceProtection): ProtectionItem {
  const label = "Installation";
  if (p.health.insecure_transport)
    return {
      key: "install",
      label,
      value: "Not verifying this server's certificate",
      tone: "critical",
      fix: gapFix(p, "insecure_transport"),
    };
  if (p.health.user_mode)
    return {
      key: "install",
      label,
      value: "For one user only",
      tone: "warning",
      note: "Runs only while that person is signed in, and they can stop it.",
      fix: gapFix(p, "user_mode"),
    };
  return {
    key: "install",
    label,
    value: "System service, verified connection",
    tone: "good",
  };
}

/**
 * The "Protection on this device" block: every thing an admin can check, in
 * the order they would check it. A device that never sent a health report
 * gets only the lines that do not depend on one.
 */
export function protectionItems(
  p: DeviceProtection,
  now: Date,
): ProtectionItem[] {
  // A retired device no longer checks in or takes policy: the facts stay,
  // and the advice for a live device ("retire it", "it picks up the latest on
  // its next check-in") goes.
  if (p.device.retired)
    return [checkInItem(p, now), policyItem(p)].map((i) => ({
      ...i,
      tone: "neutral" as const,
      note: undefined,
      fix: undefined,
    }));
  const items = [checkInItem(p, now), policyItem(p)];
  if (!p.health.reported) return items;
  return [
    ...items,
    enforcementItem(p),
    extensionItem(p),
    contentItem(p),
    deliveryItem(p),
    stabilityItem(p),
    installItem(p),
    ...ocrItem(p),
    ...securityProductsItem(p),
  ];
}

/** Antivirus and EDR on the device (Rule 22): shown only once the agent says. */
function securityProductsItem(p: DeviceProtection): ProtectionItem[] {
  const list = p.health.security_products;
  if (!list) return [];
  if (list.length === 0)
    return [
      {
        key: "security_products",
        label: "Antivirus and EDR",
        value: "None found",
        tone: "neutral",
        note: "The agent found no antivirus or EDR product it knows on this device.",
      },
    ];
  const missing = list.find((s) => s.exclusions === "missing");
  const names = list
    .map((s) => s.name + (s.running ? "" : " (not running)"))
    .join(", ");
  if (missing)
    return [
      {
        key: "security_products",
        label: "Antivirus and EDR",
        value: `${missing.name} does not exclude DSS One`,
        tone: "warning",
        note: `Found: ${names}. Not excluded: ${(missing.missing ?? []).join(", ") || "the agent's folders"}.`,
        fix: gapFix(p, "av_exclusion_missing"),
      },
    ];
  const ok = list.some((s) => s.exclusions === "ok");
  return [
    {
      key: "security_products",
      label: "Antivirus and EDR",
      value: names,
      tone: ok ? "good" : "neutral",
      note: ok
        ? "Microsoft Defender excludes the agent's folders."
        : "Their exclusions cannot be read from the device; the list to add is under Add devices, Antivirus and EDR exclusions.",
    },
  ];
}

/** Whether scanned images are read: shown only when the agent says. */
function ocrItem(p: DeviceProtection): ProtectionItem[] {
  const ocr = p.health.ocr;
  if (!ocr) return [];
  if (ocr === "available")
    return [
      {
        key: "ocr",
        label: "Scanned images (OCR)",
        value: "Read",
        tone: "good",
        note: "Text in images and image-only PDFs is read with tesseract and checked like any other text.",
      },
    ];
  return [
    {
      key: "ocr",
      label: "Scanned images (OCR)",
      value: "Not read",
      tone: "neutral",
      note: "Tesseract is not installed, so a photographed ID card or a scanned statement passes as an image.",
      fix: gapFix(p, "ocr_unavailable"),
    },
  ];
}

/** The one-line verdict at the top of the block. */
export function protectionHeadline(p: DeviceProtection): {
  label: string;
  tone: ItemTone;
} {
  if (p.device.retired) return { label: "Retired", tone: "neutral" };
  if (p.gaps.some((g) => g.severity === "critical"))
    return { label: "Not protected as shown", tone: "critical" };
  const problems = p.gaps.filter((g) => g.severity !== "info");
  if (problems.length > 0)
    return {
      label: `${problems.length} coverage gap${problems.length === 1 ? "" : "s"}`,
      tone: "warning",
    };
  if (!p.health.reported)
    return { label: "Waiting for first report", tone: "neutral" };
  return { label: "Protected", tone: "good" };
}

/* --- What applies here -------------------------------------------------- */

const CHANNEL_WORDS: Record<string, string> = {
  usb: "USB",
  print: "print",
  clipboard: "clipboard",
  browser_upload: "browser upload",
  email: "email",
  cloud_sync: "cloud sync",
  network_share: "network share",
  archive: "archive",
  screenshot: "screenshot",
  bluetooth: "Bluetooth",
  messaging: "messaging app",
  rdp: "Remote Desktop",
  file_transfer: "file transfer",
  ai_prompt: "AI prompt",
  ai_response: "AI response",
  fim: "file integrity",
  file: "files at rest",
  code_push: "code push",
  app_launch: "app launch",
};

/** "USB, browser upload" or "every channel". */
export function channelWords(channels: readonly string[]): string {
  if (channels.length === 0) return "every channel";
  return channels.map((c) => CHANNEL_WORDS[c] ?? c).join(", ");
}

/** What a rule does now, and what it will do once its stage allows. */
export function verdictWords(p: AppliedPolicy): string {
  const stage =
    p.stage === "simulate"
      ? "Simulate"
      : p.stage === "notify"
        ? "Notify"
        : "Enforce";
  if (p.intended_verdict && p.intended_verdict !== p.verdict)
    return `${stage}: ${p.verdict} now, ${p.intended_verdict} when enforced`;
  return `${stage}: ${p.verdict}`;
}

/** Why the rule reaches this device: its scope, and what narrows it. */
export function whyWords(p: AppliedPolicy): string {
  const scope =
    p.scope === "All devices"
      ? "Tenant-wide"
      : `Device group ${p.scope}${p.inherited ? " (inherited)" : ""}`;
  const reasons = p.reasons?.length ? ` · ${p.reasons.join("; ")}` : "";
  return scope + reasons;
}

/** Counts for the section heading. */
export function appliesCounts(policies: readonly AppliedPolicy[]): {
  yes: number;
  conditional: number;
  no: number;
} {
  const out = { yes: 0, conditional: 0, no: 0 };
  for (const p of policies) out[p.applies]++;
  return out;
}

/** The sentence above the list: which bundle it was read from, or why there
 *  is none, with what to do next. */
export function appliesIntro(p: DeviceProtection): string {
  const a = p.applies;
  if (a.source === "none")
    return p.policy.latest > 0
      ? `Nothing yet: it has not reported running a bundle, and v${p.policy.latest} has not reached the ${p.policy.ring_name} ring. Promote the rollout on Rollout or wait for it to widen.`
      : "Nothing yet: no policy has been published. Switch on a policy and publish it from Policies.";
  if (!a.contents_recorded)
    return `v${a.bundle_version} was published before bundle contents were recorded, so its policies cannot be listed. Publish again to record them.`;
  const from =
    a.source === "running"
      ? `v${a.bundle_version}, which it is running`
      : `v${a.bundle_version}, which it picks up on its next check-in`;
  const scope = a.inherited
    ? `${a.scope ?? "All devices"}, inherited by its group`
    : (a.scope ?? "All devices");
  if (a.policies.length === 0)
    return `${from} (${scope}) contains no policies. Switch on a policy and publish it from Policies.`;
  return `From ${from} (${scope}).`;
}
