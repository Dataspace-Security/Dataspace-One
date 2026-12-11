import type {
  ApprovalRequest,
  ChangeApproval,
  EnrollmentToken,
  Incident,
  RolloutRow,
  SIEMDestination,
  Summary,
  SummaryRange,
} from "./api";
import { gapBreakdown, type CoverageList } from "./coverage";
import { bucketStart as chartBucketStart } from "./activityChart";
import { displayUser, userContext } from "./people";
import { NOT_SEEN_DAYS } from "./home";
import { incidentIsOpen } from "./incidentLifecycle";
import { agentUpdateAvailable } from "./agentUpdate";
import { patchUpdatesWaiting } from "./patchLive";

/* --- Time range ----------------------------------------------------------- */

export const RANGES: readonly { value: SummaryRange; label: string }[] = [
  { value: "24h", label: "24 h" },
  { value: "7d", label: "7 d" },
  { value: "30d", label: "30 d" },
];

/** "last 24 hours", for a card title. */
export function rangeLabel(range: SummaryRange): string {
  switch (range) {
    case "7d":
      return "last 7 days";
    case "30d":
      return "last 30 days";
    default:
      return "last 24 hours";
  }
}

/** "Updated 12 s ago · polls every 30 s" -- the page's freshness stamp. */
export function updatedLabel(
  updatedAt: number | undefined,
  now: number,
  pollMs: number,
): string {
  const polls = `polls every ${Math.round(pollMs / 1000)} s`;
  if (updatedAt === undefined) return `Loading · ${polls}`;
  const seconds = Math.max(0, Math.round((now - updatedAt) / 1000));
  if (seconds < 5) return `Updated just now · ${polls}`;
  if (seconds < 60) return `Updated ${seconds} s ago · ${polls}`;
  return `Updated ${Math.round(seconds / 60)} min ago · ${polls}`;
}

/* --- Events trend --------------------------------------------------------- */

/**
 * The y-axis of the trend: a round number at or above the series' peak, and
 * its half, so the labels read as "200, 100, 0" rather than "212, 106, 0".
 * An empty or silent series still gets a scale, because the baseline and
 * gridline are drawn either way.
 */
export function seriesScale(series: readonly number[]): {
  max: number;
  half: number;
} {
  const peak = series.reduce((m, v) => (v > m ? v : m), 0);
  if (peak <= 0) return { max: 1, half: 0.5 };
  const magnitude = 10 ** Math.floor(Math.log10(peak));
  const unit = peak / magnitude;
  const nice = [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10].find((n) => unit <= n) ?? 10;
  const max = nice * magnitude;
  return { max, half: max / 2 };
}

/** SVG path for the series' line in a width × height box, y down. */
export function seriesPath(
  series: readonly number[],
  max: number,
  width: number,
  height: number,
): string {
  if (series.length === 0) return "";
  const step = series.length > 1 ? width / (series.length - 1) : 0;
  return series
    .map((v, i) => {
      const x = (i * step).toFixed(1);
      const y = (height - (Math.max(0, v) / max) * height).toFixed(1);
      return `${i === 0 ? "M" : "L"}${x} ${y}`;
    })
    .join(" ");
}

const WEEKDAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS = [
  "Jan",
  "Feb",
  "Mar",
  "Apr",
  "May",
  "Jun",
  "Jul",
  "Aug",
  "Sep",
  "Oct",
  "Nov",
  "Dec",
];

/** When bucket `index` of a `count`-long series starts: the chart's own
 *  helper (lib/activityChart.ts), whose last bucket is the current one. */
function bucketAt(
  range: SummaryRange,
  count: number,
  index: number,
  now: Date,
): Date {
  return chartBucketStart(range, index, count, now);
}

function bucketLabel(range: SummaryRange, at: Date): string {
  if (range === "24h") return `${String(at.getHours()).padStart(2, "0")}:00`;
  if (range === "7d") return WEEKDAYS[at.getDay()] ?? "";
  return `${at.getDate()} ${MONTHS[at.getMonth()] ?? ""}`;
}

/** The peak's name: the hour over a day; over a week or a month the day
 *  as the chart shows it ("Wed 25 Nov"), or "today" for the last bucket. */
function peakWhen(
  range: SummaryRange,
  count: number,
  index: number,
  now: Date,
): string {
  const at = bucketAt(range, count, index, now);
  if (range === "24h") return bucketLabel(range, at);
  if (index === count - 1) return "today";
  return `${WEEKDAYS[at.getDay()] ?? ""} ${at.getDate()} ${MONTHS[at.getMonth()] ?? ""}`;
}

/**
 * Four labels along the x-axis, at the start, quarter, half and three-quarter
 * marks; the caller prints "now" at the right-hand end. Hours over a day,
 * weekdays over a week, dates over a month.
 */
export function seriesTicks(
  range: SummaryRange,
  count: number,
  now: Date,
): string[] {
  if (count <= 0) return [];
  return [0, 0.25, 0.5, 0.75].map((f) =>
    bucketLabel(range, bucketAt(range, count, Math.floor(count * f), now)),
  );
}

/** "peak 09:00 · 212 events", or "no events" for a silent window. */
export function peakLabel(
  series: readonly number[],
  range: SummaryRange,
  now: Date,
): string {
  let best = -1;
  let at = 0;
  series.forEach((v, i) => {
    if (v > best) {
      best = v;
      at = i;
    }
  });
  if (best <= 0) return "no events";
  const when = peakWhen(range, series.length, at, now);
  return `peak ${when} · ${best.toLocaleString()} ${best === 1 ? "event" : "events"}`;
}

/** The chart's text alternative. */
export function seriesAlt(
  series: readonly number[],
  range: SummaryRange,
  now: Date,
): string {
  const unit = range === "24h" ? "Hourly" : "Daily";
  const total = series.reduce((s, v) => s + v, 0);
  return `${unit} events over the ${rangeLabel(range).replace(/^last /, "")}: ${total.toLocaleString()} in all, ${peakLabel(series, range, now)}`;
}

/* --- Needs you ------------------------------------------------------------ */

/** Days without a check-in after which the server flags a device as having
 *  lost contact (maintenance.StaleAfter). */
const STALE_DAYS = NOT_SEEN_DAYS;

/**
 * The coverage list without the devices that are not checking in (O6): a
 * silent device is its own row, and its other gaps are only as fresh as its
 * last heartbeat. Counts and the per-kind breakdown are recomputed over the
 * devices left, "info" gaps (OCR) never counting, as on the server.
 */
export function reportingGaps(list?: CoverageList): CoverageList | undefined {
  if (!list || !Array.isArray(list.devices)) return undefined;
  const devices = list.devices.filter(
    (d) =>
      !d.gaps.some((g) => g.kind === "silent") &&
      d.gaps.some((g) => g.severity !== "info"),
  );
  const by_kind: CoverageList["by_kind"] = {};
  for (const d of devices)
    for (const g of d.gaps)
      if (g.severity !== "info") by_kind[g.kind] = (by_kind[g.kind] ?? 0) + 1;
  return { ...list, devices, with_gaps: devices.length, by_kind };
}

export type NeedTone = "critical" | "serious" | "warning" | "info";

export interface NeedRow {
  key: string;
  tone: NeedTone;
  /** The pill: one or two words naming the state. */
  label: string;
  title: string;
  sub: string;
  href: string;
  action: string;
}

const TONE_ORDER: Record<NeedTone, number> = {
  critical: 0,
  serious: 1,
  warning: 2,
  info: 3,
};

function lateFor(ms: number): string {
  const minutes = Math.round(ms / 60_000);
  if (minutes < 60) return `${Math.max(minutes, 1)} min`;
  const hours = Math.round(minutes / 60);
  if (hours < 48) return `${hours} h`;
  return `${Math.round(hours / 24)} d`;
}

function plural(n: number, one: string, many: string): string {
  return `${n} ${n === 1 ? one : many}`;
}

/** A destination is failing when its last error is newer than its last success. */
export function siemFailing(d: SIEMDestination): boolean {
  if (!d.enabled || !d.last_error) return false;
  if (!d.last_ok_at) return true;
  if (!d.last_error_at) return false;
  return new Date(d.last_error_at).getTime() > new Date(d.last_ok_at).getTime();
}

/**
 * The strip at the top of the overview: everything that wants a decision,
 * worst first. Each row is derived only from what the page has already
 * loaded, so a feed that is missing (still loading, or refused) simply
 * contributes no row rather than a loading state of its own.
 */
export function needsYou(input: {
  summary: Pick<
    Summary,
    "incidents_overdue" | "devices" | "devices_seen_today"
  >;
  incidents?: readonly Incident[];
  tokens?: readonly EnrollmentToken[];
  rollout?: RolloutRow;
  siem?: readonly SIEMDestination[];
  /** Employees' exception requests still waiting (the pending queue). */
  exceptions?: readonly ApprovalRequest[];
  /** Change approvals still pending; the caller's own, and any the server
   *  says they may not approve, are left out. */
  changes?: readonly ChangeApproval[];
  /** The signed-in person, to leave out their own change requests. */
  selfId?: string;
  /** Every rollout still moving, to find the ones held for a decision. */
  rolling?: readonly RolloutRow[];
  /** Devices that check in but run an older policy version than the latest. */
  outdated?: number;
  /** The fleet's coverage gaps (GET /devices/coverage). */
  coverage?: CoverageList;
  /** Devices that lost contact 60+ days ago (the server's stale sweep): a
   *  subset of the silent devices, given their own row. */
  lostContact?: number;
  /** Removed with the uninstall code. Not part of the enrolled fleet. */
  uninstalled?: number;
  /** Taken out of service. Not protected, and not part of the enrolled fleet. */
  retired?: number;
  /** Switched-on policies: none means agents report and nothing is
   *  evaluated. */
  policiesEnabled?: number;
  /** The agent self-update status (GET /agent-update): a release the fleet
   *  has not been offered yet, or an approved patch still waiting, is an
   *  update the person should start. */
  agentUpdate?: import("./agentUpdate").AgentUpdateStatus;
  /** The Patcher's compliance figure, for the "patch updates waiting" row. */
  patchCompliance?: import("./patchLive").PatchCompliance;
  now: Date;
}): NeedRow[] {
  const rows: NeedRow[] = [];
  const nowMs = input.now.getTime();

  if (input.summary.incidents_overdue > 0) {
    const late = (input.incidents ?? [])
      .filter(
        (i) =>
          incidentIsOpen(i.status) &&
          i.sla_due_at &&
          new Date(i.sla_due_at).getTime() < nowMs,
      )
      .sort(
        (a, b) =>
          new Date(a.sla_due_at!).getTime() - new Date(b.sla_due_at!).getTime(),
      )
      .slice(0, 2)
      .map(
        (i) =>
          `${i.user_ref ? displayUser(i.user_ref, userContext(i, 200)).text : i.id.slice(0, 8)} (${lateFor(nowMs - new Date(i.sla_due_at!).getTime())})`,
      );
    rows.push({
      key: "overdue",
      tone: "critical",
      label: "Overdue",
      title: `${plural(input.summary.incidents_overdue, "incident", "incidents")} past SLA`,
      sub:
        late.length > 0
          ? late.join(", ")
          : "open past their SLA, still unresolved",
      // The overdue ones, whatever their status: the Incidents page opens
      // on "new", where an overdue incident under investigation is not.
      href: "/incidents?overdue=1",
      action: "Triage",
    });
  }

  for (const d of input.siem ?? []) {
    if (!siemFailing(d)) continue;
    rows.push({
      key: `siem:${d.name}`,
      tone: "critical",
      label: "Failing",
      title: `SIEM destination ${d.name}`,
      sub:
        (d.last_error ?? "failing") +
        (d.last_error_at
          ? ` · ${lateFor(nowMs - new Date(d.last_error_at).getTime())} ago`
          : ""),
      href: "/siem",
      action: "Fix",
    });
  }

  const exceptions = (input.exceptions ?? []).filter(
    (a) => a.status === "pending",
  );
  if (exceptions.length > 0) {
    rows.push({
      key: "exceptions",
      tone: "serious",
      label: "Waiting",
      title: `${plural(exceptions.length, "exception request", "exception requests")} from employees`,
      sub: exceptions
        .slice(0, 2)
        .map((a) =>
          a.actor_user
            ? displayUser(a.actor_user, userContext(a, 200)).text
            : a.channel,
        )
        .join(", "),
      href: "/requests",
      action: "Decide",
    });
  }

  // Only the ones this person may decide (D2): never their own, and not
  // those the server says they may not approve (a grant that would elevate
  // them, one filed with a token they minted).
  const changes = (input.changes ?? []).filter(
    (c) =>
      c.status === "pending" &&
      c.requested_by !== input.selfId &&
      c.may_approve !== false,
  );
  if (changes.length > 0) {
    rows.push({
      key: "changes",
      tone: "warning",
      label: "Second pair of eyes",
      title: `${plural(changes.length, "change waits", "changes wait")} for approval`,
      sub: changes
        .slice(0, 2)
        .map((c) => c.requested_by_email || c.action)
        .join(", "),
      href: "/requests?tab=changes",
      action: "Review",
    });
  }

  for (const r of input.rolling ?? []) {
    if (!r.held_at || r.status === "halted") continue;
    rows.push({
      key: `held:${r.id}`,
      tone: "warning",
      label: "Held",
      title: `Rollout v${r.bundle_version} held at the ${r.ring_name} ring`,
      sub: r.held_reason || "the impact gate wants a person to look",
      href: "/rollout",
      action: "Decide",
    });
  }

  if (input.rollout && input.rollout.status === "halted") {
    rows.push({
      key: "rollout",
      tone: "warning",
      label: "Held back",
      title: `Rollout v${input.rollout.bundle_version} at the ${input.rollout.ring_name} ring`,
      sub: input.rollout.halt_reason || "halted, waiting on a decision",
      href: "/rollout",
      action: "Decide",
    });
  }

  // Devices that report in but are not covered the way the console suggests.
  // Critical when any of them is worse off than shown -- set to enforce and
  // cannot block, redirectable, or refusing content. A device that is not
  // checking in is not a coverage gap (O6, round 4): it is the "Not
  // reporting" row below, and whatever else it last reported is as old as
  // its last heartbeat, so it is left out here rather than counted twice.
  const covered = reportingGaps(input.coverage);
  if (covered && covered.with_gaps > 0) {
    const critical = covered.devices.some((d) =>
      d.gaps.some((g) => g.severity === "critical"),
    );
    rows.push({
      key: "coverage",
      tone: critical ? "critical" : "warning",
      label: "Coverage gaps",
      title:
        covered.with_gaps === 1
          ? "1 device checking in has a coverage gap"
          : `${covered.with_gaps} devices checking in have coverage gaps`,
      sub: gapBreakdown(covered),
      href: "/devices?coverage=gaps",
      action: "Fix",
    });
  }

  // Silent devices, once each: those silent for under 60 days here, and the
  // ones the stale sweep flagged in their own row (O3: "lost contact", not
  // "quarantined" -- nothing isolated them).
  const lost = Math.max(0, input.lostContact ?? 0);
  const silent = Math.max(
    0,
    input.summary.devices - input.summary.devices_seen_today - lost,
  );
  if (input.summary.devices > 0 && silent > 0) {
    rows.push({
      key: "devices",
      tone: "warning",
      label: "Not reporting",
      title: `${plural(silent, "device has", "devices have")} not checked in today`,
      // "Running", not "enforcing": a fleet in Monitor mode blocks nothing
      // either way (O4).
      sub: "no heartbeat since yesterday; they keep the policy they last received",
      href: "/devices?status=offline",
      action: "Inspect",
    });
  }
  if (lost > 0) {
    rows.push({
      key: "lost-contact",
      tone: "warning",
      label: `Lost contact ${STALE_DAYS}+ days`,
      title: `${plural(lost, "device has", "devices have")} not checked in for ${STALE_DAYS} days or more`,
      sub: "not isolated: they keep the policy they last received, and count against protection until retired or back",
      href: "/devices?status=not_seen",
      action: "Inspect",
    });
  }
  const uninstalled = Math.max(0, input.uninstalled ?? 0);
  if (uninstalled > 0) {
    rows.push({
      key: "uninstalled",
      tone: "info",
      label: "Uninstalled",
      title: `${plural(uninstalled, "device was", "devices were")} uninstalled`,
      sub: "the agent was removed with the uninstall code and is not protected",
      href: "/devices?status=uninstalled",
      action: "Inspect",
    });
  }
  const retired = Math.max(0, input.retired ?? 0);
  if (retired > 0) {
    rows.push({
      key: "retired",
      tone: "info",
      label: "Retired",
      title: `${plural(retired, "device is", "devices are")} retired`,
      sub: "out of the fleet. A retired machine is not protected",
      href: "/devices?status=retired",
      action: "Inspect",
    });
  }

  if (input.policiesEnabled === 0) {
    rows.push({
      key: "no-policies",
      tone: "warning",
      label: "Nothing evaluated",
      title: "No policy is switched on",
      sub: "agents are reporting, but nothing is evaluated until a policy is on",
      href: "/policies",
      action: "Review & publish",
    });
  }

  // A new agent release the fleet is not yet offered (lib/agentUpdate's
  // shared decision, the same fact the banner asks with), or an approved
  // security patch the fleet still misses: both are "start the update"
  // decisions, next to the older-policy row below.
  const agentAvail = input.agentUpdate
    ? agentUpdateAvailable(input.agentUpdate)
    : undefined;
  if (agentAvail) {
    rows.push({
      key: "agent-update",
      tone: "info",
      label: "Update available",
      title: `Agent ${agentAvail.version} is available; the fleet is on ${agentAvail.current}`,
      sub: "start the update on Rollout; at standard speed it rolls through the rings on its own",
      href: "/rollout#agent-version",
      action: "Update the agents",
    });
  }
  const patchWaiting = patchUpdatesWaiting(input.patchCompliance);
  if (patchWaiting) {
    rows.push({
      key: "patch-update",
      tone: "info",
      label: "Patches waiting",
      title: patchWaiting,
      sub: "deploy the approved patches to the devices that still miss them",
      href: "/patches/needed",
      action: "Deploy the patches",
    });
  }

  if ((input.outdated ?? 0) > 0) {
    rows.push({
      key: "outdated",
      tone: "info",
      label: "Out of date",
      title: `${plural(input.outdated!, "device runs", "devices run")} an older policy version`,
      sub: "they pick up the latest on their next check-in, unless a rollout is holding them",
      href: "/devices",
      action: "Inspect",
    });
  }

  const pending = (input.tokens ?? []).filter(
    (t) => t.usable && t.uses < t.max_uses,
  );
  if (pending.length > 0) {
    const seats = pending.reduce((s, t) => s + (t.max_uses - t.uses), 0);
    rows.push({
      key: "enrollment",
      tone: "info",
      label: "Pending",
      title: `${plural(pending.length, "enrollment token", "enrollment tokens")} waiting to be used`,
      sub: `${plural(seats, "enrolment", "enrolments")} left on them · ${pending
        .slice(0, 2)
        .map((t) => t.label)
        .join(", ")}`,
      href: "/devices/add",
      action: "Review",
    });
  }

  return rows.sort((a, b) => TONE_ORDER[a.tone] - TONE_ORDER[b.tone]);
}
