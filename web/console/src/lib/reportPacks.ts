import type {
  ReportCadence,
  ReportPack,
  ReportScheduleInput,
  RetentionClass,
} from "./api";

/**
 * The rules behind Reports › Report packs, Settings › Data retention and the
 * DSAR summary download, as plain functions the tests call without
 * rendering.
 */

/** YYYY-MM-DD for a Date, in UTC: the server files packs under UTC dates. */
export function isoDate(d: Date): string {
  return d.toISOString().slice(0, 10);
}

/** The default period for an on-demand pack: the last 30 days to today. */
export function defaultPeriod(now: Date = new Date()): {
  from: string;
  to: string;
} {
  const from = new Date(now.getTime() - 29 * 24 * 60 * 60 * 1000);
  return { from: isoDate(from), to: isoDate(now) };
}

/** Why an on-demand request cannot be sent yet, or undefined. */
export function generateProblem(
  frameworkIDs: readonly string[],
  from: string,
  to: string,
): string | undefined {
  if (frameworkIDs.length === 0) return "Choose at least one framework.";
  if (!/^\d{4}-\d{2}-\d{2}$/.test(from) || !/^\d{4}-\d{2}-\d{2}$/.test(to))
    return "Choose both dates.";
  if (from > to) return "The period must start before it ends.";
  return undefined;
}

export const CADENCE_LABEL: Record<ReportCadence, string> = {
  weekly: "Weekly",
  monthly: "Monthly",
  quarterly: "Quarterly",
};

/** Splits a typed recipient list on commas, semicolons and whitespace. */
export function parseRecipients(text: string): string[] {
  return text
    .split(/[\s,;]+/)
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
}

const EMAIL = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;

/** Why a schedule cannot be saved yet, or undefined. */
export function scheduleProblem(s: ReportScheduleInput): string | undefined {
  if (!s.name.trim()) return "Give the schedule a name.";
  if (s.framework_ids.length === 0) return "Choose at least one framework.";
  if (
    (s.delivery === "email" || s.delivery === "link") &&
    s.recipients.length === 0
  )
    return "Email delivery needs at least one recipient.";
  const bad = s.recipients.find((r) => !EMAIL.test(r));
  if (bad) return `${bad} is not an email address.`;
  if (s.recipients.length > 20) return "At most 20 recipients.";
  return undefined;
}

/** "Schedule: Monthly RBI" for a scheduled pack, the person otherwise. */
export function packAuthor(p: ReportPack): string {
  if (p.trigger === "scheduled")
    return p.schedule_name ? `Schedule: ${p.schedule_name}` : "Schedule";
  return p.generated_by_email || "—";
}

/** What happened to a pack's email, in one line. */
export function packDelivery(p: ReportPack): string {
  if (p.email_error) return `Email failed: ${p.email_error}`;
  const to = p.emailed_to ?? [];
  if (to.length > 0) return `Emailed to ${to.join(", ")}`;
  return "Saved for download";
}

export function packDownloadURL(id: string): string {
  return `/api/v1/report-packs/${encodeURIComponent(id)}/pdf`;
}

/** A number of days as the retention table reads it. */
export function daysLabel(days: number | null | undefined): string {
  if (days === null || days === undefined) return "Kept indefinitely";
  if (days % 365 === 0 && days >= 365) {
    const y = days / 365;
    return `${days} days (${y} year${y === 1 ? "" : "s"})`;
  }
  return `${days} days`;
}

/** The plan cap as the retention table reads it: 0 is no cap. */
export function capLabel(capDays: number): string {
  return capDays > 0 ? `${capDays} days` : "No cap";
}

/** Whether a class's own setting is cut short by the plan. */
export function cappedByPlan(c: RetentionClass): boolean {
  const asked = c.set_days ?? c.default_days;
  return (
    c.plan_cap_days > 0 &&
    asked !== null &&
    c.effective_days !== null &&
    c.effective_days < asked
  );
}

/** Saves text as a file in the browser. */
export function saveText(name: string, text: string, type = "text/plain") {
  const blob = new Blob([text], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}
