/**
 * "Decided this week", one definition for the Overview KPI and the Requests
 * band, so the two figures always agree: requests approved or denied since
 * Monday 00:00 local time. An expiry is nobody's decision, and a withdrawn
 * request was taken back by the person who asked, so neither counts.
 */

/** Monday 00:00 local time of the week `now` falls in, in ms. */
export function startOfWeek(now: Date = new Date()): number {
  const monday = new Date(now);
  const dow = (monday.getDay() + 6) % 7; // Monday = 0
  monday.setHours(0, 0, 0, 0);
  monday.setDate(monday.getDate() - dow);
  return monday.getTime();
}

/** Whether a request's outcome was a person's decision: approved or denied. */
export function isDecision(status: string | undefined): boolean {
  return status === "approved" || status === "denied";
}

/** The rows approved or denied this calendar week (since Monday, local). */
export function decidedThisWeek<
  T extends { status?: string; decided_at?: string | null },
>(rows: readonly T[], now: Date = new Date()): T[] {
  const from = startOfWeek(now);
  return rows.filter(
    (r) =>
      isDecision(r.status) &&
      !!r.decided_at &&
      new Date(r.decided_at).getTime() >= from,
  );
}
