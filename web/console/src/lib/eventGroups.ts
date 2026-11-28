import type { EventRow } from "./api";

/*
 * The "Group repeats" fold (events.md §4.3) and the outcome chip (its
 * §4.4), as plain functions. The grouping is a client fold over the
 * already-loaded page (GA12 is the server-side version); the outcome is
 * the verdict's own word, made truthful by whether the device enforced.
 */

export interface RepeatGroup {
  /** The representative event: the most recent of the run. */
  rep: EventRow;
  /** Every event in the run, newest first. Length 1 for non-repeats. */
  events: EventRow[];
}

/**
 * A repeat's key: the same file, to the same destination, on the same
 * device. A different device doing the same thing is a different fact, so
 * the device is in the key; the operation is not (create-then-modify of
 * the same file in the same hour is one run).
 */
export function repeatKey(e: EventRow): string {
  return [
    e.device_id,
    e.channel,
    e.object_path ?? "",
    e.destination_kind ?? "",
    e.destination_detail ?? "",
  ].join("\u0000");
}

/** Two repeats fold when each is within this of its neighbour: the same
 *  rule the server folds by (store.RepeatWindow). Gap-based, so a burst
 *  that crosses a clock hour (10:52 to 11:02) stays one line (RA1). */
export const REPEAT_WINDOW_MS = 3_600_000;

/**
 * Fold a loaded page of events into repeat groups, newest group first: the
 * same key, each event within REPEAT_WINDOW_MS of the previous one.
 * Pure: the caller passes the page (newest first, as the API returns it).
 */
export function groupRepeats(
  events: readonly EventRow[],
  opts: {
    /** Keep events with a different outcome apart: a warn and a block of
     *  the same file are two facts, and one line would show only one. */
    splitOutcome?: boolean;
  } = {},
): RepeatGroup[] {
  const open = new Map<string, { group: RepeatGroup; oldest: number }>();
  const groups: RepeatGroup[] = [];
  const sorted = [...events].sort(
    (a, b) => new Date(b.occurred_at).getTime() - new Date(a.occurred_at).getTime(),
  );
  for (const e of sorted) {
    const k =
      repeatKey(e) +
      (opts.splitOutcome ? `\u0000${e.verdict}\u0000${e.enforced}` : "");
    const at = new Date(e.occurred_at).getTime();
    const cur = open.get(k);
    if (cur && cur.oldest - at <= REPEAT_WINDOW_MS) {
      cur.group.events.push(e);
      cur.oldest = at;
    } else {
      const group = { rep: e, events: [e] };
      groups.push(group);
      open.set(k, { group, oldest: at });
    }
  }
  // Built newest-first, so the groups are already ordered by their newest
  // member.
  return groups;
}

/**
 * The footer line of an expanded group: "6 occurrences between 10:02 and
 * 10:09". Null for a lone event (nothing to span).
 */
export function groupSpan(g: RepeatGroup): string | null {
  if (g.events.length < 2) return null;
  const t = (iso: string) => {
    const d = new Date(iso);
    return `${String(d.getHours()).padStart(2, "0")}:${String(
      d.getMinutes(),
    ).padStart(2, "0")}`;
  };
  // g.events is newest-first: first = oldest, last = newest.
  const last = g.events[g.events.length - 1];
  const first = g.events[0];
  if (!last || !first) return "";
  return `${g.events.length} occurrences between ${t(
    last.occurred_at,
  )} and ${t(first.occurred_at)}`;
}

/* --- The outcome chip ----------------------------------------------------- */

export interface OutcomeLabel {
  label: string;
  tone: "danger" | "warning" | "info" | "neutral";
}

/**
 * What the endpoint actually did. The verdict is the policy's word;
 * `enforced` is the fact. A "block" verdict on a monitor-only device is a
 * would-block, and printing "Blocked" for it is the one lie this column
 * must never tell (the existing rows say exactly this with "block
 * (monitored)").
 */
export function outcomeLabel(
  e: Pick<EventRow, "verdict" | "enforced">,
): OutcomeLabel {
  if (e.verdict === "block" || e.verdict === "quarantine")
    return e.enforced
      ? { label: "Blocked", tone: "danger" }
      : { label: "Would block", tone: "danger" };
  if (e.verdict === "warn") return { label: "Warned", tone: "warning" };
  if (e.verdict === "justify" || e.verdict === "approve")
    return { label: "Asked a reason", tone: "info" };
  if (e.verdict === "encrypt")
    return { label: "Encrypted", tone: "neutral" };
  if (e.verdict === "allow") return { label: "Logged", tone: "neutral" };
  // An unknown verdict is data, not a gap: print it, neutrally.
  return { label: e.verdict, tone: "neutral" };
}
