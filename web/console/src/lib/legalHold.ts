import type { ErasureWithheld, LegalHold } from "./api";

/*
 * Every sentence the console says about a tenant legal hold, in one place.
 *
 * What a hold does, as the server implements it today (store.SetLegalHold,
 * retention.Sweeper, store.EraseSubjectDataBy):
 *
 *  - Retention: while a hold exists the sweep deletes nothing of the
 *    workspace -- events (linked to an incident or not), match evidence,
 *    employee reports, incidents and their notes, the event partitions
 *    holding its rows, and the log-archive copy. Expired sign-in sessions
 *    are still cleared.
 *  - Erasure requests (DSAR) are accepted and recorded, but erase nothing:
 *    every row of the person's that erasure would change (events, linked to
 *    an incident or not, incidents, incident notes, employee report
 *    comments, exception requests and grants, stricter blocks, tamper
 *    reports, clean-up tasks, remote sessions) is kept, and the erasure
 *    record lists what was kept, per category, with reason "legal_hold".
 *    Releasing the hold erases nothing by itself; a new erasure request
 *    after the release erases as usual.
 *
 * A hold is either for the whole workspace (everything above) or scoped
 * (gaps-p8, 0214) to named people and devices: then retention, evidence
 * expiry and erasure keep only what names those people or came from those
 * devices, and an erasure request is withheld when the hold names the
 * person, or a person or device one of their records relates to. Either scope keeps the log
 * archive whole, because its files are not per person.
 *
 * If the server changes what a hold keeps, change the sentences here and
 * nowhere else.
 */

/** The info banner on Retention and Incidents while a hold is on. */
export const LEGAL_HOLD_BANNER =
  "A legal hold is on: retention deletes nothing in this workspace until an owner releases it.";

/** What the hold stops, under the card's title. */
export const LEGAL_HOLD_COVERS =
  "While a hold is on, retention deletes none of the events, match evidence, employee reports, incidents or incident notes it covers, whatever their windows say. Expired sign-in sessions are still cleared.";

/** What the hold does to erasure requests. */
export const LEGAL_HOLD_ERASURE =
  "Erasure requests for anyone a hold covers erase nothing: everything of the person's is kept and the request is recorded. Once the hold is released, request erasure again to erase it.";

/** The verdict on an erasure request a legal hold kept from erasing. */
export const LEGAL_HOLD_ERASURE_KEPT =
  "Nothing was erased: a legal hold is in force, so all of this person's data was kept. Request erasure again after the hold is released to erase it.";

/** "1 event", "5 events": a count with its noun, singular or plural (COMP-5:
 *  not "event(s)"). The plural is the noun plus "s" unless given. */
export function countOf(n: number, noun: string, plural = `${noun}s`): string {
  return `${n.toLocaleString()} ${n === 1 ? noun : plural}`;
}

const KEPT_LABELS: [keyof ErasureWithheld, string][] = [
  ["events", "event"],
  ["incidents", "incident"],
  ["incident_notes", "incident note"],
  ["approval_requests", "exception request"],
  ["exception_grants", "exception grant"],
  ["false_positive_reports", "false-positive comment"],
  ["adaptive_escalations", "stricter-on-repeat block"],
  ["tamper_reports", "tamper report"],
  ["cleanup_tasks", "clean-up task"],
  ["remote_sessions", "remote session"],
];

/** "Kept because of a legal hold: 2 events, 1 incident." -- the non-zero
 *  categories only, or the bare reason when nothing was counted. */
export function erasureKeptSummary(w: ErasureWithheld): string {
  const parts = KEPT_LABELS.flatMap(([key, label]) => {
    const n = w[key];
    return typeof n === "number" && n > 0 ? [countOf(n, label)] : [];
  });
  return parts.length > 0
    ? `Kept because of a legal hold: ${parts.join(", ")}.`
    : "Kept because of a legal hold.";
}

export const LEGAL_HOLD_OFF = "Off";

/** "On since 3 Nov 2026 by owner@acme.example", or without "by" when the
 *  holder's account is gone. */
export function legalHoldStatus(hold: LegalHold): string {
  const at = new Date(hold.held_at);
  const day = Number.isNaN(at.getTime())
    ? ""
    : at.toLocaleDateString(undefined, {
        day: "numeric",
        month: "short",
        year: "numeric",
      });
  const by = hold.held_by_email ? ` by ${hold.held_by_email}` : "";
  return `On since ${day}${by}`.replace(/\s+/g, " ").trim();
}

/* --- Tooltips (one sentence each, the console tooltip rule) ------------- */

export const LEGAL_HOLD_STATUS_HINT =
  "Whether retention deletion is paused for this workspace, and since when, by whom and why.";

export const LEGAL_HOLD_PLACE_HINT =
  "Asks for a reason and what the hold covers, then stops retention deleting that data until an owner releases the hold.";

export const LEGAL_HOLD_REASON_HINT =
  "Every member who opens this page can read the reason, and it is written to the audit log, so name the matter the hold is for.";

export const LEGAL_HOLD_CONFIRM_HINT =
  "Places the hold and writes it, with the reason, to the audit log.";

export const LEGAL_HOLD_RELEASE_HINT =
  "Asks you to confirm, then lifts the hold so retention deletion resumes on its normal schedule.";

export const LEGAL_HOLD_OWNER_ONLY_HINT =
  "Only an owner can place or release a legal hold, and doing so needs a fresh second factor.";

/* --- Forms and dialogs --------------------------------------------------- */

export const LEGAL_HOLD_OWNER_ONLY = "Only an owner can change this.";

export const LEGAL_HOLD_PLACE_TITLE = "Place a legal hold";
export const LEGAL_HOLD_PLACE_BODY =
  "Retention stops deleting what the hold covers, the whole workspace or the people and devices you name, until an owner releases it.";
export const LEGAL_HOLD_REASON_LABEL = "Reason for the hold";
export const LEGAL_HOLD_REASON_REQUIRED = "Say why the hold is being placed.";

export const LEGAL_HOLD_RELEASE_TITLE = "Release the legal hold?";
export const LEGAL_HOLD_RELEASE_BODY =
  "Retention deletion resumes on its normal schedule: the next sweep deletes whatever is past its window, including records kept only because of the hold. That cannot be undone.";

export const LEGAL_HOLD_PLACED =
  "Legal hold placed. Retention deletes nothing it covers until it is released.";
export const LEGAL_HOLD_RELEASED =
  "Legal hold released. Retention deletion resumes on its normal schedule.";

/* --- Scope (gaps-p8, GC10) ---------------------------------------------- */

/** The card's fourth bullet: what a hold can cover. */
export const LEGAL_HOLD_SCOPE =
  "A hold covers the whole workspace, or only the people and devices you name; either way the log archive is kept whole.";

export const LEGAL_HOLD_SCOPE_HINT =
  "Whole workspace freezes deletion of everything; Only named people and devices freezes it for what names those people or came from those devices.";

/** The banner while a scoped hold is on. */
export function legalHoldBanner(hold: LegalHold): string {
  if (hold.scope !== "scoped") return LEGAL_HOLD_BANNER;
  // "of theirs" fits people, not devices (Govern/Admin live test).
  const people = hold.people?.length ?? 0;
  const devices = hold.device_ids?.length ?? 0;
  const what =
    people && devices
      ? "nothing of theirs or from those devices"
      : devices
        ? devices === 1
          ? "nothing from that device"
          : "nothing from those devices"
        : "nothing of theirs";
  return `A legal hold is on for ${legalHoldScopeSummary(hold)}: retention deletes ${what} until an owner releases it.`;
}

function plural(n: number, one: string, many: string): string {
  return `${n} ${n === 1 ? one : many}`;
}

/** "Whole workspace", or "2 people and 1 device". */
export function legalHoldScopeSummary(hold: LegalHold): string {
  if (hold.scope !== "scoped") return "Whole workspace";
  const people = hold.people?.length ?? 0;
  const devices = hold.device_ids?.length ?? 0;
  const parts = [
    people ? plural(people, "person", "people") : "",
    devices ? plural(devices, "device", "devices") : "",
  ].filter(Boolean);
  return parts.join(" and ") || "nobody";
}

/** Addresses typed into the scope field: split on commas, semicolons,
 *  spaces and new lines, lower-cased and de-duplicated. */
export function parsePeople(raw: string): string[] {
  const out: string[] = [];
  for (const part of raw.split(/[\s,;]+/)) {
    const p = part.trim().toLowerCase();
    if (p && !out.includes(p)) out.push(p);
  }
  return out;
}

/** The first entry that is not an email address, or undefined. */
export function badPerson(people: string[]): string | undefined {
  return people.find((p) => !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(p));
}
