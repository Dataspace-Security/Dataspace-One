import type { LegalHold } from "./api";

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
 *  - Erasure requests (DSAR) still run. They leave incidents, incident notes,
 *    and the events and employee reports linked to those incidents as they
 *    are, and erase the person's other data, events not linked to an
 *    incident included.
 *
 * The erasure half is a pending product decision, which is why it is one
 * constant (LEGAL_HOLD_ERASURE) and nothing else repeats it. If the server
 * changes what a hold spares, change the sentences here and nowhere else.
 */

/** The info banner on Retention and Incidents while a hold is on. */
export const LEGAL_HOLD_BANNER =
  "A legal hold is on: retention deletes nothing in this workspace until an owner releases it.";

/** What the hold stops, under the card's title. */
export const LEGAL_HOLD_COVERS =
  "While a hold is on, retention deletes none of this workspace's events, match evidence, employee reports, incidents or incident notes, whatever their windows say. Expired sign-in sessions are still cleared.";

/** What the hold does not stop. The sentence most likely to change. */
export const LEGAL_HOLD_ERASURE =
  "Erasure requests still run during a hold: they leave incidents, their notes, and the events and employee reports linked to them as they are, and erase the person's other data, including events not linked to an incident.";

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
  "Asks for a reason, then stops retention deleting anything in this workspace until an owner releases the hold.";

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
  "Retention stops deleting this workspace's data until an owner releases the hold.";
export const LEGAL_HOLD_REASON_LABEL = "Reason for the hold";
export const LEGAL_HOLD_REASON_REQUIRED = "Say why the hold is being placed.";

export const LEGAL_HOLD_RELEASE_TITLE = "Release the legal hold?";
export const LEGAL_HOLD_RELEASE_BODY =
  "Retention deletion resumes on its normal schedule: the next sweep deletes whatever is past its window, including records kept only because of the hold. That cannot be undone.";

export const LEGAL_HOLD_PLACED = "Legal hold placed. Retention deletes nothing until it is released.";
export const LEGAL_HOLD_RELEASED =
  "Legal hold released. Retention deletion resumes on its normal schedule.";
