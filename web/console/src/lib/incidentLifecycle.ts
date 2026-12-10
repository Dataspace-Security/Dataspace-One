// The incident lifecycle (PRD 51), as the console speaks it.
//
// Which status may follow which is the server's table
// (internal/server/store/incident_lifecycle.go). The console does not keep a
// second copy of the rules: the incident page asks the server what it may
// offer (GET /api/v1/incidents/{id}/status-history, "allowed"), and a move the
// server refuses comes back as 409 invalid_transition. What lives here is only
// the vocabulary -- the statuses, their names, and which of them are still
// being worked -- which every list and count needs without a request.

/** Every status, in lifecycle order. */
export const INCIDENT_STATUSES = [
  "new",
  "triaged",
  "investigating",
  "waiting",
  "escalated",
  "resolved",
  "closed",
] as const;

export type IncidentStatusName = (typeof INCIDENT_STATUSES)[number];

/** The statuses a case is still being worked in: all but resolved and closed. */
export const OPEN_INCIDENT_STATUSES: readonly IncidentStatusName[] = [
  "new",
  "triaged",
  "investigating",
  "waiting",
  "escalated",
];

/** Still being worked: not resolved and not closed. A status this console
 *  does not know (a newer server) counts as open, which keeps it in the
 *  queue where someone will see it rather than hiding it as done. */
export function incidentIsOpen(status: string): boolean {
  return status !== "resolved" && status !== "closed";
}

/** The words for a status, in plain English. */
export const STATUS_LABELS: Record<IncidentStatusName, string> = {
  new: "New",
  triaged: "Triaged",
  investigating: "Investigating",
  waiting: "Waiting on someone",
  escalated: "Escalated",
  resolved: "Resolved",
  closed: "Closed",
};

export function statusLabel(status: string): string {
  return (
    STATUS_LABELS[status as IncidentStatusName] ??
    status.charAt(0).toUpperCase() + status.slice(1).replace(/_/g, " ")
  );
}

/** What the button that moves an incident to a status says, from where it
 *  is now: going back to an open status from resolved or closed is a reopen,
 *  and the page should say so. */
export function transitionLabel(from: string, to: string): string {
  if (!incidentIsOpen(from) && incidentIsOpen(to)) {
    return to === "investigating"
      ? "Reopen"
      : `Reopen as ${statusLabel(to).toLowerCase()}`;
  }
  switch (to) {
    case "triaged":
      return "Mark triaged";
    case "investigating":
      return from === "new" || from === "triaged"
        ? "Start investigating"
        : "Back to investigating";
    case "waiting":
      return "Waiting on someone";
    case "escalated":
      return "Escalate";
    case "closed":
      return "Close";
    case "new":
      return "Back to the queue";
    case "resolved":
      return "Resolve";
    default:
      return statusLabel(to);
  }
}
