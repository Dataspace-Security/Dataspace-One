import { describe, expect, it } from "vitest";
import {
  INCIDENT_STATUSES,
  OPEN_INCIDENT_STATUSES,
  incidentIsOpen,
  statusLabel,
  transitionLabel,
} from "./incidentLifecycle";
import { INBOX_TABS, statusCounts } from "./inbox";

describe("the incident lifecycle vocabulary", () => {
  it("counts resolved and closed as done and everything else as open", () => {
    for (const s of INCIDENT_STATUSES) {
      expect(incidentIsOpen(s)).toBe(OPEN_INCIDENT_STATUSES.includes(s));
    }
    expect(incidentIsOpen("closed")).toBe(false);
    // A status from a newer server stays in the queue rather than vanishing.
    expect(incidentIsOpen("quarantined_by_future")).toBe(true);
  });

  it("names a move back from resolved or closed as a reopen", () => {
    expect(transitionLabel("closed", "investigating")).toBe("Reopen");
    expect(transitionLabel("resolved", "new")).toBe("Reopen as new");
    expect(transitionLabel("new", "triaged")).toBe("Mark triaged");
    expect(transitionLabel("investigating", "escalated")).toBe("Escalate");
    expect(transitionLabel("resolved", "closed")).toBe("Close");
    expect(statusLabel("waiting")).toBe("Waiting on someone");
  });

  it("offers a tab and a count for every status", () => {
    const tabs = INBOX_TABS.map((t) => t.value);
    for (const s of INCIDENT_STATUSES) expect(tabs).toContain(s);
    const counts = statusCounts([], {
      new: 2,
      triaged: 1,
      escalated: 3,
      closed: 4,
    });
    expect(counts.triaged).toBe(1);
    expect(counts.closed).toBe(4);
    expect(counts.all).toBe(10);
  });
});
