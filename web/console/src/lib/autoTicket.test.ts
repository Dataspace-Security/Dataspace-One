import { describe, expect, it } from "vitest";
import {
  autoTicketPossible,
  canTestConnection,
  ticketDestinationChoices,
} from "./autoTicket";

describe("autoTicketPossible", () => {
  const on = { enabled: true, auto_file_ticket: true };

  it("needs an enabled destination with auto-file", () => {
    expect(autoTicketPossible([], true)).toBe(false);
    expect(
      autoTicketPossible([{ enabled: true, auto_file_ticket: false }], true),
    ).toBe(false);
    expect(
      autoTicketPossible([{ enabled: false, auto_file_ticket: true }], true),
    ).toBe(false);
    expect(autoTicketPossible([on], true)).toBe(true);
  });

  it("is never possible on a plan without ticketing", () => {
    expect(autoTicketPossible([on], false)).toBe(false);
  });
});

describe("ticketDestinationChoices", () => {
  it("offers the enabled destinations, labelled with what they are", () => {
    expect(
      ticketDestinationChoices([
        { name: "snow", enabled: true, kind: "servicenow" },
        { name: "old-hook", enabled: false, kind: "webhook" },
        { name: "sec", enabled: true, kind: "jira_cloud" },
        { name: "hook", enabled: true },
      ]),
    ).toEqual([
      { name: "snow", label: "snow (ServiceNow)" },
      { name: "sec", label: "sec (Jira Cloud)" },
      { name: "hook", label: "hook (Webhook)" },
    ]);
  });
});

describe("canTestConnection", () => {
  it("is for ServiceNow and Jira, never a webhook", () => {
    expect(canTestConnection({ kind: "servicenow" })).toBe(true);
    expect(canTestConnection({ kind: "jira_dc" })).toBe(true);
    expect(canTestConnection({ kind: "webhook" })).toBe(false);
    expect(canTestConnection({})).toBe(false);
  });
});
