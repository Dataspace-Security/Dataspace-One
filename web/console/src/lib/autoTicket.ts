/**
 * Whether an escalated incident could have been auto-filed as a ticket. The
 * escalation sweep files only to destinations that are switched on with
 * auto-file, and only on a plan that includes ticketing; a hint saying a
 * ticket "may already exist" anywhere else sends an analyst looking for one
 * that was never filed.
 */
import type { TicketingDestination, TicketingKind } from "./api";

export function autoTicketPossible(
  destinations: readonly Pick<
    TicketingDestination,
    "enabled" | "auto_file_ticket"
  >[],
  planIncludesTicketing: boolean,
): boolean {
  return (
    planIncludesTicketing &&
    destinations.some((d) => d.enabled && d.auto_file_ticket)
  );
}

const KIND_NAMES: Record<TicketingKind, string> = {
  servicenow: "ServiceNow",
  jira_cloud: "Jira Cloud",
  jira_dc: "Jira Data Center",
  freshservice: "Freshservice",
  zendesk: "Zendesk",
  webhook: "Webhook",
};

/** One destination an analyst can send an incident to. */
export interface TicketChoice {
  name: string;
  label: string;
}

/**
 * The destinations "Create ticket" can send to: the enabled ones, each
 * labelled with what it is. With more than one, the server will not guess
 * (it answers "specify which one"), so the incident preview asks.
 */
export function ticketDestinationChoices(
  destinations: readonly Pick<
    TicketingDestination,
    "name" | "enabled" | "kind"
  >[],
): TicketChoice[] {
  return destinations
    .filter((d) => d.enabled)
    .map((d) => ({
      name: d.name,
      label: `${d.name} (${KIND_NAMES[d.kind ?? "webhook"] ?? "Webhook"})`,
    }));
}

/** True for a destination "Test connection" can read from. */
export function canTestConnection(
  d: Pick<TicketingDestination, "kind">,
): boolean {
  return !!d.kind && d.kind !== "webhook";
}
