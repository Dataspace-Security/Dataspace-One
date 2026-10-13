/**
 * Whether an escalated incident could have been auto-filed as a ticket. The
 * escalation sweep files only to destinations that are switched on with
 * auto-file, and only on a plan that includes ticketing; a hint saying a
 * ticket "may already exist" anywhere else sends an analyst looking for one
 * that was never filed.
 */
import type { TicketingDestination } from "./api";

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
