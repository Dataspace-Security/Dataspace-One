import { Hint } from "@/components/ui/hint";

export const UNVERIFIED_MAILBOX_HINT =
  "The Outlook add-in reported this sending mailbox, but nothing verified it, so it is not recorded as the event's user and no incident names this person.";

/**
 * The sending mailbox the Outlook add-in claimed for an event. The add-in's
 * token is in every mailbox's manifest, so anyone on staff can post a check
 * naming anyone: the address is shown as a claim, never as who did it.
 */
export function UnverifiedMailbox({ mailbox }: { mailbox?: string }) {
  if (!mailbox) return null;
  return (
    <Hint text={UNVERIFIED_MAILBOX_HINT}>
      <span
        className="tile-note"
        style={{ margin: 0, display: "block" }}
        tabIndex={0}
      >
        unverified mailbox: {mailbox}
      </span>
    </Hint>
  );
}
