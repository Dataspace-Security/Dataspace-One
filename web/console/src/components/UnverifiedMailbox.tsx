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

export const ATTRIBUTED_UNVERIFIED_MAILBOX_HINT =
  "This incident was opened before the Outlook add-in's mailbox was treated as unverified, so its user is the address the add-in reported, not someone the server identified.";

/**
 * The flag on an incident opened, before the change, from an Outlook add-in
 * event that recorded the claimed mailbox as its user. The incident keeps
 * that user (it is not re-pointed), so the flag says what the user is.
 */
export function AttributedUnverifiedMailbox({
  attributed,
}: {
  attributed?: boolean;
}) {
  if (!attributed) return null;
  return (
    <Hint text={ATTRIBUTED_UNVERIFIED_MAILBOX_HINT}>
      <span
        className="tile-note"
        style={{ margin: 0, display: "block" }}
        tabIndex={0}
      >
        Attributed from an unverified mailbox
      </span>
    </Hint>
  );
}
