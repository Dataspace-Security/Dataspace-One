import { shortPath } from "./format";

/**
 * How a list shows the user an incident, event or request is about.
 *
 * DSS ONE records policy events, not people. A workspace can show
 * pseudonyms until a case is opened (Settings → Employee privacy): the
 * server then sends "User 7F3A2C" in place of the recorded user and marks
 * the record `user_pseudonymous`. The real name appears once an analyst
 * opens or assigns the case (audited as a reveal), or to a role that holds
 * people.identify. The decision is the server's (internal/server/people);
 * this is the one place the console turns what it was sent into what a
 * list shows, so every list says the same thing the same way.
 *
 * Use it for every user cell: `displayUser(incident.user_ref,
 * userContext(incident))`.
 */

export interface UserDisplayContext {
  /** The server sent a pseudonym, not the recorded user. */
  pseudonymous?: boolean;
  /** Longest text to show before shortening from the left; default 28. */
  max?: number;
}

export interface UserDisplay {
  /** What the cell shows. */
  text: string;
  /** The tooltip: the full reference, or what a pseudonym means. */
  title: string;
  pseudonymous: boolean;
  /** False when the device reported no user at all. */
  known: boolean;
}

export const PSEUDONYM_HINT =
  "A pseudonym: the same person is always the same pseudonym. The name is shown once someone opens or assigns the case.";

export function displayUser(
  ref: string | null | undefined,
  ctx: UserDisplayContext = {},
): UserDisplay {
  const value = (ref ?? "").trim();
  if (!value) {
    return {
      text: "Unknown user",
      title: "The device did not report a user.",
      pseudonymous: false,
      known: false,
    };
  }
  if (ctx.pseudonymous) {
    return {
      text: value,
      title: PSEUDONYM_HINT,
      pseudonymous: true,
      known: true,
    };
  }
  return {
    text: shortPath(value, ctx.max ?? 28),
    title: value,
    pseudonymous: false,
    known: true,
  };
}

/** userContext reads the server's flag off any record that carries one. */
export function userContext(
  record: { user_pseudonymous?: boolean } | null | undefined,
  max?: number,
): UserDisplayContext {
  return { pseudonymous: !!record?.user_pseudonymous, max };
}
