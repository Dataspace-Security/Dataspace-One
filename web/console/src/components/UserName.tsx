import { displayUser } from "../lib/people";

/**
 * One user cell, as every list shows it: displayUser (lib/people.ts) turned
 * into an element, with the full reference -- or what a pseudonym means --
 * as its tooltip.
 */
export function UserName({
  user,
  pseudonymous,
  max,
  className,
}: {
  user?: string | null;
  pseudonymous?: boolean;
  max?: number;
  className?: string;
}) {
  const d = displayUser(user, { pseudonymous, max });
  return (
    <span
      className={className}
      title={d.title}
      data-pseudonymous={d.pseudonymous || undefined}
    >
      {d.text}
    </span>
  );
}
