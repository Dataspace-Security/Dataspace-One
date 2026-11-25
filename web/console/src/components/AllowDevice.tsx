import { Link } from "react-router-dom";
import type { EventRow, SessionInfo } from "../lib/api";
import { allowSerialHref } from "../lib/deviceControl";

/**
 * "Allow this device": on a USB storage event that carries a device serial,
 * a link to Device control with an Allow rule for that serial already filled
 * in. Administrators only, since only they can add the rule; nothing is
 * saved until they press Add on the form, and the rule starts in Simulate.
 */
export function AllowDeviceLink({
  event,
  session,
}: {
  event: EventRow;
  session?: SessionInfo;
}) {
  if (session?.role !== "owner" && session?.role !== "admin") return null;
  const href = allowSerialHref(event);
  if (!href) return null;
  return (
    <div>
      <Link
        to={href}
        className="text-xs text-muted-foreground mt-1.5"
        title="Open an Allow rule for this device's serial on Device control"
      >
        Allow this device
      </Link>
    </div>
  );
}
