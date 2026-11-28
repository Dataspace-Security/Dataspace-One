import { Link } from "react-router-dom";
import { Hint } from "@/components/ui/hint";
import type { EventRow, SessionInfo } from "../lib/api";
import { allowLinkHint, allowSerialHref } from "../lib/deviceControl";

/**
 * "Allow this USB device": on a USB storage event that carries a device
 * serial, a link to Device control with an Allow rule for that serial already
 * filled in -- the USB stick, not the computer, which is why it says USB.
 * The rule starts scoped to the computer's device group and in the stage of
 * the device rule that decided the event (lib/deviceControl.ts,
 * prefillFromQuery). Administrators only, since only they can add the rule;
 * nothing is saved until they press Add on the form.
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
      <Hint text={allowLinkHint(event)}>
        <Link to={href} className="text-xs text-muted-foreground mt-1.5">
          Allow this USB device
        </Link>
      </Hint>
    </div>
  );
}
