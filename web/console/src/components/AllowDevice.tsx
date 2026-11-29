import { Link } from "react-router-dom";
import { Usb } from "lucide-react";
import { Button } from "@/components/ui/button";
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
 *
 * Drawn as the mockups' small violet "configure" button with the USB icon
 * (DESIGN-SYSTEM §4: adding a device rule configures protection), the same
 * on Events and Incident detail; the ellipsis says a form opens first.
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
    <Hint text={allowLinkHint(event)}>
      <Button asChild variant="outline" size="sm" intent="configure">
        <Link to={href} data-slot="allow-device">
          <Usb aria-hidden="true" />
          Allow this USB device…
        </Link>
      </Button>
    </Hint>
  );
}
