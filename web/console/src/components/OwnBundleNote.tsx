import { Hint } from "@/components/ui/hint";
import { OWN_BUNDLE_HINT, ownBundleNote } from "../lib/protection";

/**
 * Says a device group runs a bundle of its own. Such a group is served that
 * bundle and never the tenant-wide one, so a tenant-wide publish does not
 * reach it, and nothing else on screen would say so.
 */
export function OwnBundleNote({ version }: { version?: number }) {
  if (version === undefined) return null;
  return (
    <Hint text={OWN_BUNDLE_HINT}>
      <span
        className="tile-note cursor-help"
        tabIndex={0}
        style={{ margin: 0 }}
      >
        {ownBundleNote(version)}
      </span>
    </Hint>
  );
}
