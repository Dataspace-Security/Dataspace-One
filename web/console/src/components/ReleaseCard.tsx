/**
 * A small release summary card: one line, linking to the release detail
 * page. Used on the Policies and Patches pages under the v2 flag.
 */
import { Link } from "react-router-dom";
import {
  STATUS_LABEL,
  TYPE_LABEL,
  type FleetRelease,
  releaseHref,
} from "../lib/fleetReleases";
import { StatusChip } from "@/components/ui/status-chip";

export function ReleaseCard({ release }: { release: FleetRelease }) {
  return (
    <Link
      to={releaseHref({ type: release.type, id: release.id })}
      className="flex items-center gap-3 rounded-lg border border-border bg-card px-3 py-2 text-[13px] hover:border-link hover:bg-accent"
    >
      <span className="shrink-0 text-[10px] font-bold uppercase tracking-wider text-muted-foreground">
        {TYPE_LABEL[release.type]}
      </span>
      <span className="min-w-0 flex-1 truncate font-medium text-foreground">
        {release.title}
      </span>
      <span className="shrink-0 text-muted-foreground">
        {release.ring_name} ring
      </span>
      <StatusChip
        variant="outline"
        tone={
          release.status === "rolling"
            ? "info"
            : release.status === "paused"
              ? "warning"
              : release.status === "held"
                ? "warning"
                : release.status === "complete"
                  ? "success"
                  : "neutral"
        }
        className="shrink-0"
      >
        {STATUS_LABEL[release.status]}
      </StatusChip>
    </Link>
  );
}
