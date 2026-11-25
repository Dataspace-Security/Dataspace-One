import { Link } from "react-router-dom";
import { absoluteTime, relativeTime } from "../lib/format";
import { patchLiveApi, rebootLine } from "../lib/patchLive";
import { useAsync } from "../lib/useAsync";
import { Badge } from "@/components/ui/badge";
// Maps the domain tone names (lib/*.ts) onto shadcn badge variants, so a
// status badge keeps its meaning on the new primitives.
function badgeVariant(tone: string): "success" | "warning" | "destructive" | "muted" | "secondary" | "info" {
  switch (tone) {
    case "good":
    case "success":
      return "success";
    case "warning":
    case "serious":
      return "warning";
    case "critical":
      return "destructive";
    case "info":
      return "info";
    default:
      return "muted";
  }
}

const STATE_WORDS: Record<string, [string, string]> = {
  compliant: ["Fully patched", "good"],
  missing: ["Missing patches", "critical"],
  unknown: ["Not confirmed", "warning"],
};

/**
 * "Patches", in the device drawer (tenants with Patcher): whether this device
 * has every approved patch -- the same per-device state the compliance figure
 * is counted from -- which ones it misses, and whether a restart is pending,
 * how often the user put it off and whether one is scheduled.
 */
export function DevicePatches({ deviceId }: { deviceId: string }) {
  const st = useAsync(() => patchLiveApi.device(deviceId), [deviceId], {
    refreshMs: 60_000,
  });
  const d = st.data;
  if (!d) {
    return st.error ? (
      <section aria-label="Patches" style={{ marginTop: 12 }}>
        <h3 className="card-title">Patches</h3>
        <p className="text-xs text-muted-foreground mt-1.5">{st.error}</p>
      </section>
    ) : null;
  }
  const [word, tone] = STATE_WORDS[d.state] ?? [d.state, "neutral"];
  return (
    <section aria-label="Patches" style={{ marginTop: 12 }}>
      <h3 className="card-title">Patches</h3>
      <dl className="device-fields">
        <div>
          <dt>Patch state</dt>
          <dd>
            <Badge variant={badgeVariant(tone)} className="rounded-full border-0" title={d.reason}>
              <span className="size-1.5 shrink-0 rounded-full bg-current" aria-hidden="true" />
              {word}
            </Badge>
          </dd>
        </div>
        <div>
          <dt>Restart</dt>
          <dd
            title={
              d.reboot_pending_since
                ? `pending since ${absoluteTime(d.reboot_pending_since)}`
                : undefined
            }
          >
            {rebootLine(d)}
            {d.reboot_pending && d.reboot_pending_since
              ? ` (${relativeTime(d.reboot_pending_since)})`
              : ""}
          </dd>
        </div>
        <div>
          <dt>Inventory</dt>
          <dd>
            {d.inventory_at ? relativeTime(d.inventory_at) : "never reported"}
          </dd>
        </div>
        <div className="full">
          <dt>Missing</dt>
          <dd className="wrap">
            {d.missing_patches.length === 0
              ? "nothing approved"
              : d.missing_patches.map((p) => p.title).join(", ")}
            {d.excepted_patches.length > 0
              ? ` · ${d.excepted_patches.length} under a compensating control`
              : ""}{" "}
            <Link to="/patches/needed">Patches</Link>
          </dd>
        </div>
      </dl>
    </section>
  );
}
