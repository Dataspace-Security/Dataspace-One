import { Link, useSearchParams } from "react-router-dom";
import { ArrowRight, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { PageHeader } from "../components/PageHeader";
import { ActivityLog } from "../components/ActivityLog";
import { Segmented } from "../components/ui";
import type { SessionInfo } from "../lib/api";
import { InsiderRisk } from "./InsiderRisk";

type View = "everything" | "people";

/** The roles that may see insider-risk indicators (the old page's gate). */
const PEOPLE_ROLES = ["owner", "admin", "analyst", "auditor"];

/**
 * All activity: the first stop under Investigate. One page, two views:
 *
 * - **Everything**: every operation the agents checked, flagged or not.
 *   `?device=<id>` narrows it to one agent's full, detailed activity.
 * - **People & risk**: what Insider risk used to be on its own page —
 *   repeat incidents and unusual activity per person, for a person to review
 *   (Rule 23). `/insider-risk` redirects here.
 */
export function AllActivity({
  session,
  onUnauthenticated,
}: {
  session?: SessionInfo;
  onUnauthenticated?: () => void;
}) {
  const [params, setParams] = useSearchParams();
  const role = session?.role;
  // Without a session (tests, embeds) show both views, as before.
  const seesPeople = !role || PEOPLE_ROLES.includes(role);
  const view: View =
    params.get("view") === "people" && seesPeople ? "people" : "everything";
  const device = params.get("device") ?? undefined;

  const set = (patch: Record<string, string | undefined>) => {
    const next = new URLSearchParams(params);
    for (const [k, v] of Object.entries(patch)) {
      if (v) next.set(k, v);
      else next.delete(k);
    }
    setParams(next, { replace: true });
  };

  return (
    <div className="flex min-w-0 flex-col gap-4">
      <PageHeader
        title="All activity"
        description="Everything the agents saw, and the people whose activity needs a second look. Metadata only: file contents, clipboard text and prompts never leave the device."
        actions={
          <Button asChild variant="outline">
            <Link to="/events">
              Events
              <ArrowRight aria-hidden="true" />
            </Link>
          </Button>
        }
      />
      {seesPeople ? (
        <Segmented<View>
          kind="tabs"
          label="What to show"
          value={view}
          onChange={(v) =>
            set({ view: v === "everything" ? undefined : v, device: undefined })
          }
          options={[
            {
              value: "everything",
              label: "Everything",
              hint: "Every operation the agents checked, flagged or not.",
            },
            {
              value: "people",
              label: "People & risk",
              hint: "Repeat incidents and unusual activity per person, for a person to review.",
            },
          ]}
        />
      ) : null}
      {view === "people" ? (
        <InsiderRisk
          embedded
          onUnauthenticated={onUnauthenticated}
          canReview={role !== "auditor"}
          isAdmin={!role || role === "owner" || role === "admin"}
        />
      ) : (
        <>
          {device ? (
            <div
              className="flex flex-wrap items-center gap-2 rounded-lg border border-border bg-card px-3 py-2 text-sm"
              data-testid="activity-device-filter"
            >
              <span className="text-foreground-secondary">
                One agent's activity:
              </span>
              <Link
                className="font-mono underline"
                to={`/devices/${encodeURIComponent(device)}`}
                title={device}
              >
                {device.slice(0, 8)}
              </Link>
              <Button
                variant="ghost"
                size="sm"
                className="ml-auto"
                onClick={() => set({ device: undefined })}
              >
                <X aria-hidden="true" />
                Show all agents
              </Button>
            </div>
          ) : null}
          <ActivityLog
            key={device ?? "all"}
            deviceId={device}
            onUnauthenticated={onUnauthenticated}
          />
        </>
      )}
    </div>
  );
}
