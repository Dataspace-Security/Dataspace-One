import { Link } from "react-router-dom";
import { ArrowRight } from "lucide-react";
import { Button } from "@/components/ui/button";
import { PageHeader } from "../components/PageHeader";
import { ActivityLog } from "../components/ActivityLog";
import type { SessionInfo } from "../lib/api";

/**
 * All activity: every operation the agents checked, flagged or not, beside
 * Events (which holds only what was worth reporting). For audit, and for
 * finding what a policy should have caught and did not.
 */
export function AllActivity({
  onUnauthenticated,
}: {
  session?: SessionInfo;
  onUnauthenticated?: () => void;
}) {
  return (
    <div className="flex min-w-0 flex-col gap-4">
      <PageHeader
        title="All activity"
        description="Every operation the agents checked, flagged or not. Metadata only: file contents, clipboard text and prompts never leave the device."
        actions={
          <Button asChild variant="outline">
            <Link to="/events">
              Events
              <ArrowRight aria-hidden="true" />
            </Link>
          </Button>
        }
      />
      <ActivityLog onUnauthenticated={onUnauthenticated} />
    </div>
  );
}
