import { useSearchParams } from "react-router-dom";

import { PageHead } from "../components/ui";
import { useAsync } from "../lib/useAsync";
import { api, type SessionInfo } from "../lib/api";
import { Approvals } from "./Approvals";
import { ChangeApprovals } from "./ChangeApprovals";
import {
  PageTabs,
  PageTabsContent,
  PageTabsList,
  PageTabsTrigger,
} from "./pageTabs";
import { ApprovalsPanel } from "./patch/Approve";

export type RequestTab = "exceptions" | "changes" | "patches";

function parseRequestTab(raw: string | null): RequestTab {
  if (raw === "changes" || raw === "patches") return raw;
  return "exceptions";
}

/**
 * Unified Requests queue: exception requests, two-person change approvals,
 * and patch approvals in one place with three tabs.
 */
export function Requests({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const [params, setParams] = useSearchParams();
  const tab = parseRequestTab(params.get("tab"));

  // Queue depths for the tab badges: what is waiting on a decision, now.
  const exceptions = useAsync(
    () =>
      api
        .approvals()
        .then((rows) => rows.filter((r) => r.status === "pending")),
    [],
    { onUnauthenticated },
  );
  const changes = useAsync(() => api.changeApprovals("pending"), [], {
    onUnauthenticated,
  });
  const patches = useAsync(
    async () => {
      const [packages, deployments] = await Promise.all([
        api
          .patchPackages()
          .then((r) =>
            (r.packages ?? []).filter((p) => p.state === "quarantined"),
          ),
        api
          .patchDeployments()
          .then((r) =>
            (r.deployments ?? []).filter((d) => d.state === "pending_approval"),
          ),
      ]);
      return packages.length + deployments.length;
    },
    [],
    { onUnauthenticated },
  );

  const onTabChange = (next: string) => {
    const parsed = parseRequestTab(next);
    const updated = new URLSearchParams(params);
    if (parsed === "exceptions") {
      updated.delete("tab");
    } else {
      updated.set("tab", parsed);
    }
    setParams(updated, { replace: true });
  };

  return (
    <div className="flex flex-col gap-5">
      <PageHead
        title="Requests"
        subtitle="Exception requests, two-person change approvals, and patch approvals waiting for a decision."
      />

      <PageTabs
        value={tab}
        onValueChange={onTabChange}
        className="flex min-w-0 flex-col gap-4"
      >
        <PageTabsList>
          <PageTabsTrigger value="exceptions" count={exceptions.data?.length}>
            Exceptions
          </PageTabsTrigger>
          <PageTabsTrigger value="changes" count={changes.data?.length}>
            Change approvals
          </PageTabsTrigger>
          <PageTabsTrigger value="patches" count={patches.data}>
            Patch approvals
          </PageTabsTrigger>
        </PageTabsList>

        <PageTabsContent value="exceptions" className="min-w-0">
          <Approvals
            session={session}
            onUnauthenticated={onUnauthenticated}
            embedded
          />
        </PageTabsContent>

        <PageTabsContent value="changes" className="min-w-0">
          <ChangeApprovals
            session={session}
            onUnauthenticated={onUnauthenticated}
            embedded
          />
        </PageTabsContent>

        <PageTabsContent value="patches" className="min-w-0">
          <ApprovalsPanel
            session={session}
            onUnauthenticated={onUnauthenticated}
          />
        </PageTabsContent>
      </PageTabs>
    </div>
  );
}
