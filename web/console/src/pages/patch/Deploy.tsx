import { EmptyState, PageHead } from "../../components/ui";
import type { PatchPageProps } from "./Needed";

/**
 * Patches · Deploy.
 *
 * Deployments in flight and their history: an approved patch walked out to
 * the fleet, ring by ring. Gated on the tenant holding Patcher (lib/nav.ts).
 * Placeholder view until the patch control plane's console endpoints land;
 * see Needed.tsx.
 */
export function PatchesDeploy(_props: PatchPageProps) {
  return (
    <>
      <PageHead
        title="Deploy patches"
        subtitle="Approved patches rolling out to the fleet, and the history of past deployments."
      />
      <EmptyState>
        No deployments yet. An approved patch sent to the fleet appears here
        while it rolls out.
      </EmptyState>
    </>
  );
}
