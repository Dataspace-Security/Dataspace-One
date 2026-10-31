import { EmptyState, PageHead } from "../../components/ui";

/** Props every Patcher pillar page takes, matching the sibling page
 *  signature App.tsx passes ({ onUnauthenticated }). The handler is wired for
 *  when these views gain a data call; the placeholder views do not read it. */
export interface PatchPageProps {
  onUnauthenticated: () => void;
}

/**
 * Patches · Needed.
 *
 * The first of the four Patcher pillar views. It is shown only when the
 * tenant holds the Patcher product (gated in lib/nav.ts's "patches" group,
 * driven off the server's per-product entitlement set), so a DLP-only tenant
 * never reaches it. The view lists the patches the fleet still needs --
 * missing or superseded updates per endpoint.
 *
 * Scope for this feature is the view and its gating, not a new backend: the
 * patch control plane's console endpoints land with the Patcher data wiring,
 * so this reads as an empty state until one is available.
 */
export function PatchesNeeded(_props: PatchPageProps) {
  return (
    <>
      <PageHead
        title="Patches needed"
        subtitle="Updates the fleet is missing, by endpoint and severity."
      />
      <EmptyState>
        No patch data yet. Once Patcher endpoints are reporting, the updates
        they still need appear here.
      </EmptyState>
    </>
  );
}
