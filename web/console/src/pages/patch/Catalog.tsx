import { EmptyState, PageHead } from "../../components/ui";
import type { PatchPageProps } from "./Needed";

/**
 * Patches · Catalog.
 *
 * The known patch packages the Patcher domain has acquired -- the inventory
 * an operator approves and deploys from. Gated with the rest of the pillar on
 * the tenant holding Patcher (lib/nav.ts). Placeholder view until the patch
 * control plane's console endpoints land; see Needed.tsx.
 */
export function PatchesCatalog(_props: PatchPageProps) {
  return (
    <>
      <PageHead
        title="Patch catalog"
        subtitle="Packages the Patcher domain has acquired, ready to approve and deploy."
      />
      <EmptyState>
        The catalog is empty. Acquired patch packages appear here once the
        Patcher repository is populated.
      </EmptyState>
    </>
  );
}
