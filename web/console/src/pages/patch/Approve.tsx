import { EmptyState, PageHead } from "../../components/ui";
import type { PatchPageProps } from "./Needed";

/**
 * Patches · Approve.
 *
 * The approval queue: patches awaiting an operator's sign-off before they may
 * deploy. Patch install fails safe (ADR-0004) -- nothing installs that is not
 * verified, approved and entitled -- so this gate is deliberate rather than
 * incidental. Gated on the tenant holding Patcher (lib/nav.ts). Placeholder
 * view until the patch control plane's console endpoints land; see Needed.tsx.
 */
export function PatchesApprove(_props: PatchPageProps) {
  return (
    <>
      <PageHead
        title="Approve patches"
        subtitle="Patches awaiting sign-off before they are allowed to deploy."
      />
      <EmptyState>
        Nothing awaiting approval. Patches pending an operator decision appear
        here.
      </EmptyState>
    </>
  );
}
