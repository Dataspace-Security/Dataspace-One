import { api } from "../../lib/api";
import { useAsync } from "../../lib/useAsync";
import { EmptyState, Loading, Notice, PageHead } from "../../components/ui";
import type { PatchPageProps } from "./shared";

export type { PatchPageProps } from "./shared";

/**
 * Patches · Needed.
 *
 * Shown only when the tenant holds the Patcher product (lib/nav.ts). Reads
 * GET /api/v1/patch/needed. The server has no needed-patches report yet and
 * says so (`implemented: false`, an empty list), so this page says the same
 * rather than implying the fleet is fully patched.
 */
export function PatchesNeeded({ onUnauthenticated }: PatchPageProps) {
  const needed = useAsync(() => api.patchNeeded(), [], {
    onUnauthenticated,
  });
  const data = needed.data;

  return (
    <>
      <PageHead
        title="Patches needed"
        subtitle="Updates the fleet is missing, by endpoint and severity."
      />
      {needed.loading && !data ? <Loading /> : null}
      {needed.error && !data ? <Notice>{needed.error}</Notice> : null}
      {data && !data.implemented ? (
        <EmptyState>
          {data.note || "The needed-patches report is not available yet."} This
          list is empty because the report does not exist yet, not because the
          fleet is fully patched.
        </EmptyState>
      ) : null}
      {data && data.implemented && data.needed.length === 0 ? (
        <EmptyState>No endpoint is missing an approved patch.</EmptyState>
      ) : null}
      {data && data.implemented && data.needed.length > 0 ? (
        <Notice tone="warning">
          {data.needed.length} needed patches reported.
        </Notice>
      ) : null}
    </>
  );
}
