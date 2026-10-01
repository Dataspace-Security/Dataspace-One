import type { SessionInfo } from "../lib/api";
import { PageHead } from "../components/ui";
import { WebhooksSection } from "./Webhooks";

/**
 * A thin routed page for the webhook column, at /developers/webhooks, so
 * the feature is reachable before the Developers page mounts it in its
 * right column. No navigation item points here; the Developers page is the
 * intended home.
 */
export function WebhooksPage({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const isAdmin = session.role === "owner" || session.role === "admin";
  return (
    <>
      <PageHead
        title="Webhooks"
        subtitle="Signed notices to your own endpoints for everything that happens: incidents, approvals, devices going quiet, rollouts halted, enforcement switched off."
      />
      {isAdmin ? (
        <div className="hooks-page">
          <WebhooksSection onUnauthenticated={onUnauthenticated} />
        </div>
      ) : (
        <p className="tile-note attention">
          Webhook endpoints are managed by owners and admins.
        </p>
      )}
    </>
  );
}
