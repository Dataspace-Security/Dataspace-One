import { useEffect, useState } from "react";
import { api, type PartnerBranding } from "../lib/api";

/**
 * PRD 45: who manages this workspace. For the customer's own people, a quiet
 * line naming the partner and how to reach its support. For a partner's staff
 * working here, a plain banner: they are in a customer's workspace, and what
 * they do is in that customer's audit log.
 *
 * Silent when no partner manages the workspace, and on any error: this is
 * context, not why anyone opened the console.
 */
export function ManagedByBanner({
  partnerSession,
}: {
  partnerSession: boolean;
}) {
  const [partners, setPartners] = useState<PartnerBranding[]>([]);
  useEffect(() => {
    let cancelled = false;
    api
      .managedBy()
      .then((r) => {
        if (!cancelled) setPartners(r.partners);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, []);

  const p = partners[0];
  if (partnerSession) {
    return (
      <div
        role="status"
        className="border-b border-tone-warning-dot/40 bg-tone-warning-bg px-4 py-2 text-sm text-tone-warning-fg"
      >
        You are working in a customer's workspace
        {p ? ` as ${p.display_name}` : ""}. Everything you do is in their audit
        log. Sign out to return to your own workspace.
      </div>
    );
  }
  if (!p) return null;
  return (
    <div className="flex items-center gap-2 border-b px-4 py-1 text-xs text-muted-foreground">
      {p.has_logo && (
        <img
          src={`/api/v1/partner-logo/${encodeURIComponent(p.partner_id)}`}
          alt=""
          className="h-4 w-auto"
        />
      )}
      <span>
        Managed by {partners.map((x) => x.display_name).join(", ")}
        {p.support_email && (
          <>
            {" · "}
            <a className="underline" href={`mailto:${p.support_email}`}>
              {p.support_email}
            </a>
          </>
        )}
        {p.support_url && (
          <>
            {" · "}
            <a
              className="underline"
              href={p.support_url}
              target="_blank"
              rel="noreferrer noopener"
            >
              support
            </a>
          </>
        )}
        {p.support_phone && ` · ${p.support_phone}`}
      </span>
    </div>
  );
}
