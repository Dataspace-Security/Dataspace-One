import { useEffect, useState } from "react";
import { request } from "../lib/api";

export type Freshness = {
  last_issued_at?: string;
  expires_at?: string;
  stale: boolean;
  reason?: string;
};

/**
 * The stale-catalogue banner (PRD 36, air-gapped operation).
 *
 * On an air-gapped install the vulnerability catalogue and the CISA KEV list
 * arrive in a monthly offline bundle. When the last one has expired, or the
 * catalogue is more than five weeks old, every "no known exploited
 * vulnerabilities" on the console is about a list nobody has updated -- so
 * the console says so on every page until a newer bundle is imported.
 *
 * Silent when the feed is fresh, when nothing has been imported (the
 * vulnerabilities page already says "no catalogue"), and on any error.
 */
export function CatalogueStaleBanner() {
  const [f, setF] = useState<Freshness | null>(null);
  useEffect(() => {
    let cancelled = false;
    request<{ freshness: Freshness }>("/api/v1/airgap/status")
      .then((s) => {
        if (!cancelled) setF(s.freshness);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, []);
  if (!f?.stale) return null;
  return (
    <div className="notice notice-warning" role="status">
      <strong>The vulnerability feed is out of date.</strong> {f.reason}
    </div>
  );
}
