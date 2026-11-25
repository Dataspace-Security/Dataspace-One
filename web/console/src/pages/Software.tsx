import { useEffect, useMemo, useState } from "react";
import { api, type SoftwareRow } from "../lib/api";
import { relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { EmptyState, Loading, Notice, PageHead } from "../components/ui";
import { Input } from "@/components/ui/input";

/**
 * Fleet visibility's first slice: what is actually installed, and on which
 * devices.
 *
 * Every other page here answers a question about data in motion or at rest.
 * This is the more basic fleet question the product could not answer at all
 * before: what does a device have on it. A search by name is deliberately
 * the whole interaction -- "who has this installed" is what turns a single
 * CVE into a scoped remediation list instead of a fleet-wide fire drill, and
 * that is a search box, not a dashboard.
 */
export function Software({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const [query, setQuery] = useState("");
  // The request follows the box a beat after typing stops, not every
  // keystroke: each one was a 500-row fetch.
  const [sent, setSent] = useState("");
  useEffect(() => {
    const t = setTimeout(() => setSent(query), 250);
    return () => clearTimeout(t);
  }, [query]);

  const software = useAsync(
    () => api.software({ name: sent, limit: 500 }),
    [sent],
    { onUnauthenticated },
  );

  const rows = software.data ?? [];
  const deviceCount = useMemo(
    () => new Set(rows.map((r) => r.device_id)).size,
    [rows],
  );

  return (
    <>
      <PageHead
        title="Software"
        subtitle="What every device in the fleet has installed, reported once a day."
      />

      <div className="tile-row">
        <div className="tile">
          <div className="tile-label">Entries</div>
          <div className="tile-value">{rows.length.toLocaleString()}</div>
        </div>
        <div className="tile">
          <div className="tile-label">Devices reporting</div>
          <div className="tile-value">{deviceCount.toLocaleString()}</div>
        </div>
      </div>

      <div className="filters" style={{ marginBottom: 12 }}>
        <Input
          type="search"
          placeholder={'🔍 Search by name, e.g. "chrome"'}
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          aria-label="Search installed software by name"
          style={{ minWidth: 260 }}
        />
      </div>

      {software.loading && !software.data ? (
        <Loading />
      ) : software.error ? (
        <Notice>{software.error}</Notice>
      ) : rows.length === 0 ? (
        <EmptyState>
          {query
            ? `No installed software matching "${query}".`
            : "🧩 Nothing reported yet. Agents report once a day in the background — the first inventory appears within 24 hours of enrollment."}
        </EmptyState>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Version</th>
                <th>Publisher</th>
                <th>Device</th>
                <th>First seen</th>
                <th>Last seen</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <SoftwareRowView key={row.id} row={row} />
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

function SoftwareRowView({ row }: { row: SoftwareRow }) {
  return (
    <tr>
      <td>{row.name}</td>
      <td className="mono">{row.version || "—"}</td>
      <td>{row.publisher || "—"}</td>
      <td>{row.hostname || row.device_id}</td>
      <td>{relativeTime(row.first_seen)}</td>
      <td>{relativeTime(row.last_seen)}</td>
    </tr>
  );
}
