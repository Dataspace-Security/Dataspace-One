import { useState } from "react";
import { api, type FindingRow } from "../lib/api";
import { absoluteTime, relativeTime, shortPath } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { EmptyState, Loading, Notice, PageHead } from "../components/ui";

const LABELS = ["RESTRICTED", "CONFIDENTIAL"];

/** Bytes as something a person reads. */
function size(bytes: number): string {
  if (bytes >= 1 << 30) return `${(bytes / (1 << 30)).toFixed(1)} GB`;
  if (bytes >= 1 << 20) return `${Math.round(bytes / (1 << 20))} MB`;
  if (bytes >= 1 << 10) return `${Math.round(bytes / (1 << 10))} KB`;
  return `${bytes} B`;
}

/** Detector counts as "aadhaar 412, pan 38". */
function describe(matches: Record<string, number>): string {
  return Object.entries(matches)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 3)
    .map(([detector, count]) => `${detector} ${count}`)
    .join(", ");
}

/**
 * The data map: sensitive data at rest.
 *
 * The events page answers "where is it going". This answers "where is it",
 * which is the half a customer usually asks first and the half that produces
 * the forty gigabytes of customer exports nobody knew about.
 */
export function Inventory({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const [label, setLabel] = useState("RESTRICTED");

  const inventory = useAsync(() => api.inventory(), [], { onUnauthenticated });
  const findings = useAsync(
    () => api.findings({ label, limit: 200 }),
    [label],
    {
      onUnauthenticated,
    },
  );

  const rollup = inventory.data ?? [];
  const rows = findings.data ?? [];

  return (
    <>
      <PageHead
        title="Data at rest"
        subtitle="What the last scan found on the fleet, and where it is sitting."
      />

      {inventory.error ? <Notice>{inventory.error}</Notice> : null}

      <div className="tile-row">
        {rollup.length === 0 ? (
          <div className="tile">
            <div className="tile-label">Nothing scanned yet</div>
            <div className="tile-value">—</div>
            <div className="tile-note">
              Agents scan weekly in the background. The first inventory appears
              after a device finishes a pass.
            </div>
          </div>
        ) : (
          rollup.map((row) => (
            <div className="tile" key={row.label}>
              <div className="tile-label">{row.label}</div>
              <div className="tile-value">{row.files.toLocaleString()}</div>
              <div className="tile-note">
                {size(row.total_bytes)} across {row.devices}{" "}
                {row.devices === 1 ? "device" : "devices"}
              </div>
              {row.exact_matches > 0 ? (
                <div className="tile-note attention">
                  {row.exact_matches.toLocaleString()} hold your own records
                </div>
              ) : null}
            </div>
          ))
        )}
      </div>

      <div className="filters" style={{ marginBottom: 12 }}>
        {LABELS.map((l) => (
          <button
            key={l}
            className={l === label ? "button button-primary" : "button"}
            onClick={() => setLabel(l)}
          >
            {l}
          </button>
        ))}
      </div>

      {findings.loading && !findings.data ? (
        <Loading />
      ) : findings.error ? (
        <Notice>{findings.error}</Notice>
      ) : (
        <div className="table-wrap">
          {rows.length === 0 ? (
            <EmptyState>
              No {label.toLowerCase()} files found at rest.
            </EmptyState>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>File</th>
                  <th>Device</th>
                  <th className="num">Size</th>
                  <th>Contains</th>
                  <th>Last modified</th>
                  <th>First seen</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((f: FindingRow) => (
                  <tr key={f.id}>
                    <td>
                      {/* Paths come off an endpoint and can contain anything a
                          user can name a file. React escapes it; the title
                          carries the full value. */}
                      <span className="path" title={f.path}>
                        {shortPath(f.path)}
                      </span>
                      {f.truncated ? (
                        <div className="tile-note">
                          counts are a floor; the file exceeded the scan budget
                        </div>
                      ) : null}
                      {f.user_applied ? (
                        <div
                          className="tile-note"
                          title="This label came from an operator's own sidecar label (dsctl label set), not from a detector match or a dataset hit."
                        >
                          {label.toLowerCase()} via label floor
                        </div>
                      ) : null}
                    </td>
                    <td className="muted">{f.hostname || "—"}</td>
                    <td className="num">{size(f.size_bytes)}</td>
                    <td className="muted">
                      {describe(f.matches) || "—"}
                      {f.datasets.length > 0 ? (
                        <div className="tile-note attention">
                          {f.datasets
                            .map(
                              (d) =>
                                `${d.records} record${d.records === 1 ? "" : "s"} from ${d.dataset}`,
                            )
                            .join(", ")}
                        </div>
                      ) : null}
                    </td>
                    <td
                      className="muted"
                      title={absoluteTime(f.modified_at ?? null)}
                    >
                      {relativeTime(f.modified_at ?? null)}
                    </td>
                    <td className="muted" title={absoluteTime(f.first_seen)}>
                      {relativeTime(f.first_seen)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      <p className="tile-note" style={{ marginTop: 16 }}>
        A file leaves this list when a completed scan no longer finds it. Scans
        are rate-limited and pause while the machine is in use, so a full pass
        takes hours by design — an inventory that costs someone their laptop for
        an afternoon is one they will turn off.
      </p>
    </>
  );
}
