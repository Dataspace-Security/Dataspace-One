import type { ReactNode } from "react";
import type { RiskBand } from "../lib/api";
import { BANDS, bandLabel, bandOf, toneOf } from "../lib/format";

/** A headline number. No plot: the form heuristic says a handful of numbers is
 *  a KPI row, not a chart. */
export function StatTile({
  label,
  value,
  note,
  attention,
}: {
  label: string;
  value: number | string;
  note?: string;
  attention?: boolean;
}) {
  return (
    <div className="tile">
      <div className="tile-label">{label}</div>
      <div className="tile-value">{value}</div>
      {note ? (
        <div className={attention ? "tile-note attention" : "tile-note"}>
          {note}
        </div>
      ) : null}
    </div>
  );
}

/**
 * Risk badge: status colour plus its label, always together.
 *
 * The dot never carries the meaning on its own — a reader with any form of
 * colour vision deficiency reads the word.
 */
export function RiskBadge({ score }: { score: number }) {
  const band = bandOf(score);
  return (
    <span className="badge" data-tone={toneOf(band)}>
      <span className="badge-dot" aria-hidden="true" />
      {bandLabel(band)} {score}
    </span>
  );
}

export function StatusBadge({ status }: { status: string }) {
  const tone =
    status === "resolved"
      ? "good"
      : status === "investigating"
        ? "warning"
        : "neutral";
  return (
    <span className="badge" data-tone={tone}>
      <span className="badge-dot" aria-hidden="true" />
      {status}
    </span>
  );
}

/**
 * Distribution of open incidents across risk bands.
 *
 * One stacked bar on an ordinal single-hue ramp, with a 2px surface gap between
 * segments and every segment direct-labelled in the legend. The four status
 * colours are deliberately not used here: adjacent in a bar, two of them fall
 * below the normal-vision separation floor.
 */
export function RiskDistribution({
  counts,
}: {
  counts: Record<RiskBand, number>;
}) {
  const total = BANDS.reduce((sum, band) => sum + (counts[band] ?? 0), 0);

  return (
    <div className="card">
      <h2 className="card-title">Open incidents by risk</h2>

      {total === 0 ? (
        <div className="empty-bar" role="img" aria-label="No open incidents" />
      ) : (
        <div
          className="band-bar"
          role="img"
          aria-label={BANDS.map(
            (b) => `${bandLabel(b)} ${counts[b] ?? 0}`,
          ).join(", ")}
        >
          {BANDS.map((band) => {
            const count = counts[band] ?? 0;
            if (count === 0) return null;
            return (
              <div
                key={band}
                className="band-seg"
                data-band={band}
                style={{ flexGrow: count }}
                title={`${bandLabel(band)}: ${count}`}
              />
            );
          })}
        </div>
      )}

      {/* Legend is always present and doubles as the table view: every band is
          named with its count, so nothing depends on reading the colour. */}
      <div className="band-legend">
        {BANDS.map((band) => (
          <span className="band-legend-item" key={band}>
            <span
              className="band-swatch"
              style={{ background: `var(--band-${band})` }}
              aria-hidden="true"
            />
            {bandLabel(band)}{" "}
            <span className="band-legend-count">{counts[band] ?? 0}</span>
          </span>
        ))}
      </div>
    </div>
  );
}

export function Notice({
  tone = "error",
  children,
}: {
  tone?: "error" | "success" | "warning";
  children: ReactNode;
}) {
  return <div className={`notice notice-${tone}`}>{children}</div>;
}

export function PageHead({
  title,
  subtitle,
  actions,
}: {
  title: string;
  subtitle?: string;
  actions?: ReactNode;
}) {
  return (
    <div className="page-head">
      <div>
        <h1>{title}</h1>
        {subtitle ? <p>{subtitle}</p> : null}
      </div>
      {actions ? <div>{actions}</div> : null}
    </div>
  );
}

export function EmptyState({ children }: { children: ReactNode }) {
  return <div className="empty">{children}</div>;
}

export function Loading() {
  return <div className="empty">Loading…</div>;
}
