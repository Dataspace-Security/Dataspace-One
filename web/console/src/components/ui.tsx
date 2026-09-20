import type { ReactNode } from "react";
import type { EventRow, RiskBand } from "../lib/api";
import {
  BANDS,
  bandLabel,
  bandOf,
  describeDestination,
  toneOf,
} from "../lib/format";
import { useThemeStore, type Theme } from "../store/theme";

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

const THEME_ICON: Record<Theme, string> = {
  system: "🖥️",
  light: "☀️",
  dark: "🌙",
};

const THEME_LABEL: Record<Theme, string> = {
  system: "Matching your device",
  light: "Light",
  dark: "Dark",
};

/**
 * Cycles system -> light -> dark -> system on each click.
 *
 * A single button rather than a three-way switch, because the sidebar
 * footer is already the narrowest part of the page -- see the note on the
 * Devices table being over its width budget elsewhere in this console. One
 * control, one visible state, is the minimal shape this preference needs.
 */
export function ThemeToggle() {
  const theme = useThemeStore((s) => s.theme);
  const cycle = useThemeStore((s) => s.cycle);
  return (
    <button
      type="button"
      className="button button-small theme-toggle"
      onClick={cycle}
      title={`Theme: ${THEME_LABEL[theme]}. Click to change.`}
      aria-label={`Theme: ${THEME_LABEL[theme]}. Click to change.`}
    >
      <span aria-hidden="true">{THEME_ICON[theme]}</span> {THEME_LABEL[theme]}
    </button>
  );
}

/**
 * Where the data went, on two lines: the kind and the device model, then the
 * hostname, serial or path beneath it.
 *
 * Shared rather than written twice, because the event list and the incident
 * detail show the same events. Two views of one event disagreeing about which
 * device it was is how an analyst stops trusting either.
 */
export function Destination({
  event,
  onSelectDevice,
}: {
  event: EventRow;
  /**
   * Narrow the list to this exact device. Optional, and supplied only by the
   * event list: the incident view has no filter state to drive.
   *
   * It exists because a raw four-hex-digit box is the wrong control for this.
   * Nobody knows vendor ids from memory — they see `0781:5583` on a row that
   * looks wrong and want the rest of it, which is a click, not a form field.
   */
  onSelectDevice?: (q: { vid?: string; detail?: string }) => void;
}) {
  const { device, detail } = describeDestination(event);
  if (!device && !detail) return <>—</>;

  if (onSelectDevice && (event.destination_vid || event.destination_detail)) {
    return (
      <>
        <button
          type="button"
          className="linklike"
          title={
            event.destination_vid
              ? `Show everything sent to devices from vendor ${event.destination_vid}`
              : "Show everything sent here"
          }
          onClick={() =>
            onSelectDevice(
              event.destination_vid
                ? { vid: event.destination_vid }
                : { detail: event.destination_detail },
            )
          }
        >
          {device}
        </button>
        {detail ? (
          <div className="path" title={event.destination_detail}>
            {detail}
          </div>
        ) : null}
      </>
    );
  }

  return (
    <>
      {device}
      {detail ? (
        // The detail comes off an endpoint: a hostname, a serial, or a path
        // somebody chose. React escapes it; the title carries the full value.
        <div className="path" title={event.destination_detail}>
          {detail}
        </div>
      ) : null}
    </>
  );
}
