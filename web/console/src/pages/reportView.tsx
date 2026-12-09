import { ArrowDownRight, ArrowUpRight, Minus } from "lucide-react";
import { cn } from "@/lib/utils";
import {
  cellText,
  changeLabel,
  formatFigure,
  trendOf,
  type ChartKind,
  type MetricValue,
  type ReportOutput,
  type ReportResult,
} from "../lib/reports";

/*
 * How a report run is drawn: the summary figures with their change on the
 * previous period, then each section as a chart (when it has one) over its
 * table. The charts are plain SVG, like the console's activity chart, with
 * the table beneath as the accessible reading of the same numbers.
 */

const TREND_CLASS = {
  better: "text-tone-success-fg",
  worse: "text-tone-danger-fg",
  neutral: "text-muted-foreground",
} as const;

export function MetricTile({
  m,
  compared,
}: {
  m: MetricValue;
  compared: boolean;
}) {
  const trend = trendOf(m);
  const Icon =
    m.delta === null || m.delta === undefined || m.delta === 0
      ? Minus
      : m.delta > 0
        ? ArrowUpRight
        : ArrowDownRight;
  return (
    <div
      className="rounded-lg border border-border bg-card p-3"
      data-testid={`metric-${m.id}`}
    >
      <div className="text-[13px] text-muted-foreground">{m.label}</div>
      <div className="mt-1 text-2xl font-semibold tabular-nums">
        {formatFigure(m.value, m.unit)}
      </div>
      {m.snapshot ? (
        <div className="mt-1 text-xs text-muted-foreground">
          As it stands now
        </div>
      ) : compared ? (
        <div
          className={cn(
            "mt-1 flex items-center gap-1 text-xs",
            TREND_CLASS[trend],
          )}
        >
          <Icon className="size-3.5" aria-hidden />
          <span>
            {m.delta === null || m.delta === undefined
              ? "No figure for the previous period"
              : `${changeLabel(m)} on the previous period (${formatFigure(
                  m.previous,
                  m.unit,
                )})`}
          </span>
        </div>
      ) : null}
    </div>
  );
}

/** The first numeric column after the group columns: what a chart plots. */
function plotted(result: ReportResult): { label: number; value: number } {
  const value = result.columns.findIndex(
    (c, i) => i > 0 && c.type === "number",
  );
  return { label: 0, value: value < 0 ? -1 : value };
}

const PALETTE = [
  "var(--chart-1, #2563eb)",
  "var(--chart-2, #16a34a)",
  "var(--chart-3, #d97706)",
  "var(--chart-4, #dc2626)",
  "var(--chart-5, #7c3aed)",
  "#0891b2",
  "#db2777",
  "#65a30d",
];

export function ReportChart({
  kind,
  result,
  title,
}: {
  kind: ChartKind | "" | undefined;
  result: ReportResult;
  title: string;
}) {
  if (!kind || kind === "table" || result.rows.length === 0) return null;
  const { label, value } = plotted(result);
  if (value < 0) return null;
  const points = result.rows.slice(0, 40).map((r) => ({
    label:
      cellText(r[label] ?? null, result.columns[label]?.type ?? "string") ||
      "(none)",
    value: typeof r[value] === "number" ? (r[value] as number) : 0,
  }));
  const max = Math.max(1, ...points.map((p) => p.value));
  const W = 640;
  const H = 200;

  if (kind === "pie") {
    const total = points.reduce((s, p) => s + Math.max(0, p.value), 0) || 1;
    let angle = -Math.PI / 2;
    return (
      <figure className="flex flex-wrap items-center gap-6" aria-label={title}>
        <svg viewBox="-100 -100 200 200" className="size-40" role="img">
          <title>{title}</title>
          {points.map((p, i) => {
            const a = (Math.max(0, p.value) / total) * Math.PI * 2;
            const x1 = Math.cos(angle) * 90;
            const y1 = Math.sin(angle) * 90;
            angle += a;
            const x2 = Math.cos(angle) * 90;
            const y2 = Math.sin(angle) * 90;
            const large = a > Math.PI ? 1 : 0;
            if (a >= Math.PI * 2 - 1e-6)
              return (
                <circle key={i} r={90} fill={PALETTE[i % PALETTE.length]} />
              );
            return (
              <path
                key={i}
                d={`M0 0 L${x1} ${y1} A90 90 0 ${large} 1 ${x2} ${y2} Z`}
                fill={PALETTE[i % PALETTE.length]}
              />
            );
          })}
        </svg>
        <ul className="space-y-1 text-[13px]">
          {points.map((p, i) => (
            <li key={i} className="flex items-center gap-2">
              <span
                className="inline-block size-2.5 rounded-sm"
                style={{ background: PALETTE[i % PALETTE.length] }}
              />
              {p.label}: {formatFigure(p.value)}
            </li>
          ))}
        </ul>
      </figure>
    );
  }

  if (kind === "line") {
    const step = points.length > 1 ? W / (points.length - 1) : 0;
    const path = points
      .map(
        (p, i) =>
          `${i === 0 ? "M" : "L"}${i * step} ${H - (p.value / max) * (H - 10)}`,
      )
      .join(" ");
    return (
      <figure aria-label={title}>
        <svg
          viewBox={`0 -5 ${W} ${H + 10}`}
          className="h-48 w-full"
          role="img"
          preserveAspectRatio="none"
        >
          <title>{title}</title>
          <path
            d={path}
            fill="none"
            stroke={PALETTE[0]}
            strokeWidth={2}
            vectorEffect="non-scaling-stroke"
          />
        </svg>
        <figcaption className="mt-1 flex justify-between text-xs text-muted-foreground">
          <span>{points[0]?.label}</span>
          <span>highest {formatFigure(max)}</span>
          <span>{points[points.length - 1]?.label}</span>
        </figcaption>
      </figure>
    );
  }

  // bar
  return (
    <figure aria-label={title} className="space-y-1">
      {points.map((p, i) => (
        <div key={i} className="flex items-center gap-2 text-[13px]">
          <span className="w-40 shrink-0 truncate" title={p.label}>
            {p.label}
          </span>
          <span className="h-3 flex-1 rounded-sm bg-secondary">
            <span
              className="block h-3 rounded-sm"
              style={{
                width: `${Math.max(1, (p.value / max) * 100)}%`,
                background: PALETTE[0],
              }}
            />
          </span>
          <span className="w-16 shrink-0 text-right tabular-nums">
            {formatFigure(p.value)}
          </span>
        </div>
      ))}
    </figure>
  );
}

export function ResultTable({ result }: { result: ReportResult }) {
  if (result.rows.length === 0)
    return (
      <p className="text-[13px] text-muted-foreground">
        Nothing to show for this period.
      </p>
    );
  return (
    <div className="max-h-[420px] overflow-auto rounded-md border border-border">
      <table className="w-full text-[13px]">
        <thead className="sticky top-0 bg-card">
          <tr>
            {result.columns.map((c) => (
              <th
                key={c.id}
                scope="col"
                className={cn(
                  "border-b border-border px-2 py-1.5 text-left font-medium",
                  c.type === "number" && "text-right",
                )}
              >
                {c.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {result.rows.map((r, i) => (
            <tr key={i} className="border-b border-border/60 last:border-0">
              {r.map((v, j) => (
                <td
                  key={j}
                  className={cn(
                    "px-2 py-1",
                    result.columns[j]?.type === "number" &&
                      "text-right tabular-nums",
                  )}
                >
                  {cellText(v, result.columns[j]?.type ?? "string")}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
      {result.truncated && (
        <p className="border-t border-border px-2 py-1 text-xs text-muted-foreground">
          Only the first {result.limit.toLocaleString("en-IN")} rows are shown
          and exported. Narrow the period or add a filter to see the rest.
        </p>
      )}
    </div>
  );
}

export function ReportRun({ out }: { out: ReportOutput }) {
  const compared = Boolean(out.previous);
  return (
    <div className="space-y-5" aria-label={`${out.title} results`}>
      <p className="text-[13px] text-muted-foreground">
        {out.period.from} to {out.period.to} ({out.period.days} days)
        {out.previous &&
          `, compared with ${out.previous.from} to ${out.previous.to}`}
        .
      </p>
      {out.metrics.length > 0 && (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {out.metrics.map((m) => (
            <MetricTile key={m.id} m={m} compared={compared} />
          ))}
        </div>
      )}
      {out.sections.map((s) => (
        <section key={s.id} className="space-y-2">
          <h3 className="text-sm font-semibold">
            {s.title}
            {s.snapshot && (
              <span className="ml-2 text-xs font-normal text-muted-foreground">
                as it stands now
              </span>
            )}
          </h3>
          <ReportChart kind={s.chart} result={s.result} title={s.title} />
          <ResultTable result={s.result} />
        </section>
      ))}
    </div>
  );
}
