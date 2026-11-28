import type {
  ActivityBucket,
  SeriesKey,
} from "@/lib/activityChart";
import { SERIES_LABELS } from "@/lib/activityChart";

function value(b: ActivityBucket, key: SeriesKey): number {
  return key === "total" ? b.total : b[key];
}

/**
 * The visually hidden table behind the chart (CHARTS-AND-MOTION §1, a11y):
 * the same data a screen reader gets from the plot — one row per bucket, a
 * column per visible series ("All channels" in the single-series fallback),
 * plus the bucket total.
 */
export function ActivityChartTable({
  buckets,
  series,
  ariaLabel,
}: {
  buckets: readonly ActivityBucket[];
  series: readonly SeriesKey[];
  ariaLabel: string;
}) {
  return (
    <table className="sr-only" aria-label={ariaLabel}>
      <caption>
        Sensitive activity by {series.length === 1 ? "period" : "channel"}
      </caption>
      <thead>
        <tr>
          <th scope="col">Period</th>
          {series.map((key) => (
            <th key={key} scope="col">
              {SERIES_LABELS[key]}
            </th>
          ))}
          <th scope="col">Total</th>
        </tr>
      </thead>
      <tbody>
        {buckets.map((b) => (
          <tr key={b.t}>
            <th scope="row">
              {b.label[0]}
              {b.label[1] ? `, ${b.label[1]}` : ""}
            </th>
            {series.map((key) => (
              <td key={key}>{value(b, key)}</td>
            ))}
            <td>{b.total}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
