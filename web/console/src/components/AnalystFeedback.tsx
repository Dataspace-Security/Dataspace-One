import { p2Api } from "../lib/api-p2";
import { useAsync } from "../lib/useAsync";
import { absoluteTime, detectorShort, relativeTime } from "../lib/format";
import { InfoTooltip } from "./InfoTooltip";

/**
 * Tuning's count of analysts' "Not sensitive?" reports on single events
 * (GA14), per detector, over the same window as the rest of the view. Counts
 * about detectors, never about the people the events were about. Hidden
 * when nobody has reported anything in the window.
 */
export function AnalystFeedbackCard({ days }: { days: number }) {
  const rows = useAsync(
    () => p2Api.feedbackSummary(days).catch(() => []),
    [days],
  );
  const list = rows.data ?? [];
  if (list.length === 0) return null;
  return (
    <section
      className="card rounded-lg border border-border bg-card p-5 shadow-sm"
      style={{ marginTop: 14 }}
    >
      <h3 className="card-title flex items-center gap-1.5">
        Reported as not sensitive
        <InfoTooltip text="Matches an analyst marked “Not sensitive?” on the Events page, per detector, in this window.">
          <span className="text-xs font-normal text-muted-foreground">
            (analysts)
          </span>
        </InfoTooltip>
      </h3>
      <table className="w-full text-[13px]">
        <thead>
          <tr>
            <th className="text-left">Detector</th>
            <th className="text-right">Reports</th>
            <th className="text-right">Events</th>
            <th className="text-left">Last</th>
          </tr>
        </thead>
        <tbody>
          {list.map((d) => (
            <tr key={d.detector || "(none)"}>
              <td>
                {d.detector ? detectorShort(d.detector) : "No detector named"}
              </td>
              <td className="text-right tabular-nums">{d.reports}</td>
              <td className="text-right tabular-nums">{d.events}</td>
              <td title={absoluteTime(d.last_at)}>{relativeTime(d.last_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}
