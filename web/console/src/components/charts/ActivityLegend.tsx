import { Link } from "react-router-dom";
import { cn } from "@/lib/utils";
import { Hint } from "@/components/ui/hint";
import type { ActivityBucket, ChannelKey } from "@/lib/activityChart";
import { CHANNELS, SERIES_LABELS } from "@/lib/activityChart";
import { seriesColor } from "./ActivityChartTooltip";

/**
 * The legend row under the Sensitive activity chart (index-home §4.3): pill
 * chips (colour dot + name + bold channel total) that toggle series, with
 * `aria-pressed`, a "Hide X" / "Show X" tooltip, and an at-least-one-visible
 * guard. In single-series fallback mode the chips are replaced by a hint
 * slot, and "View report →" stays a slot — the module never hard-routes.
 */
export function ActivityLegend({
  buckets,
  hidden,
  hasChannelSplit,
  onToggleChannel,
  hint,
  onOpenReport,
  reportHref,
  reportLabel = "View report",
  className,
}: {
  buckets: ActivityBucket[];
  hidden: ReadonlySet<ChannelKey>;
  hasChannelSplit: boolean;
  onToggleChannel?: (key: ChannelKey) => void;
  /** Shown in place of the chips when there is no per-channel split. */
  hint?: React.ReactNode;
  onOpenReport?: () => void;
  /** When present the report slot is a link to this href, else a button. */
  reportHref?: string;
  reportLabel?: string;
  className?: string;
}) {
  const hasOther = buckets.some((b) => b.other > 0);
  const visibleCount = CHANNELS.filter(
    (c) => !hidden.has(c) && (c !== "other" || hasOther),
  ).length;

  const reportSlot =
    onOpenReport || reportHref ? (
      <Hint
        text="Every event behind this chart, with filters and export"
        side="top"
      >
        {reportHref ? (
          // A router link: a bare href skips the /app base path and lands on
          // the server's 404.
          <Link
            to={reportHref}
            className="text-[13px] font-medium text-primary hover:underline"
            onClick={onOpenReport}
          >
            {reportLabel} <span aria-hidden>→</span>
          </Link>
        ) : (
          <button
            type="button"
            onClick={onOpenReport}
            className="text-[13px] font-medium text-primary hover:underline"
          >
            {reportLabel} <span aria-hidden>→</span>
          </button>
        )}
      </Hint>
    ) : null;

  return (
    <div className={cn("flex flex-wrap items-center gap-2", className)}>
      {hasChannelSplit ? (
        <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2 overflow-x-auto max-sm:flex-nowrap max-sm:[&>*]:shrink-0">
          {CHANNELS.map((key) => {
            const isOn = !hidden.has(key);
            const total = buckets.reduce((s, b) => s + b[key], 0);
            // "Other" (clipboard, print, file writes…) appears only when
            // it carries events: the mockup's five chips otherwise.
            if (key === "other" && total === 0) return null;
            // At least one stays on: the last visible chip can't be hidden.
            const isLastVisible = isOn && visibleCount === 1;
            return (
              <Hint
                key={key}
                text={
                  isOn
                    ? `Hide ${SERIES_LABELS[key]}`
                    : `Show ${SERIES_LABELS[key]}`
                }
                side="top"
              >
                <button
                  type="button"
                  aria-pressed={isOn}
                  aria-label={`${SERIES_LABELS[key]}: ${
                    isOn ? "shown" : "hidden"
                  } (toggle)`}
                  disabled={isLastVisible}
                  onClick={() => !isLastVisible && onToggleChannel?.(key)}
                  className={cn(
                    "flex h-[26px] cursor-pointer items-center gap-1.5 rounded-full border px-2.5 text-xs",
                    "border-border",
                    isOn ? "opacity-100" : "opacity-[0.45]",
                    "disabled:cursor-default",
                  )}
                >
                  <span
                    className="h-2.5 w-2.5 shrink-0 rounded-full"
                    style={{
                      backgroundColor: isOn
                        ? seriesColor(key)
                        : "var(--color-muted-foreground)",
                    }}
                    aria-hidden
                  />
                  <span className="text-foreground">{SERIES_LABELS[key]}</span>
                  <span className="font-semibold tabular-nums text-foreground">
                    {total.toLocaleString("en-US")}
                  </span>
                </button>
              </Hint>
            );
          })}
        </div>
      ) : (
        <div className="min-w-0 flex-1 text-xs text-muted-foreground">
          {hint ?? "Per-channel split arrives with the next server update"}
        </div>
      )}

      {reportSlot && <div className="ml-auto shrink-0">{reportSlot}</div>}
    </div>
  );
}
