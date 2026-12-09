import { useState } from "react";
import { Braces, Database, Download, Fingerprint, Laptop } from "lucide-react";
import { motion } from "motion/react";
import {
  api,
  type SessionInfo,
  type UsageDays,
  type UsageQuota,
  type UsageReport,
} from "../lib/api";
import { useAsync } from "../lib/useAsync";
import {
  barGap,
  channelStep,
  chartTop,
  compact,
  csvFilename,
  dayLabel,
  formatQuotaValue,
  meterAttn,
  meterPct,
  meterTone,
  quotaTone,
  scaleBars,
  type MeterTone,
} from "../lib/usage";
import { Notice } from "../components/ui";
import { humanize } from "../lib/format";
import { shortDate } from "../lib/billing";
import { StaggerChildVariants, useStaggerContainer } from "@/lib/motion";
import { cn } from "@/lib/utils";
import { buttonVariants } from "@/components/ui/button";
import { StatusChip, statusToneOf } from "@/components/ui/status-chip";
import { PageHeader } from "../components/PageHeader";
import { ErrorState } from "../components/ErrorState";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { InfoTooltip } from "../components/InfoTooltip";

/**
 * Usage & quotas: what this workspace consumes against what the server allows.
 *
 * Nothing on this page is a new collector. Seats are the Devices page's live
 * count, the chart is the Events table bucketed by day, the quota peaks are
 * the same rows' high-water marks, and every limit is the server's own
 * constant -- so a row whose limit reads "no cap" is a row this server
 * genuinely does not bound, not a plan tier the page is hiding. The metered
 * block is the same read the Billing page's ledger shows, so a tile here
 * and an invoice there never disagree.
 */

// Segmented keys on strings; the range is a number everywhere else.
type RangeKey = "7" | "30" | "90";
const RANGES: readonly { value: RangeKey; label: string }[] = [
  { value: "7", label: "7 d" },
  { value: "30", label: "30 d" },
  { value: "90", label: "90 d" },
];
const RANGE_DAYS: Record<RangeKey, UsageDays> = { "7": 7, "30": 30, "90": 90 };

const CHANNEL_LABELS: Record<string, string> = {
  ai_prompt: "AI prompt",
  ai_response: "AI response",
  archive: "Archive",
  browser_upload: "Browser upload",
  clipboard: "Clipboard",
  cloud_sync: "Cloud sync",
  code_push: "Code push",
  email: "Email",
  file: "File",
  fim: "File integrity",
  network_share: "Network share",
  print: "Print",
  removable: "Removable",
  screenshot: "Screenshot",
  bluetooth: "Bluetooth",
  messaging: "Messaging apps",
  rdp: "Remote Desktop",
  file_transfer: "File transfer",
  usb: "USB",
};

const TITLE = "Usage & quotas";
const DESCRIPTION =
  "What this workspace consumes against what the server allows. Nothing here is billed by the event: seats are the flat meter and paid add-ons meter their live endpoints. Quotas exist to keep one tenant from slowing another.";

/** The card every block on the page sits in (DESIGN-SYSTEM §3). */
const CARD = "rounded-lg border border-border bg-card shadow-sm";

function SectionHead({
  title,
  aside,
}: {
  title: string;
  aside?: React.ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
      <h2 className="text-[15px] font-semibold tracking-tight text-foreground">
        {title}
      </h2>
      {aside ? (
        <span className="text-xs text-foreground-secondary">{aside}</span>
      ) : null}
    </div>
  );
}

export function Usage({
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const [days, setDays] = useState<UsageDays>(30);
  const [message, setMessage] = useState<string | undefined>();
  const stagger = useStaggerContainer();

  const usage = useAsync(() => api.usage(days), [days], { onUnauthenticated });

  if (usage.loading && !usage.data)
    return (
      <div className="flex flex-col gap-5">
        <PageHeader title={TITLE} description={DESCRIPTION} />
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          {[0, 1, 2, 3].map((i) => (
            <BlockSkeleton key={i} rows={3} size="sm" />
          ))}
        </div>
        <BlockSkeleton label="Loading usage" rows={6} size="lg" />
      </div>
    );
  if (usage.error)
    return (
      <div className="flex flex-col gap-5">
        <PageHeader title={TITLE} description={DESCRIPTION} />
        <div className={CARD}>
          <ErrorState
            what="usage"
            hint={usage.error}
            onRetry={usage.reload}
            retrying={usage.loading}
          />
        </div>
      </div>
    );
  if (!usage.data) return null;

  const u = usage.data;

  return (
    <motion.div {...stagger} className="flex flex-col gap-5">
      <motion.div variants={StaggerChildVariants}>
        <PageHeader
          title={TITLE}
          description={DESCRIPTION}
          actions={
            <>
              <RangeTabs
                value={String(days) as RangeKey}
                onChange={(v) => {
                  setDays(RANGE_DAYS[v]);
                  setMessage(undefined);
                }}
              />
              <InfoTooltip text="Downloads a CSV file with one row per day of the chosen range: the day, its event count and how many would block.">
                <a
                  className={buttonVariants({ intent: "export", size: "sm" })}
                  href={api.usageExportURL(days)}
                  download={csvFilename(days)}
                  onClick={() =>
                    setMessage(
                      `${csvFilename(days)} is downloading: one row per day, detector counts only.`,
                    )
                  }
                >
                  <Download aria-hidden="true" />
                  Usage report
                </a>
              </InfoTooltip>
            </>
          }
        />
      </motion.div>

      {message ? (
        <motion.div variants={StaggerChildVariants}>
          <Notice tone="success">{message}</Notice>
        </motion.div>
      ) : null}

      <motion.div variants={StaggerChildVariants}>
        <Meters u={u} days={days} />
      </motion.div>

      <motion.div
        variants={StaggerChildVariants}
        className="grid items-start gap-5 xl:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)]"
      >
        <DailyChart u={u} days={days} />

        <div className="flex min-w-0 flex-col gap-5">
          <ByChannel u={u} />
          <Quotas u={u} />
          <Metered u={u} />
        </div>
      </motion.div>
    </motion.div>
  );
}

/**
 * The range control (DESIGN-SYSTEM §5 segmented control): a tablist whose
 * selected segment is solid teal, the others a teal tint on hover.
 */
function RangeTabs({
  value,
  onChange,
}: {
  value: RangeKey;
  onChange: (v: RangeKey) => void;
}) {
  return (
    <div
      role="tablist"
      aria-label="Range"
      className="inline-flex items-center gap-0.5 rounded-md border border-border bg-muted p-[3px]"
    >
      {RANGES.map((r) => {
        const on = r.value === value;
        return (
          <button
            key={r.value}
            type="button"
            role="tab"
            aria-selected={on}
            data-slot="toggle-group-item"
            onClick={() => onChange(r.value)}
            className={cn(
              "h-7 rounded-[6px] px-3 text-[13px] font-medium transition-colors",
              on
                ? "bg-gradient-to-b from-primary to-primary-hover text-primary-foreground shadow-sm dark:from-primary-hover dark:to-primary"
                : "text-foreground-secondary hover:bg-[color-mix(in_srgb,var(--primary)_10%,transparent)] hover:text-foreground",
            )}
          >
            {r.label}
          </button>
        );
      })}
    </div>
  );
}

/* --- Meters --------------------------------------------------------------- */

interface Meter {
  icon: React.ReactNode;
  label: string;
  used: number | null;
  limit: number | null;
  note: string;
  format: (n: number) => string;
}

function metersFor(u: UsageReport, days: UsageDays): Meter[] {
  const seatsNote =
    u.seats.left !== null
      ? `${u.seats.left} left` +
        (u.seats.source === "licence" ? " · licence seats" : "")
      : "no seat cap on this deployment";

  const oldest =
    u.retention.oldest_event_days !== null && u.retention.oldest_event_at
      ? `days of events kept · oldest ${shortDate(u.retention.oldest_event_at)}`
      : "no events held yet";
  const retentionNote = u.retention.is_default
    ? `${oldest} · shipped default`
    : oldest;

  const edmTotal = u.edm.dataset_records + u.edm.fingerprint_shingles;

  return [
    {
      icon: <Laptop aria-hidden="true" />,
      label: "Device seats",
      used: u.seats.used,
      limit: u.seats.max,
      note: seatsNote,
      format: (n) => n.toLocaleString(),
    },
    {
      icon: <Database aria-hidden="true" />,
      label: "Retention used",
      used: u.retention.oldest_event_days ?? 0,
      limit: u.retention.event_days,
      note: retentionNote,
      format: (n) => n.toLocaleString(),
    },
    {
      icon: <Fingerprint aria-hidden="true" />,
      label: "EDM fingerprints",
      used: edmTotal,
      limit: u.edm.limit,
      note:
        `${u.edm.datasets} ${u.edm.datasets === 1 ? "dataset" : "datasets"} · ` +
        `${u.edm.fingerprints} ${u.edm.fingerprints === 1 ? "document" : "documents"} · no plan limit`,
      format: compact,
    },
    {
      icon: <Braces aria-hidden="true" />,
      label: "API requests / min, peak",
      used: u.api.peak_per_minute,
      limit: u.api.limit_per_minute,
      note:
        u.api.peak_per_minute === null
          ? `per signed-in user · peak not recorded over ${days} days`
          : `per signed-in user · last ${days} days`,
      format: (n) => n.toLocaleString(),
    },
  ];
}

/** The meter fill by threshold: primary below 80 %, amber, then red at 95. */
const METER_FILL: Record<MeterTone, string> = {
  accent: "bg-primary",
  warn: "bg-tone-warning-dot",
  crit: "bg-tone-danger-dot",
};

/**
 * The four meters in one card, the Billing & usage mockup's usage block:
 * an icon and label, the big number "of" its limit, an 8 px meter and a
 * caption row (percent used, then the meter's note).
 */
function Meters({ u, days }: { u: UsageReport; days: UsageDays }) {
  return (
    <section className={cn(CARD, "p-5")} aria-label="Meters">
      <div className="grid gap-x-7 gap-y-[18px] md:grid-cols-2 xl:grid-cols-4">
        {metersFor(u, days).map((m) => {
          const pct = m.used === null ? 0 : meterPct(m.used, m.limit);
          const tone = meterTone(pct);
          const attn = meterAttn(pct);
          return (
            <div key={m.label} data-attn={attn} className="min-w-0">
              <div className="flex items-center gap-2 text-[13px] font-medium text-foreground-secondary [&>svg]:size-4 [&>svg]:text-muted-foreground">
                {m.icon}
                {m.label}
              </div>
              <div className="mt-1.5 mb-2 flex items-baseline gap-1.5">
                <b className="text-[22px] font-semibold tracking-tight text-foreground tabular-nums">
                  {m.used === null ? "—" : m.format(m.used)}
                </b>
                <span className="text-[13px] text-muted-foreground tabular-nums">
                  {m.limit === null ? "no cap" : `of ${m.format(m.limit)}`}
                </span>
              </div>
              <div
                className="h-2 overflow-hidden rounded-[4px] bg-muted"
                aria-hidden="true"
              >
                <span
                  data-tone={tone}
                  className={cn("block h-full", METER_FILL[tone])}
                  style={{ width: `${pct}%` }}
                />
              </div>
              <div className="mt-1.5 flex justify-between gap-3 text-xs text-muted-foreground">
                {m.limit !== null && m.used !== null ? (
                  <span
                    className={cn(
                      "shrink-0 tabular-nums",
                      attn === "warn" && "text-tone-warning-fg",
                      attn === "crit" && "text-tone-danger-fg",
                    )}
                  >
                    {pct}% used
                  </span>
                ) : null}
                <span className="min-w-0 text-right">{m.note}</span>
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
}

/* --- Daily chart ---------------------------------------------------------- */

function DailyChart({ u, days }: { u: UsageReport; days: UsageDays }) {
  const top = chartTop(u.events_per_day);
  const bars = scaleBars(u.events_per_day, top);
  const peak = u.events_per_day.reduce((m, d) => Math.max(m, d.total), 0);
  const sumAll = u.events_per_day.reduce((a, d) => a + d.total, 0);
  const sumBlock = u.events_per_day.reduce((a, d) => a + d.would_block, 0);

  return (
    <section
      className={cn(CARD, "flex min-w-0 flex-col gap-3 p-5")}
      aria-label="Events ingested per day"
    >
      <SectionHead
        title="Events ingested per day"
        aside={`Last ${days} days · peak ${compact(peak)} · detector counts only, no contents`}
      />

      <div className="grid min-h-[220px] grid-cols-[44px_1fr] gap-2">
        <div
          className="flex flex-col justify-between text-right text-xs text-foreground-secondary tabular-nums"
          aria-hidden="true"
        >
          <span>{compact(top)}</span>
          <span>{compact(top / 2)}</span>
          <span>0</span>
        </div>
        <div
          className="relative flex min-h-[220px] items-end border-b border-l border-border px-1"
          style={{ gap: barGap(days) }}
          role="img"
          aria-label={`${sumAll.toLocaleString()} events over ${days} days, ${sumBlock.toLocaleString()} would block`}
        >
          <div
            className="pointer-events-none absolute inset-x-0 top-1/2 border-t border-dashed border-border"
            aria-hidden="true"
          />
          {bars.map((b) => (
            <div
              key={b.day}
              className="flex h-[calc(100%-18px)] min-w-[2px] flex-1 flex-col justify-end gap-px"
              title={`${dayLabel(b.day)}: ${b.total.toLocaleString()} ${b.total === 1 ? "event" : "events"}, ${b.wouldBlock.toLocaleString()} would block`}
            >
              <span
                className="block rounded-t-[2px] bg-tone-danger-dot"
                style={{
                  height: `${b.blockPct}%`,
                  minHeight: b.wouldBlock > 0 ? 2 : 0,
                }}
              />
              <span
                className="block bg-primary opacity-75"
                style={{
                  height: `${b.restPct}%`,
                  borderRadius: b.wouldBlock > 0 ? 0 : "2px 2px 0 0",
                }}
              />
            </div>
          ))}
        </div>
      </div>

      <div className="flex flex-wrap gap-4 text-xs text-foreground-secondary">
        <span className="inline-flex items-center gap-1.5">
          <span
            className="size-2 shrink-0 rounded-full bg-primary"
            aria-hidden="true"
          />
          All events
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span
            className="size-2 shrink-0 rounded-full bg-tone-danger-dot"
            aria-hidden="true"
          />
          Would block
        </span>
        <span className="ml-auto tabular-nums">
          Totals: {sumAll.toLocaleString()} events · {sumBlock.toLocaleString()}{" "}
          would block
        </span>
      </div>
    </section>
  );
}

/* --- By channel ----------------------------------------------------------- */

/** The ordinal ramp: channel volume is a rank, not a status. */
const RAMP: Record<1 | 2 | 3 | 4, string> = {
  1: "bg-(--ramp-1)",
  2: "bg-(--ramp-2)",
  3: "bg-(--ramp-3)",
  4: "bg-(--ramp-4)",
};

function ByChannel({ u }: { u: UsageReport }) {
  const max = u.by_channel.reduce((m, c) => Math.max(m, c.events), 0);
  return (
    <section
      className={cn(CARD, "flex flex-col gap-2.5 p-5")}
      aria-label="By channel"
    >
      <SectionHead title="By channel" />
      {u.by_channel.length === 0 ? (
        <p className="text-[13px] text-foreground-secondary">
          No events in this window.
        </p>
      ) : (
        u.by_channel.map((c) => {
          const step = channelStep(c.events, max);
          return (
            <div
              className="grid grid-cols-[110px_1fr_56px] items-center gap-2.5 text-[12.5px]"
              key={c.channel}
            >
              <span>{CHANNEL_LABELS[c.channel] ?? c.channel}</span>
              <div
                className="h-2 overflow-hidden rounded-full bg-muted"
                aria-hidden="true"
              >
                <span
                  data-step={step}
                  className={cn("block h-full rounded-full", RAMP[step])}
                  style={{ width: `${max > 0 ? (100 * c.events) / max : 0}%` }}
                />
              </div>
              <span className="text-right font-mono text-xs text-foreground-secondary tabular-nums">
                {compact(c.events)}
              </span>
            </div>
          );
        })
      )}
    </section>
  );
}

/* --- Quotas --------------------------------------------------------------- */

const STATE_LABELS: Record<UsageQuota["state"], string> = {
  ok: "OK",
  near: "Near",
  over: "Over",
};

/** The data-table header cell (mockup `.dt-wrap .t th`). */
const TH =
  "h-[42px] px-3 text-left font-sans text-xs font-medium whitespace-nowrap text-muted-foreground";

function Quotas({ u }: { u: UsageReport }) {
  return (
    <section className={cn(CARD, "overflow-hidden")} aria-label="Quotas">
      <div className="px-5 pt-4 pb-3">
        <SectionHead title="Quotas" aside="per workspace" />
      </div>
      <div className="relative max-w-full overflow-x-auto border-t border-border">
        <table className="w-full border-collapse text-sm">
          <thead>
            <tr className="bg-head">
              <th scope="col" className={TH}>
                Limit
              </th>
              <th scope="col" className={TH}>
                Plan
              </th>
              <th scope="col" className={TH}>
                Peak
              </th>
              <th scope="col" className={TH}>
                <span className="sr-only">State</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {u.quotas.map((q) => (
              <tr key={q.id} title={q.note} className="border-t border-border">
                <td className="h-[52px] px-3">{q.name}</td>
                <td className="px-3 font-mono text-[13px] tabular-nums">
                  {formatQuotaValue(q.limit, q.unit, "limit")}
                </td>
                <td className="px-3 font-mono text-[13px] tabular-nums">
                  {formatQuotaValue(q.peak, q.unit, "peak")}
                </td>
                <td className="px-3">
                  <StatusChip tone={statusToneOf(quotaTone(q.state))}>
                    {STATE_LABELS[q.state]}
                  </StatusChip>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="border-t border-border px-5 py-3 text-[12.5px] text-foreground-secondary">
        {u.ingest.throttle_drops_events
          ? "Hitting the ingest limit drops the batch that crossed it."
          : "Hitting a quota never drops an event on the server: a throttled batch is refused with a retry time and stays spooled on the endpoint until it is accepted. An endpoint whose spool overflows discards its oldest telemetry, never a block or quarantine record, and the Devices page shows that machine as lost."}
      </p>
    </section>
  );
}

/* --- Metered paid features ------------------------------------------------ */

/**
 * The metered side of usage: one line per paid feature this period, priced
 * live by the deployment's price source with the platform kill switch
 * applied, and summed. The same read the Billing page's ledger shows, so a
 * tile here and the invoice it lands on never disagree.
 *
 * A feature the kill switch holds produces no line at all; a metered
 * feature with no live endpoint yet shows its zero, not a hidden row.
 */
function Metered({ u }: { u: UsageReport }) {
  const lines = u.metering.lines;
  return (
    <section
      className={cn(CARD, "overflow-hidden")}
      aria-label="Metered this period"
    >
      <div className="px-5 pt-4 pb-3">
        <SectionHead title="Metered this period" />
      </div>
      {lines.length === 0 ? (
        <p className="px-5 pb-3 text-[13px] text-foreground-secondary">
          No metered features on this workspace: nothing is entitled to a paid
          add-on, or every add-on the kill switch holds. Seats stay the only
          flat meter; a line lands here the moment a paid add-on is entitled,
          with its endpoint count at zero until one runs it.
        </p>
      ) : (
        <div className="relative max-w-full overflow-x-auto border-t border-border">
          <table className="w-full border-collapse text-sm">
            <thead>
              <tr className="bg-head">
                <th scope="col" className={TH}>
                  Feature
                </th>
                <th scope="col" className={cn(TH, "text-right")}>
                  Endpoints
                </th>
              </tr>
            </thead>
            <tbody>
              {lines.map((l) => (
                <tr
                  key={`${l.product}-${l.feature}`}
                  className="border-t border-border"
                >
                  <td className="h-[52px] px-3">
                    <span className="font-mono text-[13px]">
                      {humanize(l.product)} · {humanize(l.feature)}
                    </span>
                  </td>
                  <td className="px-3 text-right font-mono text-[13px] tabular-nums">
                    {l.distinct_endpoints}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="border-t border-border px-5 py-3 text-[12.5px] text-foreground-secondary">
        Endpoints count distinct machines with the feature on. Pricing is agreed
        with Dataspace, so no price is shown here.
      </p>
    </section>
  );
}
