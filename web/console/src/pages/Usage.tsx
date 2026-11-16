import { useState } from "react";
import { Download } from "lucide-react";
import {
  api,
  type SessionInfo,
  type UsageDays,
  type UsageQuota,
  type UsageReport,
} from "../lib/api";
import { formatINR } from "../lib/billing";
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
} from "../lib/usage";
import { Loading, Notice, PageHead, Segmented } from "../components/ui";
import { humanize } from "../lib/format";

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
  email: "Email attach",
  file: "File",
  fim: "File integrity",
  network_share: "Network share",
  print: "Print",
  removable: "Removable",
  screenshot: "Screenshot",
  usb: "USB",
};

export function Usage({
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const [days, setDays] = useState<UsageDays>(30);
  const [message, setMessage] = useState<string | undefined>();

  const usage = useAsync(() => api.usage(days), [days], { onUnauthenticated });

  if (usage.loading && !usage.data) return <Loading />;
  if (usage.error)
    return (
      <>
        <PageHead title="Usage & quotas" />
        <Notice>{usage.error}</Notice>
      </>
    );
  if (!usage.data) return null;

  const u = usage.data;

  return (
    <>
      <PageHead
        title="Usage & quotas"
        subtitle="What this workspace consumes against what the server allows. Nothing here is billed by the event: seats are the flat meter and paid add-ons meter their live endpoints. Quotas exist to keep one tenant from slowing another."
        actions={
          <div className="usage-actions">
            <Segmented
              kind="tabs"
              label="Range"
              value={String(days) as RangeKey}
              onChange={(v) => {
                setDays(RANGE_DAYS[v]);
                setMessage(undefined);
              }}
              options={RANGES}
            />
            <a
              className="button"
              href={api.usageExportURL(days)}
              download={csvFilename(days)}
              onClick={() =>
                setMessage(
                  `${csvFilename(days)} is downloading: one row per day, detector counts only.`,
                )
              }
            >
              <Download size={14} aria-hidden="true" />
              Usage report
            </a>
          </div>
        }
      />

      {message ? <Notice tone="success">{message}</Notice> : null}

      <Meters u={u} days={days} />

      <div className="usage-grid">
        <DailyChart u={u} days={days} />

        <div className="usage-aside">
          <ByChannel u={u} />
          <Quotas u={u} />
          <Metered u={u} />
        </div>
      </div>
    </>
  );
}

/* --- Meters --------------------------------------------------------------- */

interface Meter {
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
      ? `days of events kept · oldest ${new Date(u.retention.oldest_event_at).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" })}`
      : "no events held yet";
  const retentionNote = u.retention.is_default
    ? `${oldest} · shipped default`
    : oldest;

  const edmTotal = u.edm.dataset_records + u.edm.fingerprint_shingles;

  return [
    {
      label: "Device seats",
      used: u.seats.used,
      limit: u.seats.max,
      note: seatsNote,
      format: (n) => n.toLocaleString(),
    },
    {
      label: "Retention used",
      used: u.retention.oldest_event_days ?? 0,
      limit: u.retention.event_days,
      note: retentionNote,
      format: (n) => n.toLocaleString(),
    },
    {
      label: "EDM fingerprints",
      used: edmTotal,
      limit: u.edm.limit,
      note:
        `${u.edm.datasets} ${u.edm.datasets === 1 ? "dataset" : "datasets"} · ` +
        `${u.edm.fingerprints} ${u.edm.fingerprints === 1 ? "document" : "documents"} · no plan limit`,
      format: compact,
    },
    {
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

function Meters({ u, days }: { u: UsageReport; days: UsageDays }) {
  return (
    <div className="tile-row">
      {metersFor(u, days).map((m) => {
        const pct = m.used === null ? 0 : meterPct(m.used, m.limit);
        const tone = meterTone(pct);
        return (
          <div
            key={m.label}
            className="tile usage-meter"
            data-attn={meterAttn(pct)}
          >
            <div className="usage-meter-head">
              <span className="tile-label">{m.label}</span>
              {m.limit !== null && m.used !== null ? (
                <span className="mono muted">{pct}%</span>
              ) : null}
            </div>
            <div className="tile-value usage-meter-value">
              {m.used === null ? "—" : m.format(m.used)}
              <span className="usage-meter-limit">
                {m.limit === null ? " · no cap" : ` / ${m.format(m.limit)}`}
              </span>
            </div>
            <div className="usage-bar" aria-hidden="true">
              <span style={{ width: `${pct}%` }} data-tone={tone} />
            </div>
            <div className="tile-note">{m.note}</div>
          </div>
        );
      })}
    </div>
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
    <section className="card usage-chart-card">
      <div className="usage-chart-head">
        <h2 className="card-title">Events ingested per day</h2>
        <span className="muted">
          Last {days} days · peak {compact(peak)} · detector counts only, no
          contents
        </span>
      </div>

      <div className="usage-plot">
        <div className="usage-axis" aria-hidden="true">
          <span>{compact(top)}</span>
          <span>{compact(top / 2)}</span>
          <span>0</span>
        </div>
        <div
          className="usage-bars"
          style={{ gap: barGap(days) }}
          role="img"
          aria-label={`${sumAll.toLocaleString()} events over ${days} days, ${sumBlock.toLocaleString()} would block`}
        >
          <div className="usage-midline" aria-hidden="true" />
          {bars.map((b) => (
            <div
              key={b.day}
              className="usage-bar-col"
              title={`${dayLabel(b.day)}: ${b.total.toLocaleString()} ${b.total === 1 ? "event" : "events"}, ${b.wouldBlock.toLocaleString()} would block`}
            >
              <span
                className="usage-seg-block"
                style={{
                  height: `${b.blockPct}%`,
                  minHeight: b.wouldBlock > 0 ? 2 : 0,
                }}
              />
              <span
                className="usage-seg-rest"
                style={{
                  height: `${b.restPct}%`,
                  borderRadius: b.wouldBlock > 0 ? 0 : "2px 2px 0 0",
                }}
              />
            </div>
          ))}
        </div>
      </div>

      <div className="usage-legend">
        <span>
          <span className="usage-swatch" data-seg="rest" aria-hidden="true" />
          All events
        </span>
        <span>
          <span className="usage-swatch" data-seg="block" aria-hidden="true" />
          Would block
        </span>
        <span className="usage-legend-totals">
          Totals: {sumAll.toLocaleString()} events · {sumBlock.toLocaleString()}{" "}
          would block
        </span>
      </div>
    </section>
  );
}

/* --- By channel ----------------------------------------------------------- */

function ByChannel({ u }: { u: UsageReport }) {
  const max = u.by_channel.reduce((m, c) => Math.max(m, c.events), 0);
  return (
    <section className="card usage-channels">
      <h2 className="card-title">By channel</h2>
      {u.by_channel.length === 0 ? (
        <p className="tile-note" style={{ margin: 0 }}>
          No events in this window.
        </p>
      ) : (
        u.by_channel.map((c) => (
          <div className="usage-channel" key={c.channel}>
            <span>{CHANNEL_LABELS[c.channel] ?? c.channel}</span>
            <div className="usage-bar" aria-hidden="true">
              <span
                style={{ width: `${max > 0 ? (100 * c.events) / max : 0}%` }}
                data-step={channelStep(c.events, max)}
              />
            </div>
            <span className="mono muted num">{compact(c.events)}</span>
          </div>
        ))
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

function Quotas({ u }: { u: UsageReport }) {
  return (
    <section className="card usage-quotas">
      <div className="usage-chart-head">
        <h2 className="card-title">Quotas</h2>
        <span className="muted">per workspace</span>
      </div>
      <table>
        <thead>
          <tr>
            <th>Limit</th>
            <th>Plan</th>
            <th>Peak</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          {u.quotas.map((q) => (
            <tr key={q.id} title={q.note}>
              <td>{q.name}</td>
              <td className="mono">
                {formatQuotaValue(q.limit, q.unit, "limit")}
              </td>
              <td className="mono">
                {formatQuotaValue(q.peak, q.unit, "peak")}
              </td>
              <td>
                <span className="badge" data-tone={quotaTone(q.state)}>
                  <span className="badge-dot" aria-hidden="true" />
                  {STATE_LABELS[q.state]}
                </span>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="tile-note" style={{ margin: 0 }}>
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
    <section className="card usage-metered">
      <div className="usage-chart-head">
        <h2 className="card-title">Metered this period</h2>
        <span className="muted">
          total {formatINR(u.metering.total_paise, { decimals: true })}
        </span>
      </div>
      {lines.length === 0 ? (
        <p className="tile-note" style={{ margin: 0 }}>
          No metered features on this workspace: nothing is entitled to a paid
          add-on, or every add-on the kill switch holds. Seats stay the only
          flat meter; a line lands here the moment a paid add-on is entitled,
          with its endpoint count at zero until one runs it.
        </p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Feature</th>
              <th>Endpoints</th>
              <th>Per endpoint / mo</th>
              <th>Amount</th>
            </tr>
          </thead>
          <tbody>
            {lines.map((l) => (
              <tr key={`${l.product}-${l.feature}`}>
                <td>
                  <span className="mono">
                    {humanize(l.product)} · {humanize(l.feature)}
                  </span>
                </td>
                <td className="mono num">{l.distinct_endpoints}</td>
                <td className="mono">{formatINR(l.unit_paise)} / mo</td>
                <td className="mono">
                  {formatINR(l.amount_paise, { decimals: true })}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <p className="tile-note" style={{ margin: 0 }}>
        Endpoints count distinct machines with the feature on, priced per
        endpoint per month; a killed feature is withheld before it is metered
        and never lands here at a zero price.
      </p>
    </section>
  );
}
