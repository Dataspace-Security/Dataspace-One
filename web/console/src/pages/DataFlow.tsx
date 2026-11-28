import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import {
  ArrowRight,
  Ban,
  Download,
  Gauge,
  Info,
  RefreshCw,
  Route,
  Split,
} from "lucide-react";
import { motion } from "motion/react";
import { api, type DataFlowEdge } from "../lib/api";
import {
  absoluteTime,
  channelColor,
  channelLabel,
  relativeTime,
} from "../lib/format";
import {
  DATA_FLOW_WINDOWS,
  FLOW_MIN_WIDTH,
  FLOW_WIDTH,
  columnX,
  DEFAULT_WINDOW_HOURS,
  NODE_WIDTH,
  dataFlowCsv,
  dataFlowTotals,
  destOf,
  edgeKey,
  flowLayout,
  linkPath,
  niceAxisMax,
  type FlowNode,
} from "../lib/dataFlow";
import { useAsync } from "../lib/useAsync";
import { StaggerChildVariants, useStaggerContainer } from "@/lib/motion";
import { cn } from "@/lib/utils";
import { useMediaQuery } from "@/lib/useMediaQuery";
import { CHIP_TINT, STATUS_TONE_CLASS } from "@/components/ui/status-chip";
import { Button } from "@/components/ui/button";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { InfoTooltip } from "../components/InfoTooltip";
import { ErrorState } from "../components/ErrorState";
import { EmptyState } from "../components/EmptyState";
import { BlockSkeleton } from "../components/BlockSkeleton";

/**
 * Where labelled data moved, rolled up by label, channel and destination
 * kind -- the three keys GET /api/v1/analytics/data-flow groups by. The
 * diagram and the table below it are two reads of the same edges; nothing
 * on the page is a dimension the server does not send.
 */
export function DataFlow({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const [windowHours, setWindowHours] = useState(DEFAULT_WINDOW_HOURS);

  // Anchored to the minute, as Events does: a `since` that moves on every
  // render changes the fetch key on every render, and the page refetches
  // until the server throttles it.
  const minute = Math.floor(Date.now() / 60_000) * 60_000;
  const since =
    windowHours > 0
      ? new Date(minute - windowHours * 3600_000).toISOString()
      : undefined;

  const flow = useAsync(() => api.dataFlow(since), [since], {
    onUnauthenticated,
  });

  const edges = flow.data ?? [];
  const totals = dataFlowTotals(edges);
  const windowLabel =
    DATA_FLOW_WINDOWS.find((w) => w.hours === windowHours)?.label ?? "";
  const stagger = useStaggerContainer();

  // The mockup's band order and colours: total (teal), stopped (red), the
  // attention figure (amber; red from 80) and the path figure (green).
  const cells: StatCell[] = [
    {
      key: "events",
      icon: <Split />,
      tileTone: "c1",
      value: totals.events,
      label: "events with labelled data",
      hint: "Every event in this window that a detector labelled, whatever the policy did with it.",
    },
    {
      key: "blocked",
      icon: <Ban />,
      tileTone: "danger",
      value: totals.blocked,
      label: `blocked · ${
        totals.events > 0
          ? Math.round((totals.blocked / totals.events) * 100)
          : 0
      }% of events`,
      hint: "Events a policy actually stopped on the device, as a share of the events on these paths; events that were only logged are not counted.",
    },
    {
      key: "risk",
      icon: <Gauge />,
      tileTone: totals.highestRisk >= 80 ? "danger" : "warn",
      value: totals.highestRisk,
      label: "highest risk · out of 100",
      hint: "The single highest-scored event on any path in this window, not an average.",
    },
    {
      key: "paths",
      icon: <Route />,
      tileTone: "ok",
      value: totals.paths,
      label: "paths tracked",
      hint: "Distinct label, channel and destination-kind combinations with at least one event in this window.",
    },
  ];

  const firstLoad = flow.loading && !flow.data;

  return (
    <motion.div {...stagger} className="flex flex-col gap-5">
      <motion.div variants={StaggerChildVariants}>
        <PageHeader
          title="Data flow"
          description="Where labelled data moved: from label, through a channel, to the kind of destination, across every event."
          actions={
            // One row that never wraps: the window choice, Refresh as an
            // icon button, and the mockup's Export.
            <div className="flex shrink-0 items-center gap-2">
              <WindowControl value={windowHours} onChange={setWindowHours} />
              <InfoTooltip text="Downloads the paths on this page, for this window, as a CSV file; nothing is sent anywhere.">
                <Button
                  intent="export"
                  disabled={edges.length === 0}
                  onClick={() =>
                    downloadCsv(
                      `data-flow-${windowLabel.toLowerCase().replace(/\s+/g, "-")}.csv`,
                      dataFlowCsv(edges),
                    )
                  }
                >
                  <Download aria-hidden="true" />
                  Export
                </Button>
              </InfoTooltip>
              <InfoTooltip text="Asks the server for this window's flows again; nothing else changes.">
                <Button
                  variant="outline"
                  intent="refresh"
                  size="icon"
                  aria-label="Refresh"
                  onClick={flow.reload}
                >
                  <RefreshCw aria-hidden="true" />
                </Button>
              </InfoTooltip>
            </div>
          }
        />
      </motion.div>

      {firstLoad ? (
        <motion.div variants={StaggerChildVariants} className="flex flex-col gap-5">
          <StatBand cells={cells} loading />
          <BlockSkeleton label="Loading data flow" rows={8} size="lg" className="min-h-[400px]" />
        </motion.div>
      ) : flow.error ? (
        <motion.div
          variants={StaggerChildVariants}
          className="rounded-lg border border-border bg-card shadow-sm"
        >
          <ErrorState what="data flow" onRetry={flow.reload} hint={flow.error} />
        </motion.div>
      ) : edges.length === 0 ? (
        <motion.div
          variants={StaggerChildVariants}
          className="rounded-lg border border-border bg-card shadow-sm"
        >
          <EmptyState
            title="No labelled data moved in this window."
            hint="Widen it, or nothing has matched a detector yet."
          />
        </motion.div>
      ) : (
        <>
          <motion.div variants={StaggerChildVariants}>
            <StatBand cells={cells} />
          </motion.div>
          <motion.div variants={StaggerChildVariants} className="min-w-0">
            <FlowCard
              edges={edges}
              windowLabel={windowLabel}
              total={totals.events}
            />
          </motion.div>
          <motion.div variants={StaggerChildVariants} className="min-w-0">
            <PathsTable edges={edges} windowLabel={windowLabel} />
          </motion.div>
        </>
      )}
    </motion.div>
  );
}

/** Hands a CSV built in the browser to the browser as a download. */
function downloadCsv(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/csv" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

/** The window as a segmented control (DESIGN-SYSTEM §5): solid teal when
 *  selected. The same four windows the page always offered. */
function WindowControl({
  value,
  onChange,
}: {
  value: number;
  onChange: (hours: number) => void;
}) {
  return (
    <div
      role="tablist"
      aria-label="Time window"
      className="inline-flex items-center gap-0.5 rounded-md border border-border bg-muted p-[3px]"
    >
      {DATA_FLOW_WINDOWS.map((w) => {
        const on = w.hours === value;
        return (
          <button
            key={w.hours}
            type="button"
            role="tab"
            aria-selected={on}
            aria-label={w.label}
            onClick={() => onChange(w.hours)}
            className={cn(
              "h-7 rounded-[6px] px-3 text-[13px] whitespace-nowrap transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring",
              on
                ? "bg-gradient-to-b from-primary to-primary-hover font-semibold text-primary-foreground shadow-[0_1px_3px_color-mix(in_srgb,var(--primary)_40%,transparent)] dark:from-primary-hover dark:to-primary"
                : "font-medium text-foreground-secondary hover:bg-primary/10 hover:text-foreground",
            )}
          >
            {w.short}
          </button>
        );
      })}
    </div>
  );
}

function capitalise(s: string): string {
  return s ? s.charAt(0).toUpperCase() + s.slice(1) : s;
}

function nodeName(n: FlowNode): string {
  if (n.column === "channel") return channelLabel(n.key);
  if (n.column === "destination") return n.key ? capitalise(n.key) : "Not recorded";
  return n.key;
}

function nodeColor(n: FlowNode): string {
  if (n.column === "channel") return channelColor(n.key);
  if (n.column === "destination") return "var(--primary)";
  return "var(--muted-foreground)";
}

/**
 * Label → channel → destination kind, band width the number of events.
 * Every band carries its count in a native tooltip; the table below holds
 * the same numbers for anyone who cannot use the diagram.
 */
function FlowCard({
  edges,
  windowLabel,
  total,
}: {
  edges: DataFlowEdge[];
  windowLabel: string;
  total: number;
}) {
  // Drawn at the card's own width, so text in the diagram stays 12 px
  // rather than scaling with a stretched viewBox.
  const box = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(FLOW_WIDTH);
  useEffect(() => {
    const el = box.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const measure = () =>
      setWidth(Math.max(FLOW_MIN_WIDTH, Math.floor(el.clientWidth) - 40));
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  const layout = useMemo(() => flowLayout(edges, width), [edges, width]);
  const COLUMN_X = columnX(layout.width);
  const channels = useMemo(
    () => [...new Set(edges.map((e) => e.channel))],
    [edges],
  );
  const pct = (v: number) => (total > 0 ? Math.round((v / total) * 100) : 0);

  return (
    <section
      aria-labelledby="flow-title"
      className="overflow-hidden rounded-lg border border-border bg-card shadow-sm"
    >
      <div className="mb-3 flex flex-wrap items-start justify-between gap-4 px-5 pt-5 lg:flex-nowrap">
        <div className="min-w-0 lg:shrink-0">
          <h2 id="flow-title" className="mb-0.5 text-[15px] font-semibold tracking-tight text-foreground">
            Label → channel → destination
          </h2>
          <p className="text-[13px] text-foreground-secondary">
            {windowLabel} · {total.toLocaleString()} events · band width is the
            number of events
          </p>
        </div>
        <ul className="m-0 flex list-none flex-wrap items-center gap-x-3.5 gap-y-1 p-0 text-xs leading-[18px] text-foreground-secondary lg:min-w-0 lg:flex-1 lg:justify-end lg:pt-0.5" aria-label="Channels">
          {channels.map((c) => (
            <li key={c} className="inline-flex items-center gap-1.5">
              <span
                aria-hidden="true"
                className="size-2.5 rounded-[3px]"
                style={{ background: channelColor(c) }}
              />
              {channelLabel(c)}
            </li>
          ))}
        </ul>
      </div>

      <div ref={box} className="overflow-x-auto px-5 pb-3">
        <svg
          viewBox={`0 0 ${layout.width} ${layout.height}`}
          width={layout.width}
          height={layout.height}
          className="block"
          role="img"
          aria-label={`Flow of ${total.toLocaleString()} labelled events from label to channel to destination kind`}
        >
          {(
            [
              ["label", "LABEL", "end", COLUMN_X.label + NODE_WIDTH],
              ["channel", "CHANNEL", "middle", COLUMN_X.channel + NODE_WIDTH / 2],
              ["destination", "DESTINATION", "start", COLUMN_X.destination],
            ] as const
          ).map(([k, text, anchor, x]) => (
            <text
              key={k}
              x={x}
              y={12}
              textAnchor={anchor}
              className="fill-muted-foreground text-[11px] font-semibold tracking-wide"
            >
              {text}
            </text>
          ))}
          <g>
            {layout.links.map((l, i) => (
              <path
                key={i}
                d={linkPath(l)}
                fill="none"
                stroke={
                  l.from.column === "label" ? channelColor(l.to.key) : channelColor(l.from.key)
                }
                strokeWidth={l.width}
                className="opacity-30 transition-opacity duration-150 hover:opacity-60"
              >
                <title>{`${nodeName(l.from)} → ${nodeName(l.to)}: ${l.value.toLocaleString()} event${l.value === 1 ? "" : "s"}`}</title>
              </path>
            ))}
          </g>
          <g>
            {layout.nodes.map((n) => {
              const showText = n.height >= 12 || layout.nodes.filter((m) => m.column === n.column).length <= 12;
              const left = n.column === "label";
              const tx = left ? n.x - 8 : n.x + NODE_WIDTH + 8;
              const cy = n.y + n.height / 2;
              return (
                <g key={`${n.column}-${n.key}`}>
                  <rect
                    x={n.x}
                    y={n.y}
                    width={NODE_WIDTH}
                    height={n.height}
                    rx={3}
                    fill={nodeColor(n)}
                  >
                    <title>{`${nodeName(n)}: ${n.value.toLocaleString()} events (${pct(n.value)}%)`}</title>
                  </rect>
                  {showText && n.column === "channel" ? (
                    <text
                      x={tx}
                      y={cy}
                      dominantBaseline="middle"
                      className="fill-foreground text-[12px]"
                      style={{ paintOrder: "stroke", stroke: "var(--card)", strokeWidth: 3 }}
                    >
                      <tspan className="font-semibold">{nodeName(n)}</tspan>
                      <tspan className="fill-foreground-secondary">{`  ${n.value.toLocaleString()}`}</tspan>
                    </text>
                  ) : showText ? (
                    <text
                      x={tx}
                      y={cy - (n.height >= 26 ? 7 : 0)}
                      dominantBaseline="middle"
                      textAnchor={left ? "end" : "start"}
                      className="fill-foreground text-[12px]"
                      style={{ paintOrder: "stroke", stroke: "var(--card)", strokeWidth: 3 }}
                    >
                      <tspan className="font-semibold">{nodeName(n)}</tspan>
                      {n.height >= 26 ? (
                        <tspan x={tx} dy={15} className="fill-foreground-secondary font-normal">
                          {`${n.value.toLocaleString()} · ${pct(n.value)}%`}
                        </tspan>
                      ) : (
                        <tspan className="fill-foreground-secondary">
                          {`  ${n.value.toLocaleString()} · ${pct(n.value)}%`}
                        </tspan>
                      )}
                    </text>
                  ) : null}
                </g>
              );
            })}
          </g>
        </svg>
      </div>

      <p className="flex items-start gap-2 border-t border-border px-5 py-3 text-[12.5px] text-foreground-secondary">
        <Info aria-hidden="true" className="mt-0.5 size-3.5 shrink-0" />
        <span>
          Only labelled events are counted: an event no detector matched carries
          nothing this view calls sensitive. Destination is the kind of place
          the data went. Hover a band for its count; every path is listed below.
        </span>
      </p>
    </section>
  );
}

/**
 * Every path, one row each, in the order the server returns them (busiest
 * first) -- the mockup's "Top flows" table, with every row rather than the
 * top six, because this page always listed them all. The meter shares one
 * axis across rows so any two compare; the split chips print what the
 * meter cannot.
 */
function PathsTable({
  edges,
  windowLabel,
}: {
  edges: DataFlowEdge[];
  windowLabel: string;
}) {
  const phone = useMediaQuery("(max-width: 767.98px)");
  const maxEvents = Math.max(...edges.map((e) => e.events));
  const axisMax = niceAxisMax(maxEvents);
  return (
    <section aria-labelledby="paths-title">
      <div className="mb-2.5 flex flex-wrap items-baseline gap-3">
        <h2 id="paths-title" className="text-base font-semibold tracking-tight text-foreground">
          Events by path
        </h2>
        <span className="ml-auto text-xs text-muted-foreground">
          Label, channel and destination, {windowLabel.toLowerCase()}
        </span>
      </div>
      <div className="overflow-hidden rounded-lg border border-border bg-card shadow-sm">
        {phone ? (
          <ul aria-label="Paths">
            {edges.map((e, i) => (
              <PathCard key={edgeKey(e)} edge={e} rank={i + 1} />
            ))}
          </ul>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[860px] border-collapse text-sm">
              <thead>
                <tr className="bg-head text-left font-sans text-xs font-medium text-muted-foreground [&>th]:font-sans [&>th]:font-medium">
                  <th scope="col" className="h-[42px] w-10 px-3 pl-4">#</th>
                  <th scope="col" className="h-[42px] px-3">Path</th>
                  <th scope="col" className="h-[42px] px-3">Events</th>
                  <th scope="col" className="h-[42px] px-3">
                    <InfoTooltip text="Reached its destination · blocked by a policy on the device">
                      <span tabIndex={0} className="cursor-help">Outcome split</span>
                    </InfoTooltip>
                  </th>
                  <th scope="col" className="h-[42px] px-3">Destination</th>
                  <th scope="col" className="h-[42px] px-3">Highest risk</th>
                  <th scope="col" className="h-[42px] px-3 pr-4">Last seen</th>
                </tr>
              </thead>
              <tbody>
                {edges.map((e, i) => (
                  <PathRow key={edgeKey(e)} edge={e} axisMax={axisMax} rank={i + 1} />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      <div className="flex flex-wrap items-center justify-between gap-2 px-1 pt-3 text-[13px] text-muted-foreground">
        <span>
          {edges.length.toLocaleString()} {edges.length === 1 ? "path" : "paths"} · busiest first
        </span>
        <span className="flex flex-wrap items-center gap-x-4 gap-y-1">
          <span>Full meter = {axisMax.toLocaleString()} events</span>
          <InfoTooltip text="Opens the Events page; set its time range there to match this window.">
            <Link
              to="/events"
              className="inline-flex items-center gap-1 font-medium text-link underline-offset-4 hover:underline"
            >
              Open all in Events
              <ArrowRight aria-hidden="true" className="size-3.5" />
            </Link>
          </InfoTooltip>
        </span>
      </div>
    </section>
  );
}

function PathName({ edge }: { edge: DataFlowEdge }) {
  return (
    <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-0.5">
      <span className="text-foreground">{edge.label}</span>
      <ArrowRight aria-hidden="true" className="size-[13px] text-muted-foreground" />
      <span className="inline-flex items-center gap-1.5 whitespace-nowrap font-medium text-foreground">
        <span
          aria-hidden="true"
          className="size-2 rounded-[2px]"
          style={{ background: channelColor(edge.channel) }}
        />
        {channelLabel(edge.channel)}
      </span>
    </span>
  );
}

/** The split's 20 px value chips, with the mockup's hairline in each tone. */
const SPLIT_CHIP =
  "h-5 min-w-7 justify-center border border-[color-mix(in_srgb,currentColor_22%,transparent)] px-1.5 tabular-nums";

function OutcomeSplit({ edge }: { edge: DataFlowEdge }) {
  const escaped = edge.events - edge.blocked;
  return (
    <span className="inline-flex items-center gap-1">
      <InfoTooltip text={`Reached its destination: ${escaped.toLocaleString()}`}>
        <span tabIndex={0} className={cn(CHIP_TINT, STATUS_TONE_CLASS.success, SPLIT_CHIP)}>
          {escaped.toLocaleString()}
        </span>
      </InfoTooltip>
      <InfoTooltip text={`Blocked: ${edge.blocked.toLocaleString()}`}>
        <span tabIndex={0} className={cn(CHIP_TINT, STATUS_TONE_CLASS.danger, SPLIT_CHIP)}>
          {edge.blocked.toLocaleString()}
        </span>
      </InfoTooltip>
    </span>
  );
}

function Meter({ edge, axisMax }: { edge: DataFlowEdge; axisMax: number }) {
  const escaped = edge.events - edge.blocked;
  const barPct = Math.min(100, (edge.events / axisMax) * 100);
  return (
    <div
      className="h-1.5 w-full max-w-[140px] overflow-hidden rounded-full bg-muted"
      title={
        escaped > 0
          ? `${edge.blocked.toLocaleString()} blocked, ${escaped.toLocaleString()} reached its destination`
          : `All ${edge.events.toLocaleString()} event(s) on this path were blocked`
      }
    >
      <div
        className="h-full rounded-full"
        style={{ width: `${barPct}%`, background: channelColor(edge.channel) }}
      />
    </div>
  );
}

function PathRow({
  edge,
  axisMax,
  rank,
}: {
  edge: DataFlowEdge;
  axisMax: number;
  rank: number;
}) {
  return (
    <tr className="h-[54px] border-t border-border/60 transition-colors hover:bg-muted/60">
      <td className="px-3 pl-4 tabular-nums text-muted-foreground">{rank}</td>
      <td className="px-3">
        <PathName edge={edge} />
      </td>
      <td className="px-3">
        <div className="flex items-center gap-2.5">
          <span className="min-w-7 font-semibold tabular-nums text-foreground">
            {edge.events.toLocaleString()}
          </span>
          <Meter edge={edge} axisMax={axisMax} />
        </div>
      </td>
      <td className="px-3">
        <OutcomeSplit edge={edge} />
      </td>
      <td className="px-3 whitespace-nowrap text-foreground-secondary">
        {destOf(edge) || "—"}
      </td>
      <td className="px-3 tabular-nums text-foreground-secondary">
        {edge.max_risk}
      </td>
      <td className="px-3 pr-4 whitespace-nowrap text-foreground-secondary">
        <span title={absoluteTime(edge.last_seen)}>{relativeTime(edge.last_seen)}</span>
      </td>
    </tr>
  );
}

/** Below 768 a row is a card (RESPONSIVE §4): the path and its count, then
 *  the destination, risk and last seen, then the split. */
function PathCard({ edge, rank }: { edge: DataFlowEdge; rank: number }) {
  return (
    <li className="flex flex-col gap-1.5 border-t border-border/60 px-4 py-3 first:border-t-0">
      <div className="flex items-start justify-between gap-3">
        <span className="flex min-w-0 items-start gap-2">
          <span className="tabular-nums text-muted-foreground">{rank}</span>
          <PathName edge={edge} />
        </span>
        <span className="font-semibold tabular-nums text-foreground">
          {edge.events.toLocaleString()}
        </span>
      </div>
      <div className="text-[13px] text-foreground-secondary">
        {destOf(edge) || "—"} · risk {edge.max_risk} ·{" "}
        <span title={absoluteTime(edge.last_seen)}>{relativeTime(edge.last_seen)}</span>
      </div>
      <OutcomeSplit edge={edge} />
    </li>
  );
}
