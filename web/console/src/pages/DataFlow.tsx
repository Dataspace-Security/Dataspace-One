import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  AlertTriangle,
  ArrowRight,
  Ban,
  Download,
  Info,
  RefreshCw,
  Route,
  Split,
} from "lucide-react";
import { motion } from "motion/react";
import { api, type DataFlowEdge } from "../lib/api";
import { p6Api, type GroupFlow } from "../lib/api-p6";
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
  NODE_WIDTH,
  dataFlowCsv,
  destOf,
  edgeKey,
  flowLayout,
  linkPath,
  niceAxisMax,
  type FlowLink,
  type FlowNode,
} from "../lib/dataFlow";
import {
  OUTCOMES,
  flowEvents,
  hoursOfRange,
  outcomeOf,
  rangeOfHours,
  teamEdges,
  teamTotals,
  topPairs,
} from "../lib/dataFlowTeams";
import { detectorLabel } from "../lib/policyForm";
import { useAsync } from "../lib/useAsync";
import { StaggerChildVariants, useStaggerContainer } from "@/lib/motion";
import { cn } from "@/lib/utils";
import { useMediaQuery } from "@/lib/useMediaQuery";
import { CHIP_TINT, STATUS_TONE_CLASS } from "@/components/ui/status-chip";
import { Button, buttonVariants } from "@/components/ui/button";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { InfoTooltip } from "../components/InfoTooltip";
import { ErrorState } from "../components/ErrorState";
import { EmptyState } from "../components/EmptyState";
import { BlockSkeleton } from "../components/BlockSkeleton";

/**
 * Where sensitive data moved: from team (device group), through a channel,
 * to what the policy did -- GET /api/v1/analytics/data-flow?by=group -- and,
 * kept from before, every label → channel → destination-kind path (the
 * plain endpoint). The window lives in the URL (?range=7d|30d|90d|all);
 * Export downloads the server's CSV of the team × channel × outcome counts,
 * which the server audits.
 */

const DEFAULT_HOURS = 24 * 7;

const CHANNEL_HINTS: Record<string, string> = {
  browser_upload: "Uploads, pastes and form posts in the browser",
  email: "Outlook mail, checked as it is sent",
  usb: "Copies to removable drives",
  cloud_sync: "Files written into cloud sync folders",
  ai_prompt: "Text pasted or typed into AI assistants",
};

export function DataFlow({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const [params, setParams] = useSearchParams();
  const windowHours = hoursOfRange(params.get("range")) ?? DEFAULT_HOURS;
  const setWindowHours = (h: number) =>
    setParams(
      (p) => {
        const next = new URLSearchParams(p);
        next.set("range", rangeOfHours(h));
        return next;
      },
      { replace: true },
    );
  const range = rangeOfHours(windowHours);

  // Anchored to the minute, as Events does: a `since` that moves on every
  // render changes the fetch key on every render, and the page refetches
  // until the server throttles it.
  const minute = Math.floor(Date.now() / 60_000) * 60_000;
  const since =
    windowHours > 0
      ? new Date(minute - windowHours * 3600_000).toISOString()
      : undefined;

  const teams = useAsync(() => p6Api.dataFlowByGroup(range), [range], {
    onUnauthenticated,
  });
  const flow = useAsync(() => api.dataFlow(since), [since], {
    onUnauthenticated,
  });

  const edges = flow.data ?? [];
  const windowLabel =
    DATA_FLOW_WINDOWS.find((w) => w.hours === windowHours)?.label ?? "";
  const stagger = useStaggerContainer();
  const t = teams.data ? teamTotals(teams.data) : undefined;

  const cells: StatCell[] = [
    {
      key: "events",
      icon: <Split />,
      tileTone: "c1",
      value: t?.total ?? 0,
      label: "events with sensitive data",
      hint: "Every event in this window that a detector labelled, whatever the policy did with it.",
    },
    {
      key: "would",
      icon: <Ban />,
      tileTone: "danger",
      value: t?.wouldBlock ?? 0,
      label: `would block · ${t?.wouldBlockPct ?? 0}%`,
      hint: `A block rule matched on a device in Monitor mode, so the event was logged, not stopped.${t && t.blocked > 0 ? ` A further ${t.blocked} ${t.blocked === 1 ? "was" : "were"} blocked on devices that enforce.` : ""}`,
    },
    {
      key: "warned",
      icon: <AlertTriangle />,
      tileTone: "warn",
      value: t?.warned ?? 0,
      label: "warned the person",
      hint: "The person saw a warning, or was asked for a reason or an approval, and chose whether to continue.",
    },
    {
      key: "top",
      icon: <Route />,
      tileTone: "c3",
      countUp: false,
      valueLabel: t?.topPath
        ? `${t.topPath.team} → ${channelLabel(t.topPath.channel)}`
        : "None",
      label: t?.topPath
        ? `top would-block path · ${t.topPath.events}`
        : "top would-block path",
      hint: "The team and channel pair with the most would-block events in this window.",
    },
  ];

  const csvName = `data-flow-${windowLabel.toLowerCase().replace(/\s+/g, "-")}.csv`;

  return (
    <motion.div {...stagger} className="flex flex-col gap-5">
      <motion.div variants={StaggerChildVariants}>
        <PageHeader
          title="Data flow"
          description="Where sensitive data moved: from team, through a channel, to what the policy did. File contents never leave the device."
          actions={
            // Wraps on a phone (RV-B-R1): the window choice keeps its own
            // row and scrolls sideways inside itself if it must.
            <div className="flex max-w-full min-w-0 flex-wrap items-center gap-2">
              <WindowControl value={windowHours} onChange={setWindowHours} />
              <InfoTooltip text="Downloads every team, channel and outcome count for this range as CSV.">
                <a
                  href={p6Api.dataFlowCsvUrl(range)}
                  download
                  aria-disabled={!teams.data || teams.data.total === 0}
                  className={cn(
                    buttonVariants({ intent: "export" }),
                    (!teams.data || teams.data.total === 0) &&
                      "pointer-events-none opacity-50",
                  )}
                >
                  <Download aria-hidden="true" />
                  Export
                </a>
              </InfoTooltip>
              <InfoTooltip text="Asks the server for this window's flows again; nothing else changes.">
                <Button
                  variant="outline"
                  intent="refresh"
                  size="icon"
                  aria-label="Refresh"
                  onClick={() => {
                    teams.reload();
                    flow.reload();
                  }}
                >
                  <RefreshCw aria-hidden="true" />
                </Button>
              </InfoTooltip>
            </div>
          }
        />
      </motion.div>

      <motion.div variants={StaggerChildVariants}>
        <StatBand cells={cells} loading={teams.loading && !teams.data} />
      </motion.div>

      <motion.div variants={StaggerChildVariants} className="min-w-0">
        {teams.loading && !teams.data ? (
          <BlockSkeleton
            label="Loading data flow"
            rows={8}
            size="lg"
            className="min-h-[400px]"
          />
        ) : teams.error || !teams.data ? (
          <div className="rounded-lg border border-border bg-card shadow-sm">
            <ErrorState
              what="data flow"
              onRetry={teams.reload}
              hint={teams.error}
            />
          </div>
        ) : teams.data.total === 0 ? (
          <div className="rounded-lg border border-border bg-card shadow-sm">
            <EmptyState
              title="No sensitive data moved in this range."
              hint="Widen the range, or check that policies are in Monitor or Enforce."
            />
          </div>
        ) : (
          <TeamFlowCard
            flows={teams.data.flows}
            windowLabel={windowLabel}
            total={teams.data.total}
          />
        )}
      </motion.div>

      {teams.data && teams.data.total > 0 ? (
        <motion.div variants={StaggerChildVariants} className="min-w-0">
          <TopFlows
            flows={teams.data.flows}
            windowLabel={windowLabel}
            range={range}
          />
        </motion.div>
      ) : null}

      <motion.div variants={StaggerChildVariants} className="min-w-0">
        {flow.loading && !flow.data ? (
          <BlockSkeleton label="Loading paths" rows={6} size="lg" />
        ) : flow.error ? (
          <div className="rounded-lg border border-border bg-card shadow-sm">
            <ErrorState what="paths" onRetry={flow.reload} hint={flow.error} />
          </div>
        ) : edges.length === 0 ? null : (
          <>
            <LabelFlowCard edges={edges} windowLabel={windowLabel} />
            <div className="mt-5">
              <PathsTable
                edges={edges}
                windowLabel={windowLabel}
                onExport={() => downloadCsv(csvName, dataFlowCsv(edges))}
              />
            </div>
          </>
        )}
      </motion.div>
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
      aria-label="Range"
      className="inline-flex max-w-full items-center gap-0.5 overflow-x-auto rounded-md border border-border bg-muted p-[3px]"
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
              "h-7 shrink-0 rounded-[6px] px-3 text-[13px] whitespace-nowrap transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring",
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

/** How one flow diagram names and colours its nodes and bands. */
interface FlowLook {
  captions: readonly [string, string, string];
  nodeName: (n: FlowNode) => string;
  nodeColor: (n: FlowNode) => string;
  bandColor: (l: FlowLink) => string;
}

const TEAM_LOOK: FlowLook = {
  captions: ["TEAM", "CHANNEL", "OUTCOME"],
  nodeName: (n) =>
    n.column === "channel"
      ? channelLabel(n.key)
      : n.column === "destination"
        ? (outcomeOf(n.key)?.label ?? n.key)
        : n.key,
  nodeColor: (n) =>
    n.column === "channel"
      ? channelColor(n.key)
      : n.column === "destination"
        ? (outcomeOf(n.key)?.color ?? "var(--primary)")
        : "var(--muted-foreground)",
  bandColor: (l) =>
    l.from.column === "label"
      ? channelColor(l.to.key)
      : (outcomeOf(l.to.key)?.color ?? channelColor(l.from.key)),
};

const LABEL_LOOK: FlowLook = {
  captions: ["LABEL", "CHANNEL", "DESTINATION"],
  nodeName: (n) =>
    n.column === "channel"
      ? channelLabel(n.key)
      : n.column === "destination"
        ? n.key
          ? capitalise(n.key)
          : "Not recorded"
        : n.key,
  nodeColor: (n) =>
    n.column === "channel"
      ? channelColor(n.key)
      : n.column === "destination"
        ? "var(--primary)"
        : "var(--muted-foreground)",
  bandColor: (l) =>
    l.from.column === "label"
      ? channelColor(l.to.key)
      : channelColor(l.from.key),
};

/** Team → channel → outcome, from the by-team rollup. */
function TeamFlowCard({
  flows,
  windowLabel,
  total,
}: {
  flows: GroupFlow[];
  windowLabel: string;
  total: number;
}) {
  const edges = useMemo(() => teamEdges(flows), [flows]);
  const channels = [...new Set(flows.map((f) => f.channel))];
  const outcomes = OUTCOMES.filter((o) =>
    flows.some((f) => f[o.key] > 0 || o.key !== "blocked"),
  );
  return (
    <FlowCard
      edges={edges}
      total={total}
      look={TEAM_LOOK}
      title="Team → channel → outcome"
      subtitle={`${windowLabel} · ${total.toLocaleString()} events · band width is the number of events`}
      ariaLabel={`Flow of sensitive events from team to channel to outcome: ${total.toLocaleString()} events`}
      legend={
        <>
          {channels.map((c) => (
            <LegendItem
              key={c}
              color={channelColor(c)}
              label={channelLabel(c)}
              hint={
                CHANNEL_HINTS[c] ?? `Events on the ${channelLabel(c)} channel`
              }
            />
          ))}
          <li aria-hidden="true" className="h-3.5 w-px bg-border" />
          {outcomes.map((o) => (
            <LegendItem
              key={o.key}
              color={o.color}
              label={o.label}
              hint={o.hint}
              round
            />
          ))}
        </>
      }
      footnote={
        <>
          {flows.every((f) => !f.group_id) ? (
            // With no device group every event sits under Other, which
            // reads as a finding; say what it means and how to split it
            // (L16).
            <>
              <strong className="font-semibold text-foreground">
                Every event is under Other because no device is in a device
                group yet.
              </strong>{" "}
              Put devices into groups on the{" "}
              <Link
                to="/devices"
                className="text-link underline-offset-4 hover:underline"
              >
                Devices
              </Link>{" "}
              page to split this by team.{" "}
            </>
          ) : (
            "Teams come from device groups; devices in no group are under Other. "
          )}
          "Would block" means a block rule matched on a device in Monitor mode,
          so the event was logged, not stopped. Hover a band for its count;
          click a team or channel to highlight its flows.
        </>
      }
    />
  );
}

/** Label → channel → destination kind, from the plain endpoint. */
function LabelFlowCard({
  edges,
  windowLabel,
}: {
  edges: DataFlowEdge[];
  windowLabel: string;
}) {
  const total = edges.reduce((s, e) => s + e.events, 0);
  const channels = [...new Set(edges.map((e) => e.channel))];
  return (
    <FlowCard
      edges={edges}
      total={total}
      look={LABEL_LOOK}
      title="Label → channel → destination"
      subtitle={`${windowLabel} · ${total.toLocaleString()} events · band width is the number of events`}
      ariaLabel={`Flow of ${total.toLocaleString()} labelled events from label to channel to destination kind`}
      legend={channels.map((c) => (
        <LegendItem
          key={c}
          color={channelColor(c)}
          label={channelLabel(c)}
          hint={CHANNEL_HINTS[c] ?? `Events on the ${channelLabel(c)} channel`}
        />
      ))}
      footnote={
        <>
          Only labelled events are counted: an event no detector matched carries
          nothing this view calls sensitive. Destination is the kind of place
          the data went. Hover a band for its count; every path is listed below.
        </>
      }
    />
  );
}

function LegendItem({
  color,
  label,
  hint,
  round,
}: {
  color: string;
  label: string;
  hint: string;
  round?: boolean;
}) {
  return (
    <li className="inline-flex items-center">
      <InfoTooltip text={hint}>
        <span
          tabIndex={0}
          className="inline-flex cursor-help items-center gap-1.5"
        >
          <span
            aria-hidden="true"
            className={
              round ? "size-2.5 rounded-full" : "size-2.5 rounded-[3px]"
            }
            style={{ background: color }}
          />
          {label}
        </span>
      </InfoTooltip>
    </li>
  );
}

/**
 * A three-column flow, band width the number of events. Every band carries
 * its count in a native tooltip. A team or channel node can be clicked (or
 * focused and Enter pressed) to highlight its bands; again to clear.
 */
function FlowCard({
  edges,
  total,
  look,
  title,
  subtitle,
  ariaLabel,
  legend,
  footnote,
}: {
  edges: DataFlowEdge[];
  total: number;
  look: FlowLook;
  title: string;
  subtitle: string;
  ariaLabel: string;
  legend: React.ReactNode;
  footnote: React.ReactNode;
}) {
  // Drawn at the card's own width, so text in the diagram stays 12 px
  // rather than scaling with a stretched viewBox.
  const box = useRef<HTMLDivElement>(null);
  const phone = useMediaQuery("(max-width: 767.98px)");
  const [width, setWidth] = useState(FLOW_WIDTH);
  const [hl, setHl] = useState<string | undefined>();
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
  // A new data set clears the highlight.
  useEffect(() => setHl(undefined), [edges]);
  const layout = useMemo(() => flowLayout(edges, width), [edges, width]);
  const COLUMN_X = columnX(layout.width);
  const pct = (v: number) => (total > 0 ? Math.round((v / total) * 100) : 0);
  const id = (n: FlowNode) => `${n.column}\u0000${n.key}`;
  const touches = (l: FlowLink) =>
    hl !== undefined && (id(l.from) === hl || id(l.to) === hl);
  const titleId = `flow-${title.replace(/\W+/g, "-").toLowerCase()}`;

  return (
    <section
      aria-labelledby={titleId}
      className="overflow-hidden rounded-lg border border-border bg-card shadow-sm"
    >
      <div className="mb-3 flex flex-wrap items-start justify-between gap-4 px-5 pt-5 lg:flex-nowrap">
        <div className="min-w-0 lg:shrink-0">
          <h2
            id={titleId}
            className="mb-0.5 text-[15px] font-semibold tracking-tight text-foreground"
          >
            {title}
          </h2>
          <p className="text-[13px] text-foreground-secondary">{subtitle}</p>
        </div>
        <ul
          className="m-0 flex list-none flex-wrap items-center gap-x-3.5 gap-y-1 p-0 text-xs leading-[18px] text-foreground-secondary lg:min-w-0 lg:flex-1 lg:justify-end lg:pt-0.5"
          aria-label="Legend"
        >
          {legend}
        </ul>
      </div>

      <div ref={box} className="overflow-x-auto px-5 pb-3">
        {phone ? (
          <p className="m-0 mb-2 text-xs text-muted-foreground">
            The diagram is wider than a phone; scroll sideways to see all of it,
            or use the table below.
          </p>
        ) : null}
        <svg
          viewBox={`0 0 ${layout.width} ${layout.height}`}
          width={layout.width}
          height={layout.height}
          className="block"
          role="img"
          aria-label={ariaLabel}
        >
          {(
            [
              ["label", look.captions[0], "end", COLUMN_X.label + NODE_WIDTH],
              [
                "channel",
                look.captions[1],
                "middle",
                COLUMN_X.channel + NODE_WIDTH / 2,
              ],
              ["destination", look.captions[2], "start", COLUMN_X.destination],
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
                stroke={look.bandColor(l)}
                strokeWidth={l.width}
                className={cn(
                  "transition-opacity duration-150 hover:opacity-60",
                  hl === undefined
                    ? "opacity-30"
                    : touches(l)
                      ? "opacity-55"
                      : "opacity-[0.08]",
                )}
              >
                <title>{`${look.nodeName(l.from)} → ${look.nodeName(l.to)}: ${l.value.toLocaleString()} event${l.value === 1 ? "" : "s"}${l.from.value > 0 ? ` (${Math.round((l.value / l.from.value) * 100)}% of ${look.nodeName(l.from)})` : ""}`}</title>
              </path>
            ))}
          </g>
          <g>
            {layout.nodes.map((n) => {
              const showText =
                n.height >= 12 ||
                layout.nodes.filter((m) => m.column === n.column).length <= 12;
              const left = n.column === "label";
              const tx = left ? n.x - 8 : n.x + NODE_WIDTH + 8;
              const cy = n.y + n.height / 2;
              const clickable = n.column !== "destination";
              const on = hl === id(n);
              const toggle = () => setHl(on ? undefined : id(n));
              return (
                <g key={`${n.column}-${n.key}`}>
                  <rect
                    x={n.x}
                    y={n.y}
                    width={NODE_WIDTH}
                    height={n.height}
                    rx={3}
                    fill={look.nodeColor(n)}
                    stroke={on ? "var(--foreground)" : undefined}
                    strokeWidth={on ? 2 : undefined}
                    tabIndex={clickable ? 0 : undefined}
                    role={clickable ? "button" : undefined}
                    aria-pressed={clickable ? on : undefined}
                    aria-label={
                      clickable
                        ? `${look.nodeName(n)}: ${n.value.toLocaleString()} events. Highlight its flows`
                        : undefined
                    }
                    className={
                      clickable
                        ? "cursor-pointer focus-visible:outline-2 focus-visible:outline-ring"
                        : undefined
                    }
                    onClick={clickable ? toggle : undefined}
                    onKeyDown={
                      clickable
                        ? (e) => {
                            if (e.key === "Enter" || e.key === " ") {
                              e.preventDefault();
                              toggle();
                            }
                          }
                        : undefined
                    }
                  >
                    <title>{`${look.nodeName(n)}: ${n.value.toLocaleString()} events (${pct(n.value)}%)`}</title>
                  </rect>
                  {showText && n.column === "channel" ? (
                    <text
                      x={tx}
                      y={cy}
                      dominantBaseline="middle"
                      className="pointer-events-none fill-foreground text-[12px]"
                      style={{
                        paintOrder: "stroke",
                        stroke: "var(--card)",
                        strokeWidth: 3,
                      }}
                    >
                      <tspan className="font-semibold">
                        {look.nodeName(n)}
                      </tspan>
                      <tspan className="fill-foreground-secondary">{`  ${n.value.toLocaleString()}`}</tspan>
                    </text>
                  ) : showText ? (
                    <text
                      x={tx}
                      y={cy - (n.height >= 26 ? 7 : 0)}
                      dominantBaseline="middle"
                      textAnchor={left ? "end" : "start"}
                      className="pointer-events-none fill-foreground text-[12px]"
                      style={{
                        paintOrder: "stroke",
                        stroke: "var(--card)",
                        strokeWidth: 3,
                      }}
                    >
                      <title>{look.nodeName(n)}</title>
                      <tspan className="font-semibold">
                        {fitSideName(
                          look.nodeName(n),
                          n.height >= 26
                            ? 0
                            : `  ${n.value.toLocaleString()} · ${pct(n.value)}%`
                                .length,
                        )}
                      </tspan>
                      {n.height >= 26 ? (
                        <tspan
                          x={tx}
                          dy={15}
                          className="fill-foreground-secondary font-normal"
                        >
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
        {/* The same numbers for a screen reader. */}
        <table className="sr-only">
          <caption>{title}</caption>
          <tbody>
            {layout.links.map((l, i) => (
              <tr key={i}>
                <td>{look.nodeName(l.from)}</td>
                <td>{look.nodeName(l.to)}</td>
                <td>{l.value}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <p className="flex items-start gap-2 border-t border-border px-5 py-3 text-[12.5px] text-foreground-secondary">
        <Info aria-hidden="true" className="mt-0.5 size-3.5 shrink-0" />
        <span>{footnote}</span>
      </p>
    </section>
  );
}

/** Room for a name beside an outer column's node: the 150 px the layout
 *  leaves (lib/dataFlow columnX) less the 8 px gap and a margin. */
const SIDE_ROOM_PX = 138;
/** About how wide a 12 px semibold character draws. */
const CHAR_PX = 7;

/** A team, label or destination name cut to fit beside its node, with an
 *  ellipsis, so a long name is not clipped at the diagram's edge (L16). The
 *  full name stays in the node's tooltip. `tail` is the characters of the
 *  inline count drawn after it on the same line. */
export function fitSideName(name: string, tail = 0): string {
  const max = Math.max(4, Math.floor(SIDE_ROOM_PX / CHAR_PX) - tail);
  return name.length > max ? `${name.slice(0, max - 1).trimEnd()}…` : name;
}

/** The split's 20 px value chips, with the mockup's hairline in each tone. */
const SPLIT_CHIP =
  "h-5 min-w-7 justify-center border border-[color-mix(in_srgb,currentColor_22%,transparent)] px-1.5 tabular-nums";

/** Allowed · Warned · Would block (· Blocked when any) for one pair. */
function TeamSplit({ flow }: { flow: GroupFlow }) {
  const chips: {
    label: string;
    n: number;
    tone: keyof typeof STATUS_TONE_CLASS;
  }[] = [
    { label: "Allowed", n: flow.allowed, tone: "success" },
    { label: "Warned", n: flow.warned, tone: "warning" },
    { label: "Would block", n: flow.would_block, tone: "danger" },
  ];
  if (flow.blocked > 0)
    chips.push({ label: "Blocked", n: flow.blocked, tone: "danger" });
  return (
    <span className="inline-flex items-center gap-1">
      {chips.map((c) => (
        <InfoTooltip key={c.label} text={`${c.label}: ${c.n.toLocaleString()}`}>
          <span
            tabIndex={0}
            className={cn(CHIP_TINT, STATUS_TONE_CLASS[c.tone], SPLIT_CHIP)}
          >
            {c.n.toLocaleString()}
          </span>
        </InfoTooltip>
      ))}
    </span>
  );
}

function TeamPath({ flow }: { flow: GroupFlow }) {
  return (
    <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-0.5">
      <span className="text-foreground">{flow.group_name}</span>
      <ArrowRight
        aria-hidden="true"
        className="size-[13px] text-muted-foreground"
      />
      <span className="inline-flex items-center gap-1.5 whitespace-nowrap font-medium text-foreground">
        <span
          aria-hidden="true"
          className="size-2 rounded-[2px]"
          style={{ background: channelColor(flow.channel) }}
        />
        {channelLabel(flow.channel)}
      </span>
    </span>
  );
}

/** The Events link for a pair: Events filters by channel and window; it has
 *  no team filter, so every team's events on the channel show there. */
function eventsHref(flow: GroupFlow, range: string): string {
  const q = new URLSearchParams({ channel: flow.channel });
  q.set("range", eventsRange(range));
  return `/events?${q.toString()}`;
}

/** Events offers 7 and 30 days and all time; 90 days opens all time. */
function eventsRange(range: string): string {
  return range === "7d" || range === "30d" ? range : "all";
}

/** The mockup's "Top flows": the six busiest team and channel pairs. */
function TopFlows({
  flows,
  windowLabel,
  range,
}: {
  flows: GroupFlow[];
  windowLabel: string;
  range: string;
}) {
  const phone = useMediaQuery("(max-width: 767.98px)");
  const top = topPairs(flows, 6);
  const max = Math.max(1, ...top.map(flowEvents));
  const eventsButton = (f: GroupFlow) => (
    <InfoTooltip
      text={`Opens Events filtered to ${channelLabel(f.channel)}${range === "7d" || range === "30d" ? " for this range" : " for all time"}; Events has no team filter, so every team's ${channelLabel(f.channel)} events show.`}
    >
      <Link
        to={eventsHref(f, range)}
        className={buttonVariants({ variant: "ghost", size: "sm" })}
      >
        Events
      </Link>
    </InfoTooltip>
  );
  return (
    <section aria-labelledby="top-flows-title">
      <div className="mb-2.5 flex flex-wrap items-baseline gap-3">
        <h2
          id="top-flows-title"
          className="text-base font-semibold tracking-tight text-foreground"
        >
          Top flows
        </h2>
        <span className="ml-auto text-xs text-muted-foreground">
          Team and channel pairs, {windowLabel.toLowerCase()}
        </span>
      </div>
      <div className="overflow-hidden rounded-lg border border-border bg-card shadow-sm">
        {phone ? (
          <ul aria-label="Top flows" className="m-0 list-none p-0">
            {top.map((f) => (
              <li
                key={`${f.group_id}-${f.channel}`}
                className="flex flex-col gap-1.5 border-t border-border/60 px-4 py-3 first:border-t-0"
              >
                <div className="flex items-start justify-between gap-3">
                  <TeamPath flow={f} />
                  <span className="font-semibold tabular-nums text-foreground">
                    {flowEvents(f).toLocaleString()}
                  </span>
                </div>
                <div className="text-[13px] text-foreground-secondary">
                  {f.top_destination ?? "—"}
                  {f.top_label ? ` · ${detectorLabel(f.top_label)}` : ""}
                </div>
                <div className="flex items-center justify-between gap-2">
                  <TeamSplit flow={f} />
                  {eventsButton(f)}
                </div>
              </li>
            ))}
          </ul>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[860px] border-collapse text-sm">
              <thead>
                <tr className="bg-head text-left text-xs font-medium text-muted-foreground">
                  <th
                    scope="col"
                    className="h-[42px] w-10 px-3 pl-4 font-medium"
                  >
                    #
                  </th>
                  <th scope="col" className="h-[42px] px-3 font-medium">
                    Path
                  </th>
                  <th scope="col" className="h-[42px] px-3 font-medium">
                    Events
                  </th>
                  <th scope="col" className="h-[42px] px-3 font-medium">
                    <InfoTooltip text="What the policy decided: Allowed · Warned · Would block. A would-block on a device in Monitor mode was logged, not stopped; Blocked shows only when a device stopped one.">
                      <span tabIndex={0} className="cursor-help">
                        Verdict split
                      </span>
                    </InfoTooltip>
                  </th>
                  <th scope="col" className="h-[42px] px-3 font-medium">
                    Top destination
                  </th>
                  <th scope="col" className="h-[42px] px-3 font-medium">
                    Most found
                  </th>
                  <th scope="col" className="h-[42px] w-[1%] px-3 pr-4">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {top.map((f, i) => (
                  <tr
                    key={`${f.group_id}-${f.channel}`}
                    className="h-[54px] border-t border-border/60 transition-colors hover:bg-muted/60"
                  >
                    <td className="px-3 pl-4 tabular-nums text-muted-foreground">
                      {i + 1}
                    </td>
                    <td className="px-3">
                      <TeamPath flow={f} />
                    </td>
                    <td className="px-3">
                      <div className="flex items-center gap-2.5">
                        <span className="min-w-7 font-semibold tabular-nums text-foreground">
                          {flowEvents(f).toLocaleString()}
                        </span>
                        <span className="block h-1.5 w-full max-w-[140px] overflow-hidden rounded-full bg-muted">
                          <span
                            className="block h-full rounded-full"
                            style={{
                              width: `${Math.round((flowEvents(f) / max) * 100)}%`,
                              background: channelColor(f.channel),
                            }}
                          />
                        </span>
                      </div>
                    </td>
                    <td className="px-3">
                      <TeamSplit flow={f} />
                    </td>
                    <td className="px-3 whitespace-nowrap text-foreground-secondary">
                      {f.top_destination ?? "—"}
                    </td>
                    <td className="px-3">
                      {f.top_label ? (
                        <span
                          className={cn(
                            CHIP_TINT,
                            STATUS_TONE_CLASS.neutral,
                            SPLIT_CHIP,
                          )}
                        >
                          {detectorLabel(f.top_label)}
                        </span>
                      ) : (
                        <span className="text-muted-foreground">—</span>
                      )}
                    </td>
                    <td className="px-3 pr-4 text-right">{eventsButton(f)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      <div className="flex flex-wrap items-center justify-between gap-2 px-1 pt-3 text-[13px] text-muted-foreground">
        <span>
          Top {top.length} of {flows.length} team and channel{" "}
          {flows.length === 1 ? "pair" : "pairs"}
        </span>
        <Link
          to={`/events?range=${eventsRange(range)}`}
          className="inline-flex items-center gap-1 font-medium text-link underline-offset-4 hover:underline"
        >
          Open all in Events
          <ArrowRight aria-hidden="true" className="size-3.5" />
        </Link>
      </div>
    </section>
  );
}

function PathsTable({
  edges,
  windowLabel,
  onExport,
}: {
  edges: DataFlowEdge[];
  windowLabel: string;
  onExport: () => void;
}) {
  const phone = useMediaQuery("(max-width: 767.98px)");
  const maxEvents = Math.max(...edges.map((e) => e.events));
  const axisMax = niceAxisMax(maxEvents);
  return (
    <section aria-labelledby="paths-title">
      <div className="mb-2.5 flex flex-wrap items-baseline gap-3">
        <h2
          id="paths-title"
          className="text-base font-semibold tracking-tight text-foreground"
        >
          Events by path
        </h2>
        <span className="ml-auto text-xs text-muted-foreground">
          Label, channel and destination, {windowLabel.toLowerCase()}
        </span>
        {/* The team chart above splits by verdict (Allowed, Warned, Would
            block); this table by what happened. Said in words, not only in
            tooltips, so "6 reached" under "9 would block" is not read as a
            contradiction (L16). */}
        <p className="m-0 basis-full text-xs text-muted-foreground">
          Reached counts every event that was not actually stopped, including
          the chart's would-block events from devices in Monitor mode; Blocked
          counts only events a device stopped.
        </p>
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
                  <th scope="col" className="h-[42px] w-10 px-3 pl-4">
                    #
                  </th>
                  <th scope="col" className="h-[42px] px-3">
                    Path
                  </th>
                  <th scope="col" className="h-[42px] px-3">
                    Events
                  </th>
                  <th scope="col" className="h-[42px] px-3">
                    <InfoTooltip text="Green: reached its destination, which includes events allowed, warned, or would-block on a device in Monitor mode. Red: actually stopped by a policy on the device.">
                      <span tabIndex={0} className="cursor-help">
                        Reached · Blocked
                      </span>
                    </InfoTooltip>
                  </th>
                  <th scope="col" className="h-[42px] px-3">
                    Destination
                  </th>
                  <th scope="col" className="h-[42px] px-3">
                    Highest risk
                  </th>
                  <th scope="col" className="h-[42px] px-3 pr-4">
                    Last seen
                  </th>
                </tr>
              </thead>
              <tbody>
                {edges.map((e, i) => (
                  <PathRow
                    key={edgeKey(e)}
                    edge={e}
                    axisMax={axisMax}
                    rank={i + 1}
                  />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      <div className="flex flex-wrap items-center justify-between gap-2 px-1 pt-3 text-[13px] text-muted-foreground">
        <span>
          {edges.length.toLocaleString()}{" "}
          {edges.length === 1 ? "path" : "paths"} · busiest first
        </span>
        <span className="flex flex-wrap items-center gap-x-4 gap-y-1">
          <span>Full meter = {axisMax.toLocaleString()} events</span>
          <InfoTooltip text="Downloads the paths in this table, for this window, as a CSV file built in your browser; nothing is sent anywhere.">
            <button
              type="button"
              onClick={onExport}
              className="inline-flex items-center gap-1 font-medium text-link underline-offset-4 hover:underline"
            >
              <Download aria-hidden="true" className="size-3.5" />
              Paths CSV
            </button>
          </InfoTooltip>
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
      <ArrowRight
        aria-hidden="true"
        className="size-[13px] text-muted-foreground"
      />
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

function OutcomeSplit({ edge }: { edge: DataFlowEdge }) {
  const escaped = edge.events - edge.blocked;
  return (
    <span className="inline-flex items-center gap-1">
      <InfoTooltip
        text={`Reached its destination: ${escaped.toLocaleString()}`}
      >
        <span
          tabIndex={0}
          className={cn(CHIP_TINT, STATUS_TONE_CLASS.success, SPLIT_CHIP)}
        >
          {escaped.toLocaleString()}
        </span>
      </InfoTooltip>
      <InfoTooltip text={`Blocked: ${edge.blocked.toLocaleString()}`}>
        <span
          tabIndex={0}
          className={cn(CHIP_TINT, STATUS_TONE_CLASS.danger, SPLIT_CHIP)}
        >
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
        <span title={absoluteTime(edge.last_seen)}>
          {relativeTime(edge.last_seen)}
        </span>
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
        <span title={absoluteTime(edge.last_seen)}>
          {relativeTime(edge.last_seen)}
        </span>
      </div>
      <OutcomeSplit edge={edge} />
    </li>
  );
}
