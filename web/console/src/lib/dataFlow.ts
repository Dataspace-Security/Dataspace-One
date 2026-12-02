import type { DataFlowEdge } from "./api";
import { toCsv } from "./csv";

/**
 * The Data flow page, minus the rendering: the totals, the shared bar axis
 * and the flow diagram's layout, all from the edges GET
 * /api/v1/analytics/data-flow returns. Nothing here adds a dimension the
 * server does not send: the diagram's three columns are the three keys every
 * edge already has (label, channel, destination kind).
 */

/** The windows an analyst actually asks for, rather than a date picker. */
export const DATA_FLOW_WINDOWS: readonly {
  label: string;
  short: string;
  hours: number;
}[] = [
  { label: "Last 7 days", short: "7 days", hours: 24 * 7 },
  { label: "Last 30 days", short: "30 days", hours: 24 * 30 },
  { label: "Last 90 days", short: "90 days", hours: 24 * 90 },
  { label: "All time", short: "All time", hours: 0 },
];

/** The window the page opens on. */
export const DEFAULT_WINDOW_HOURS = 24 * 30;

export interface DataFlowTotals {
  events: number;
  blocked: number;
  paths: number;
  highestRisk: number;
}

export function dataFlowTotals(edges: readonly DataFlowEdge[]): DataFlowTotals {
  return {
    events: edges.reduce((sum, e) => sum + e.events, 0),
    blocked: edges.reduce((sum, e) => sum + e.blocked, 0),
    paths: edges.length,
    highestRisk: edges.reduce((max, e) => Math.max(max, e.max_risk), 0),
  };
}

/** The destination kind; the server omits it when the event recorded none. */
export function destOf(e: DataFlowEdge): string {
  return e.destination_kind ?? "";
}

/** A stable React key for an edge: the three keys the server groups by. */
export function edgeKey(e: DataFlowEdge): string {
  return `${e.label}\u0000${e.channel}\u0000${destOf(e)}`;
}

/** Rounds a raw maximum up to a clean axis ceiling: 1/2/5/10/20/50... times a
 *  power of ten, so a scale reads 0 / 25 / 50 / 75 / 100 rather than
 *  0 / 23 / 46 / 69 / 92. */
export function niceAxisMax(max: number): number {
  if (max <= 0) return 4;
  const roughStep = max / 4;
  const magnitude = Math.pow(10, Math.floor(Math.log10(roughStep)));
  const residual = roughStep / magnitude;
  const niceResidual =
    residual > 5 ? 10 : residual > 2 ? 5 : residual > 1 ? 2 : 1;
  const step = niceResidual * magnitude;
  return step * 4;
}

export function axisTicks(axisMax: number): number[] {
  const step = axisMax / 4;
  return [0, step, 2 * step, 3 * step, axisMax].map((t) => Math.round(t));
}

/* --- The flow diagram ------------------------------------------------------ */

export type FlowColumn = "label" | "channel" | "destination";

export interface FlowNode {
  column: FlowColumn;
  /** The raw key: a label, a channel id or a destination kind ("" when the
   *  event recorded none). */
  key: string;
  value: number;
  x: number;
  y: number;
  height: number;
}

export interface FlowLink {
  from: FlowNode;
  to: FlowNode;
  value: number;
  /** The band's thickness, and its centre line's y at each end. */
  width: number;
  y0: number;
  y1: number;
}

export interface FlowLayout {
  width: number;
  height: number;
  nodes: FlowNode[];
  links: FlowLink[];
}

export const FLOW_WIDTH = 960;
/** The narrowest the diagram draws; below it the card scrolls sideways. */
export const FLOW_MIN_WIDTH = 660;
export const NODE_WIDTH = 12;

/** Each column's x for a diagram `width` wide, where the mockup puts them:
 *  the label nodes 150 px in, the channel nodes centred, the destination
 *  nodes 150 px from the right edge -- room for the names either side. */
export function columnX(width: number): Record<FlowColumn, number> {
  return {
    label: 150,
    channel: Math.round(width / 2 - NODE_WIDTH / 2),
    destination: width - 150 - NODE_WIDTH,
  };
}
const NODE_GAP = 14;
const PAD_TOP = 34;
const PAD_BOTTOM = 6;
/** The smallest node still drawn tall enough to see. */
const MIN_NODE = 3;

function sumBy(
  edges: readonly DataFlowEdge[],
  key: (e: DataFlowEdge) => string,
): Map<string, number> {
  const m = new Map<string, number>();
  for (const e of edges) m.set(key(e), (m.get(key(e)) ?? 0) + e.events);
  return m;
}

/**
 * A three-column flow (label → channel → destination kind), band width the
 * number of events. Each column's nodes are sorted largest first and share
 * one vertical scale, so a band is the same thickness at both ends and every
 * column adds up to the same total.
 */
export function flowLayout(
  edges: readonly DataFlowEdge[],
  width: number = FLOW_WIDTH,
): FlowLayout {
  const COLUMN_X = columnX(width);
  const cols: [FlowColumn, Map<string, number>][] = [
    ["label", sumBy(edges, (e) => e.label)],
    ["channel", sumBy(edges, (e) => e.channel)],
    ["destination", sumBy(edges, destOf)],
  ];
  const tallest = Math.max(1, ...cols.map(([, m]) => m.size));
  const height = Math.max(400, PAD_TOP + PAD_BOTTOM + tallest * 26);
  const total = edges.reduce((s, e) => s + e.events, 0);
  const usable = height - PAD_TOP - PAD_BOTTOM;

  // One scale for every column: the column with the most gaps decides it.
  const scale =
    total > 0 ? Math.max(0, usable - (tallest - 1) * NODE_GAP) / total : 0;

  const nodes: FlowNode[] = [];
  const index = new Map<string, FlowNode>();
  for (const [column, sums] of cols) {
    const sorted = [...sums.entries()].sort(
      (a, b) => b[1] - a[1] || a[0].localeCompare(b[0]),
    );
    const heights = sorted.map(([, v]) => Math.max(MIN_NODE, v * scale));
    const used =
      heights.reduce((s, h) => s + h, 0) +
      Math.max(0, sorted.length - 1) * NODE_GAP;
    // A column with fewer nodes is centred in the space.
    let y = PAD_TOP + Math.max(0, (usable - used) / 2);
    sorted.forEach(([key, value], i) => {
      const node: FlowNode = {
        column,
        key,
        value,
        x: COLUMN_X[column],
        y,
        height: heights[i]!,
      };
      nodes.push(node);
      index.set(`${column}\u0000${key}`, node);
      y += heights[i]! + NODE_GAP;
    });
  }

  const pair = (
    a: FlowColumn,
    b: FlowColumn,
    ka: (e: DataFlowEdge) => string,
    kb: (e: DataFlowEdge) => string,
  ): FlowLink[] => {
    const sums = new Map<string, { from: string; to: string; value: number }>();
    for (const e of edges) {
      const k = `${ka(e)}\u0000${kb(e)}`;
      const cur = sums.get(k) ?? { from: ka(e), to: kb(e), value: 0 };
      cur.value += e.events;
      sums.set(k, cur);
    }
    return [...sums.values()].map((s) => ({
      from: index.get(`${a}\u0000${s.from}`)!,
      to: index.get(`${b}\u0000${s.to}`)!,
      value: s.value,
      width: Math.max(1, s.value * scale),
      y0: 0,
      y1: 0,
    }));
  };

  const links = [
    ...pair(
      "label",
      "channel",
      (e) => e.label,
      (e) => e.channel,
    ),
    ...pair("channel", "destination", (e) => e.channel, destOf),
  ];

  // Stack each node's bands in the order of the node at their other end, so
  // the bands cross no more than they must.
  const outOffset = new Map<FlowNode, number>();
  for (const l of [...links].sort(
    (l, m) => l.from.y - m.from.y || l.to.y - m.to.y,
  )) {
    const o = outOffset.get(l.from) ?? 0;
    l.y0 = l.from.y + o + l.width / 2;
    outOffset.set(l.from, o + l.width);
  }
  const inOffset = new Map<FlowNode, number>();
  for (const l of [...links].sort(
    (l, m) => l.to.y - m.to.y || l.from.y - m.from.y,
  )) {
    const o = inOffset.get(l.to) ?? 0;
    l.y1 = l.to.y + o + l.width / 2;
    inOffset.set(l.to, o + l.width);
  }

  return { width, height, nodes, links };
}

/** The band's centre line: a horizontal cubic from one node to the next. */
export function linkPath(l: FlowLink): string {
  const x0 = l.from.x + NODE_WIDTH;
  const x1 = l.to.x;
  const mid = (x0 + x1) / 2;
  return `M${x0},${l.y0} C${mid},${l.y0} ${mid},${l.y1} ${x1},${l.y1}`;
}

/**
 * The paths on the page as a CSV file (the mockup's Export), one line per
 * label → channel → destination path in the order the table lists them,
 * built in the browser through lib/csv.ts, so a label or channel someone
 * else named can never run as a spreadsheet formula.
 */
export function dataFlowCsv(edges: readonly DataFlowEdge[]): string {
  return (
    toCsv(
      [
        "label",
        "channel",
        "destination_kind",
        "events",
        "reached_destination",
        "blocked",
        "highest_risk",
        "last_seen",
      ],
      edges.map((e) => [
        e.label,
        e.channel,
        e.destination_kind,
        e.events,
        e.events - e.blocked,
        e.blocked,
        e.max_risk,
        e.last_seen,
      ]),
    ) + "\n"
  );
}
