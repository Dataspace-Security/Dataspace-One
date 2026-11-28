import type { Posture, TopDestination } from "./api-p1";

/*
 * Plain functions behind the Overview's posture gauge, the sidebar's Posture
 * card, the KPI deltas and "Where data tried to go" (build package p1).
 * Nothing here renders, so the tests call it directly.
 */

/** The hero's grade pill: "Up 6 points this week" / "Down 3 points this
 *  week"; nothing when unchanged or when there is no score from a week ago. */
export function gradePill(
  change: number | null | undefined,
): { text: string; up: boolean } | undefined {
  if (change === null || change === undefined || change === 0) return undefined;
  const n = Math.abs(change);
  return {
    text: `${change > 0 ? "Up" : "Down"} ${n} point${n === 1 ? "" : "s"} this week`,
    up: change > 0,
  };
}

/** The sidebar card's small line: "+6 this week · 2 quick wins". A part
 *  the server has no figure for is left out, never shown as 0. */
export function postureCaption(p: Posture): string {
  const parts: string[] = [];
  if (p.change !== null && p.change !== undefined) {
    parts.push(
      p.change === 0
        ? "no change this week"
        : `${p.change > 0 ? "+" : "−"}${Math.abs(p.change)} this week`,
    );
  }
  const wins = p.quick_wins.length;
  parts.push(
    wins === 0 ? "no quick wins" : `${wins} quick win${wins === 1 ? "" : "s"}`,
  );
  return parts.join(" · ");
}

/** "devices protected and policies enforcing" (lower-cased labels). */
function joinLabels(labels: readonly string[]): string {
  // Lower-case for the middle of a sentence, keeping acronyms ("SLA").
  const l = labels.map((x) =>
    x
      .split(" ")
      .map((w) => (w.length > 1 && w === w.toUpperCase() ? w : w.toLowerCase()))
      .join(" "),
  );
  if (l.length <= 1) return l[0] ?? "";
  return `${l.slice(0, -1).join(", ")} and ${l[l.length - 1]}`;
}

/**
 * The lede's last clause: what the quick wins are worth, as plain
 * arithmetic on the server's parts (each part's points short of 25), e.g.
 * "bringing policies enforcing and incidents within SLA to full would lift
 * your score to 88". Undefined when there is no quick win.
 */
export function quickWinClause(p: Posture): string | undefined {
  if (p.quick_wins.length === 0) return undefined;
  const gain = p.quick_wins.reduce((a, w) => a + w.gain, 0);
  const to = Math.min(p.max, p.score + gain);
  return `bringing ${joinLabels(p.quick_wins.map((w) => w.label))} to full would lift your score to ${to}`;
}

/** The gauge's tooltip: the formula, then each part's points. */
export function postureTooltip(p: Posture): string {
  const parts = p.factors
    .map((f) => `${f.label} ${f.points}/${f.max}${f.measured ? "" : " (not measured)"}`)
    .join(" · ");
  return `${p.formula} Now: ${parts}.`;
}

/** Where a quick win or part is fixed in the console. */
export function factorHref(key: string, measured: boolean): string {
  switch (key) {
    case "devices":
      return measured ? "/devices" : "/devices/add";
    case "policies":
      return measured ? "/policies" : "/welcome?step=protect";
    case "sla":
      return "/incidents?overdue=1";
    case "patches":
      return "/patches/needed";
  }
  return "/";
}

/**
 * A KPI delta chip from this window and the one before. `upIsBad` for
 * events and time to resolve: more of either is worse, so up reads danger.
 * Undefined when there is no previous figure to compare with.
 */
export function deltaChip(
  current: number | null | undefined,
  previous: number | null | undefined,
  opts: { kind: "percent" | "hours"; upIsBad: boolean },
): { text: string; tone: "danger" | "ok" | "neutral" } | undefined {
  if (
    current === null || current === undefined ||
    previous === null || previous === undefined
  )
    return undefined;
  if (opts.kind === "percent") {
    if (previous === 0) return undefined; // no base to divide by
    const pct = Math.round(((current - previous) / previous) * 100);
    if (pct === 0) return { text: "0%", tone: "neutral" };
    const worse = opts.upIsBad ? pct > 0 : pct < 0;
    return {
      text: `${pct > 0 ? "+" : "−"}${Math.abs(pct)}%`,
      tone: worse ? "danger" : "ok",
    };
  }
  const diff = Math.round(current - previous);
  if (diff === 0) return { text: "±0 h", tone: "neutral" };
  const worse = opts.upIsBad ? diff > 0 : diff < 0;
  return {
    text: `${diff > 0 ? "+" : "−"}${Math.abs(diff)} h`,
    tone: worse ? "danger" : "ok",
  };
}

/** The known points of a server series, in order; undefined with fewer
 *  than two, so no sparkline is drawn from one figure or from gaps. */
export function sparkPoints(
  values: readonly (number | null | undefined)[] | null | undefined,
): number[] | undefined {
  if (!values) return undefined;
  const known = values.filter(
    (v): v is number => typeof v === "number" && Number.isFinite(v),
  );
  return known.length >= 2 ? known : undefined;
}

/** "18 h", "2.5 h", "3 d" for a time to resolve. */
export function hoursLabel(h: number): { value: string; unit: string } {
  if (h >= 72) return { value: String(Math.round(h / 24)), unit: " d" };
  if (h < 10) return { value: String(Math.round(h * 10) / 10), unit: " h" };
  return { value: String(Math.round(h)), unit: " h" };
}

/**
 * A destination row's label, in the mockup's words: "USB · SanDisk Ultra
 * 64GB", "Dropbox · personal", "gmail.com recipients", "chat.openai.com".
 */
export function destinationLabel(d: TopDestination): string {
  const detail = d.detail.trim();
  const kind = d.kind.replace(/_/g, " ");
  if (d.channel === "usb" || d.channel === "removable" || d.kind === "removable")
    return detail ? `USB · ${detail}` : "USB · removable drive";
  if (!detail) return kind ? `${capitalize(kind)} destination` : "Unknown destination";
  if (d.kind === "personal") return `${detail} · personal`;
  if (d.channel === "email" && d.kind === "external") return `${detail} recipients`;
  return detail;
}

function capitalize(s: string): string {
  return s ? s.charAt(0).toUpperCase() + s.slice(1) : s;
}

/** The Events page filter that lists a destination row's events. */
export function destinationHref(d: TopDestination, range: string): string {
  const q = new URLSearchParams({ range, channel: d.channel });
  if (d.detail) q.set("to", d.detail);
  else if (d.kind) q.set("destination", d.kind);
  return `/events?${q.toString()}`;
}

/** An OS row's name: "Windows", "macOS", "Linux". */
export function osName(os: string): string {
  switch (os.toLowerCase()) {
    case "windows":
      return "Windows";
    case "darwin":
    case "macos":
      return "macOS";
    case "linux":
      return "Linux";
  }
  return capitalize(os);
}

/** A person's two-letter mark: "User 3F2A1C" → "U3", "ravi.k@acme.in" →
 *  "RK", "sanjay" → "SA". */
export function personInitials(ref: string): string {
  const local = ref.split("@")[0] ?? ref;
  const words = local.split(/[\s._-]+/).filter(Boolean);
  if (words.length >= 2) return (words[0]![0]! + words[1]![0]!).toUpperCase();
  return (words[0] ?? "?").slice(0, 2).toUpperCase();
}

/** The incidents behind a people row: the queue filtered to that person as
 *  the list shows them (a pseudonym stays a pseudonym), every status. */
export function personHref(ref: string): string {
  return `/incidents?${new URLSearchParams({ status: "all", user: ref }).toString()}`;
}
