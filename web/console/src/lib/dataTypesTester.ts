/**
 * The Data types page's sample tester and identifier rows, as pure
 * functions: what the server's findings look like as highlighted text and
 * as a result list, and how matches per identifier are read.
 */
import type { TestFinding } from "./api-p6";

/** A run of the sample: plain text, or one finding's span. */
export interface Segment {
  text: string;
  finding?: TestFinding;
}

/**
 * The sample cut into plain runs and finding spans, in order. Findings are
 * UTF-16 offsets (JavaScript's own string indices); overlapping or
 * out-of-range ones are dropped rather than drawn twice.
 */
export function highlightSegments(
  text: string,
  findings: readonly TestFinding[],
): Segment[] {
  const sorted = [...findings]
    .filter((f) => f.start >= 0 && f.end > f.start && f.end <= text.length)
    .sort((a, b) => a.start - b.start || b.end - a.end);
  const out: Segment[] = [];
  let at = 0;
  for (const f of sorted) {
    if (f.start < at) continue;
    if (f.start > at) out.push({ text: text.slice(at, f.start) });
    out.push({ text: text.slice(f.start, f.end), finding: f });
    at = f.end;
  }
  if (at < text.length) out.push({ text: text.slice(at) });
  return out;
}

/** One line of the result list: an identifier, counted or refused. */
export interface ResultLine {
  id: string;
  counted: boolean;
  reason: string;
  /** How many spans counted (0 for a refused line). */
  count: number;
}

/** The findings as result lines: counted identifiers first, in the order
 *  they first appear, then the refused candidates (×0). */
export function resultLines(findings: readonly TestFinding[]): ResultLine[] {
  const counted = new Map<string, ResultLine>();
  const refused = new Map<string, ResultLine>();
  for (const f of [...findings].sort((a, b) => a.start - b.start)) {
    const into = f.counted ? counted : refused;
    const line = into.get(f.id);
    if (line) {
      if (f.counted) line.count += 1;
    } else {
      into.set(f.id, {
        id: f.id,
        counted: f.counted,
        reason: f.reason,
        count: f.counted ? 1 : 0,
      });
    }
  }
  return [...counted.values(), ...refused.values()];
}

/** How many spans counted. */
export function countedMatches(findings: readonly TestFinding[]): number {
  return findings.filter((f) => f.counted).length;
}

/** The chart colour a counted identifier is keyed in, by its place in the
 *  result list (1–6, then round again). */
export function toneIndex(id: string, lines: readonly ResultLine[]): number {
  const counted = lines.filter((l) => l.counted).map((l) => l.id);
  const i = counted.indexOf(id);
  return i < 0 ? 0 : (i % 6) + 1;
}

/** Matches per identifier from the stats rows. */
export function matchesById(
  rows: readonly { id: string; matches: number }[] | undefined,
): Map<string, number> {
  const out = new Map<string, number>();
  for (const r of rows ?? []) out.set(r.id, r.matches);
  return out;
}

/** "1,023" the en-IN way the mockup groups numbers. */
export function groupDigits(n: number): string {
  return n.toLocaleString("en-IN");
}
