import type { RiskBand } from "./api";

/**
 * Risk band thresholds. These mirror internal/server/risk.BandOf; the console
 * derives the band rather than being told it, so a score and its band can never
 * disagree on screen.
 */
export function bandOf(score: number): RiskBand {
  if (score <= 30) return "low";
  if (score <= 60) return "medium";
  if (score <= 80) return "high";
  return "critical";
}

/**
 * Status tone for a risk band.
 *
 * Bands and tones are separate on purpose: the band drives the ordinal ramp in
 * the distribution bar, the tone drives the status colour on a badge. Using one
 * palette for both would put four status hues adjacent in a bar, which fails
 * the colour separation checks.
 */
export function toneOf(
  band: RiskBand,
): "good" | "warning" | "serious" | "critical" {
  switch (band) {
    case "low":
      return "good";
    case "medium":
      return "warning";
    case "high":
      return "serious";
    case "critical":
      return "critical";
  }
}

export const BANDS: readonly RiskBand[] = ["low", "medium", "high", "critical"];

export function bandLabel(band: RiskBand): string {
  return band.charAt(0).toUpperCase() + band.slice(1);
}

/**
 * Compact relative time, past or future. Absolute time goes in the title.
 *
 * Both directions matter: "last seen" is in the past, "expires" is in the
 * future, and the same column component renders each. Treating a future
 * timestamp as zero made every enrollment token read "just now" when it had a
 * week left.
 */
export function relativeTime(iso: string | null | undefined): string {
  if (!iso) return "never";

  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return "unknown";

  const deltaSeconds = Math.round((Date.now() - then) / 1000);
  const future = deltaSeconds < 0;
  const seconds = Math.abs(deltaSeconds);

  const phrase = (value: number, unit: string) =>
    future ? `in ${value}${unit}` : `${value}${unit} ago`;

  if (seconds < 45) return future ? "in a moment" : "just now";
  if (seconds < 60) return phrase(seconds, "s");

  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return phrase(minutes, "m");

  const hours = Math.round(minutes / 60);
  if (hours < 48) return phrase(hours, "h");

  const days = Math.round(hours / 24);
  if (days < 60) return phrase(days, "d");

  return new Date(iso).toLocaleDateString();
}

export function absoluteTime(iso: string | null | undefined): string {
  if (!iso) return "";
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? "" : date.toLocaleString();
}

/**
 * A path is shown tail-first when it is too long.
 *
 * The filename is the part an analyst recognises; the directory prefix is
 * context. Truncating from the left keeps the useful end visible.
 */
export function shortPath(path: string | undefined, max = 48): string {
  if (!path) return "";
  if (path.length <= max) return path;
  return "…" + path.slice(path.length - max + 1);
}

export function pluralize(
  count: number,
  singular: string,
  plural?: string,
): string {
  return count === 1 ? singular : (plural ?? `${singular}s`);
}

/** Detector summary as a readable list: "aadhaar ×412, pan ×3". */
export function describeMatches(
  matches: Record<string, { count: number; confidence: number }> | undefined,
): string {
  if (!matches) return "";
  const parts = Object.entries(matches)
    .sort(([, a], [, b]) => b.count - a.count)
    .map(([name, m]) => `${name} ×${m.count}`);
  return parts.join(", ");
}
