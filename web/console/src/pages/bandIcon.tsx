import type { LucideIcon } from "lucide-react";

/**
 * The stat-band icon of the Reports and Workspaces pages, drawn the way the
 * mockup draws it: the icon in its tone colour on a 12 % tint of that colour
 * with an 18 % inset hairline, filling the band's 36 px tile. The shared
 * IconTile has four tones and no red or violet; the mockup's bands use the
 * status colours (ok, danger, warn) and two chart hues, so the tile's fill is
 * laid over here rather than widened for every page.
 */
export type BandTone = "ok" | "danger" | "warn" | "info" | "violet" | "teal" | "indigo" | "neutral";

const TONE_COLOR: Record<BandTone, string> = {
  ok: "var(--tone-success-dot)",
  danger: "var(--tone-danger-dot)",
  warn: "var(--tone-warning-dot)",
  info: "var(--tone-info-dot)",
  violet: "var(--chart-5)",
  teal: "var(--chart-1)",
  indigo: "var(--chart-2)",
  neutral: "var(--muted-foreground)",
};

export function BandIcon({ icon: Icon, tone }: { icon: LucideIcon; tone: BandTone }) {
  const color = TONE_COLOR[tone];
  return (
    <span
      data-band-tone={tone}
      className="grid size-9 place-items-center rounded-[10px]"
      style={{
        color,
        background: `color-mix(in srgb, ${color} 12%, var(--card))`,
        boxShadow: `inset 0 0 0 1px color-mix(in srgb, ${color} 18%, transparent)`,
      }}
    >
      <Icon className="size-5" aria-hidden="true" />
    </span>
  );
}
