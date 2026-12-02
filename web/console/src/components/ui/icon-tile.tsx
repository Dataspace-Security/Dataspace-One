import * as React from "react";
import { cn } from "@/lib/utils";

/**
 * A soft coloured square behind an outline icon (theme §6), in the mockup's
 * two families. Decorative only: a tile colour never means status by itself
 * (status is a StatusChip).
 *
 * Named tiles (the mockup's `.tile ti-*`): a flat tint and a coloured icon.
 *   indigo  -- the brand teal (the mockup's "indigo" tile is teal): the
 *              page's main object
 *   emerald, sky, orange, violet, rose
 *
 * Stat tiles (the stat band's `.pill > i`, coloured in the mockup by
 * `var(--c1…c6)`, `--pri` or a status dot): the icon's colour on a 12 %
 * wash of it with an 18 % inset ring. Copy the mockup's variable name:
 *   c1 (teal) · c2 (indigo) · c3 (green) · c4 (amber) · c5 (red) ·
 *   c6 (violet) · primary · ok · warn · danger · high · slate (--fg3)
 *   (`teal` is c1, `amber` is warn and `neutral` is slate, by name.)
 *
 * windows / macos / linux -- solid OS marks for pickers and device rows.
 */
export type IconTileTone =
  | "indigo"
  | "emerald"
  | "sky"
  | "orange"
  | "violet"
  | "rose"
  | "c1"
  | "c2"
  | "c3"
  | "c4"
  | "c5"
  | "c6"
  | "teal"
  | "primary"
  | "ok"
  | "warn"
  | "danger"
  | "high"
  | "slate"
  | "amber"
  | "neutral"
  | "windows"
  | "macos"
  | "linux";

export const ICON_TILE_TONES: readonly IconTileTone[] = [
  "indigo",
  "emerald",
  "sky",
  "orange",
  "violet",
  "rose",
  "c1",
  "c2",
  "c3",
  "c4",
  "c5",
  "c6",
  "teal",
  "primary",
  "ok",
  "warn",
  "danger",
  "high",
  "slate",
  "amber",
  "neutral",
  "windows",
  "macos",
  "linux",
];

// The stat tiles' 18 % inset ring.
const RING =
  "shadow-[inset_0_0_0_1px_color-mix(in_srgb,currentColor_18%,transparent)]";

// Literal class names so Tailwind's scanner sees each one.
const TONE_CLASS: Record<IconTileTone, string> = {
  indigo: "bg-(--tile-indigo-bg) text-(--tile-indigo-fg)",
  emerald: "bg-(--tile-emerald-bg) text-(--tile-emerald-fg)",
  sky: "bg-(--tile-sky-bg) text-(--tile-sky-fg)",
  orange: "bg-(--tile-orange-bg) text-(--tile-orange-fg)",
  violet: "bg-(--tile-violet-bg) text-(--tile-violet-fg)",
  rose: "bg-(--tile-rose-bg) text-(--tile-rose-fg)",
  c1: `bg-(--tile-c1-bg) text-(--tile-c1-fg) ${RING}`,
  c2: `bg-(--tile-c2-bg) text-(--tile-c2-fg) ${RING}`,
  c3: `bg-(--tile-c3-bg) text-(--tile-c3-fg) ${RING}`,
  c4: `bg-(--tile-c4-bg) text-(--tile-c4-fg) ${RING}`,
  c5: `bg-(--tile-c5-bg) text-(--tile-c5-fg) ${RING}`,
  c6: `bg-(--tile-c6-bg) text-(--tile-c6-fg) ${RING}`,
  teal: `bg-(--tile-c1-bg) text-(--tile-c1-fg) ${RING}`,
  primary: `bg-(--tile-primary-bg) text-(--tile-primary-fg) ${RING}`,
  ok: `bg-(--tile-ok-bg) text-(--tile-ok-fg) ${RING}`,
  warn: `bg-(--tile-warn-bg) text-(--tile-warn-fg) ${RING}`,
  danger: `bg-(--tile-danger-bg) text-(--tile-danger-fg) ${RING}`,
  high: `bg-(--tile-high-bg) text-(--tile-high-fg) ${RING}`,
  slate: `bg-(--tile-slate-bg) text-(--tile-slate-fg) ${RING}`,
  // By the names the stat bands use: amber is the warn dot, neutral --fg3.
  amber: `bg-(--tile-warn-bg) text-(--tile-warn-fg) ${RING}`,
  neutral: `bg-(--tile-slate-bg) text-(--tile-slate-fg) ${RING}`,
  windows: "bg-(--tile-windows-bg) text-(--tile-windows-fg)",
  macos: "bg-(--tile-macos-bg) text-(--tile-macos-fg)",
  linux: "bg-(--tile-linux-bg) text-(--tile-linux-fg)",
};

const SIZE_CLASS = {
  // 36 px tile, 20 px icon.
  default: "size-9 rounded-[10px] [&_svg:not([class*='size-'])]:size-5",
  // 28 px for dense lists and KPI cards.
  sm: "size-7 rounded-[8px] [&_svg:not([class*='size-'])]:size-4",
} as const;

export function IconTile({
  tone = "indigo",
  size = "default",
  className,
  children,
  ...props
}: React.ComponentProps<"span"> & {
  tone?: IconTileTone;
  size?: keyof typeof SIZE_CLASS;
}) {
  return (
    <span
      data-slot="icon-tile"
      data-tone={tone}
      aria-hidden="true"
      className={cn(
        "inline-flex shrink-0 items-center justify-center [&_svg]:pointer-events-none",
        SIZE_CLASS[size],
        TONE_CLASS[tone],
        className,
      )}
      {...props}
    >
      {children}
    </span>
  );
}
