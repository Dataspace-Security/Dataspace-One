import * as React from "react";
import { cn } from "@/lib/utils";

/**
 * A soft coloured square behind an outline icon (theme §6), drawn as the
 * mockup draws its tiles: the icon in the tone's colour on a 12 % wash of
 * that colour, with an 18 % inset ring. Decorative only: tiles carry the
 * colour so text, buttons and chips do not, and a tile colour never means
 * status by itself (status is a StatusChip).
 *
 * The four original tones sit on the mockup's chart ramp, the ramp they
 * were drawn from:
 *   indigo  -- c1, the brand teal: the page's main object (the mockup's
 *              most common first tile); `teal` is the same colour by name
 *   sky     -- c2, indigo
 *   emerald -- c3, green
 *   orange  -- c4, amber
 * The mockup's other tile colours:
 *   primary (the deep brand teal), violet (c6), rose (c5), and the status
 *   dots ok, warn, danger, high and slate (muted).
 * windows / macos / linux -- solid OS marks for pickers and device rows.
 */
export type IconTileTone =
  | "indigo"
  | "teal"
  | "sky"
  | "emerald"
  | "orange"
  | "primary"
  | "violet"
  | "rose"
  | "ok"
  | "warn"
  | "danger"
  | "high"
  | "slate"
  | "windows"
  | "macos"
  | "linux";

export const ICON_TILE_TONES: readonly IconTileTone[] = [
  "indigo",
  "teal",
  "sky",
  "emerald",
  "orange",
  "primary",
  "violet",
  "rose",
  "ok",
  "warn",
  "danger",
  "high",
  "slate",
  "windows",
  "macos",
  "linux",
];

// The 18 % inset ring of the tinted tiles (not the solid OS marks).
const RING = "shadow-[inset_0_0_0_1px_color-mix(in_srgb,currentColor_18%,transparent)]";

// Literal class names so Tailwind's scanner sees each one.
const TONE_CLASS: Record<IconTileTone, string> = {
  indigo: `bg-(--tile-indigo-bg) text-(--tile-indigo-fg) ${RING}`,
  teal: `bg-(--tile-teal-bg) text-(--tile-teal-fg) ${RING}`,
  sky: `bg-(--tile-sky-bg) text-(--tile-sky-fg) ${RING}`,
  emerald: `bg-(--tile-emerald-bg) text-(--tile-emerald-fg) ${RING}`,
  orange: `bg-(--tile-orange-bg) text-(--tile-orange-fg) ${RING}`,
  primary: `bg-(--tile-primary-bg) text-(--tile-primary-fg) ${RING}`,
  violet: `bg-(--tile-violet-bg) text-(--tile-violet-fg) ${RING}`,
  rose: `bg-(--tile-rose-bg) text-(--tile-rose-fg) ${RING}`,
  ok: `bg-(--tile-ok-bg) text-(--tile-ok-fg) ${RING}`,
  warn: `bg-(--tile-warn-bg) text-(--tile-warn-fg) ${RING}`,
  danger: `bg-(--tile-danger-bg) text-(--tile-danger-fg) ${RING}`,
  high: `bg-(--tile-high-bg) text-(--tile-high-fg) ${RING}`,
  slate: `bg-(--tile-slate-bg) text-(--tile-slate-fg) ${RING}`,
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
