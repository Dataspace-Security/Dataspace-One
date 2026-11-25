import * as React from "react";
import { cn } from "@/lib/utils";

/**
 * A soft coloured square behind an outline icon (theme §6). Decorative only:
 * tiles carry the colour so text, buttons and chips do not, and a tile colour
 * never means status (status is a StatusChip). At most four tile colours on a
 * screen.
 *
 * indigo -- the page's main object, one device, policies
 * emerald -- fleet, rollout, success-adjacent headers
 * sky -- data, events, reports
 * orange -- patches, attention-adjacent headers
 * windows / macos / linux -- OS pickers and device rows
 */
export type IconTileTone =
  | "indigo"
  | "emerald"
  | "sky"
  | "orange"
  | "windows"
  | "macos"
  | "linux";

export const ICON_TILE_TONES: readonly IconTileTone[] = [
  "indigo",
  "emerald",
  "sky",
  "orange",
  "windows",
  "macos",
  "linux",
];

// Literal class names so Tailwind's scanner sees each one.
const TONE_CLASS: Record<IconTileTone, string> = {
  indigo: "bg-(--tile-indigo-bg) text-(--tile-indigo-fg)",
  emerald: "bg-(--tile-emerald-bg) text-(--tile-emerald-fg)",
  sky: "bg-(--tile-sky-bg) text-(--tile-sky-fg)",
  orange: "bg-(--tile-orange-bg) text-(--tile-orange-fg)",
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
