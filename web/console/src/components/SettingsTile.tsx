import * as React from "react";
import { IconTile, type IconTileTone } from "@/components/ui/icon-tile";
import { cn } from "@/lib/utils";

/**
 * The settings screens' icon tile: the shared IconTile plus the mockup's two
 * extra decorative tile colours (violet and rose), used only on the settings
 * pages (Settings, Security controls, Change approvals, Break-glass). A tile
 * colour never means status.
 */
export type SettingsTileTone = IconTileTone | "violet" | "rose";

// Literal class names so Tailwind's scanner sees each one. These are the
// settings mockups' own `.tile` colours (light and dark), which differ from
// the shared IconTile tones: the mockup's "indigo" tile is the brand teal.
const EXACT: Partial<Record<SettingsTileTone, string>> = {
  indigo:
    "bg-[#e2f6fa] text-[#076f80] dark:bg-[rgba(34,195,220,0.13)] dark:text-[#5fdcf0]",
  sky: "bg-[#f0f9ff] text-[#0284c7] dark:bg-[#082f49] dark:text-[#7dd3fc]",
  emerald:
    "bg-[#ecfdf5] text-[#059669] dark:bg-[#052e1f] dark:text-[#6ee7b7]",
  orange:
    "bg-[#fff7ed] text-[#ea580c] dark:bg-[#431407] dark:text-[#fdba74]",
  violet:
    "bg-[#f5f3ff] text-[#7c3aed] dark:bg-[#2e1065] dark:text-[#c4b5fd]",
  rose: "bg-[#fff1f2] text-[#e11d48] dark:bg-[#4c0519] dark:text-[#fda4af]",
};

export function SettingsTile({
  tone = "indigo",
  className,
  ...props
}: Omit<React.ComponentProps<typeof IconTile>, "tone"> & { tone?: SettingsTileTone }) {
  const extra = EXACT[tone];
  return (
    <IconTile
      tone={extra ? "indigo" : (tone as IconTileTone)}
      className={cn(extra, className)}
      {...props}
    />
  );
}

/**
 * The settings mockups' `.tone` tile: the icon's own colour at 10 % behind it
 * with a 16 % inset ring, used for the setting rows of Security controls and
 * the session list of Break-glass. As with SettingsTile, the colour is
 * decorative; status is always said in words beside it.
 */
export type ToneTileTone =
  | "ok"
  | "warn"
  | "danger"
  | "primary"
  | "indigo"
  | "violet"
  | "neutral";

const TONE_TEXT: Record<ToneTileTone, string> = {
  ok: "text-[#16a34a] dark:text-[#22c55e]",
  warn: "text-[#d97706] dark:text-[#f59e0b]",
  danger: "text-[#dc2626] dark:text-[#ef4444]",
  primary: "text-[#0a7e93] dark:text-[#22c3dc]",
  indigo: "text-[#3e4ccb] dark:text-[#a9b4ff]",
  violet: "text-[#7c6cf0] dark:text-[#c4a7ff]",
  neutral: "text-[#5f6f86] dark:text-[#8797b2]",
};

const TONE_SIZE = {
  // Setting rows: 40 px, 20 px icon.
  lg: "size-10 rounded-[11px] [&_svg]:size-5",
  // Compact lists: 32 px, 17 px icon.
  sm: "size-8 rounded-[9px] [&_svg]:size-[17px]",
} as const;

export function ToneTile({
  tone,
  size = "lg",
  className,
  children,
  ...props
}: React.ComponentProps<"span"> & {
  tone: ToneTileTone;
  size?: keyof typeof TONE_SIZE;
}) {
  return (
    <span
      data-slot="tone-tile"
      data-tone={tone}
      aria-hidden="true"
      className={cn(
        "grid shrink-0 place-items-center bg-[color-mix(in_srgb,currentColor_10%,transparent)] shadow-[inset_0_0_0_1px_color-mix(in_srgb,currentColor_16%,transparent)]",
        TONE_TEXT[tone],
        TONE_SIZE[size],
        className,
      )}
      {...props}
    >
      {children}
    </span>
  );
}
