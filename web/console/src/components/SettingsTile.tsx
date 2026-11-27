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
