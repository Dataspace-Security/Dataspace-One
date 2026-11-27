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

// Literal class names so Tailwind's scanner sees each one (mockup tokens
// --t-violet / --t-rose, light and dark).
const EXTRA: Partial<Record<SettingsTileTone, string>> = {
  violet:
    "bg-[#f5f3ff] text-[#7c3aed] dark:bg-[rgba(124,58,237,0.22)] dark:text-[#c4b5fd]",
  rose: "bg-[#fff1f2] text-[#e11d48] dark:bg-[rgba(225,29,72,0.2)] dark:text-[#fda4af]",
};

export function SettingsTile({
  tone = "indigo",
  className,
  ...props
}: Omit<React.ComponentProps<typeof IconTile>, "tone"> & { tone?: SettingsTileTone }) {
  const extra = EXTRA[tone];
  return (
    <IconTile
      tone={extra ? "indigo" : (tone as IconTileTone)}
      className={cn(extra, className)}
      {...props}
    />
  );
}
