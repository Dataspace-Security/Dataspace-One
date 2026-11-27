import * as React from "react";
import { cn } from "@/lib/utils";

/**
 * The settings mockups' `.tone` tile: the icon's own colour at 10 % behind it
 * with a 16 % inset ring, used for the setting rows of Security controls and
 * the session list of Break-glass. As with IconTile, the colour is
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
