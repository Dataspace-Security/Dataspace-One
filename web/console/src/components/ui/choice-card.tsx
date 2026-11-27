import * as React from "react";
import { cn } from "@/lib/utils";
import { IconTile, type IconTileTone } from "@/components/ui/icon-tile";

/**
 * One of a few big choices, side by side (theme §6): an icon tile, a title
 * and a short subtitle. The selected card gets a 1 px indigo border plus a
 * 1 px indigo ring. Use for one vs many devices, template packs, report
 * types; the caller lays several out in a grid.
 *
 * A toggle button (aria-pressed), so a screen reader hears which one is
 * chosen; `tooltip` is the one-sentence hover text the console rule asks of
 * every non-obvious control.
 */
export function ChoiceCard({
  icon,
  tone = "indigo",
  title,
  subtitle,
  selected = false,
  tooltip,
  className,
  ...props
}: Omit<React.ComponentProps<"button">, "title" | "children"> & {
  icon: React.ReactNode;
  tone?: IconTileTone;
  title: React.ReactNode;
  subtitle?: React.ReactNode;
  selected?: boolean;
  tooltip?: string;
}) {
  return (
    <button
      type="button"
      data-slot="choice-card"
      data-selected={selected ? "true" : undefined}
      aria-pressed={selected}
      title={tooltip}
      className={cn(
        "flex w-full cursor-pointer items-center gap-3 rounded-xl border border-border bg-card px-4 py-3.5 text-left text-card-foreground transition-colors outline-none",
        "hover:border-input focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background",
        "disabled:cursor-not-allowed disabled:opacity-50",
        selected &&
          "border-primary shadow-[0_0_0_1px_var(--primary)] hover:border-primary",
        className,
      )}
      {...props}
    >
      <IconTile tone={tone}>{icon}</IconTile>
      <span className="flex min-w-0 flex-col">
        <span className="text-sm font-semibold">{title}</span>
        {subtitle ? (
          <span className="text-xs text-muted-foreground">{subtitle}</span>
        ) : null}
      </span>
    </button>
  );
}
