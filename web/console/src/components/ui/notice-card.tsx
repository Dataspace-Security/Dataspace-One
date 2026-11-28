import * as React from "react";
import { cn } from "@/lib/utils";
import { IconTile, type IconTileTone } from "@/components/ui/icon-tile";

/**
 * A quiet notice (theme §6, Part 8 T-2): a card with an icon tile, a title
 * and a sentence or two, instead of a filled amber block. The tile carries
 * the colour; the text stays foreground on the card, so it reads at full
 * contrast in both themes. The border takes the §2 warning dot at low
 * strength so the card is still told apart from the content cards around it.
 */
export function NoticeCard({
  icon,
  tone = "orange",
  title,
  className,
  children,
  ...props
}: Omit<React.ComponentProps<"div">, "title"> & {
  icon: React.ReactNode;
  tone?: IconTileTone;
  title: React.ReactNode;
}) {
  return (
    <div
      data-slot="notice-card"
      role="note"
      className={cn(
        "flex items-start gap-3 rounded-lg border border-tone-warning-dot/40 bg-card px-4 py-3.5 text-card-foreground",
        className,
      )}
      {...props}
    >
      <IconTile tone={tone}>{icon}</IconTile>
      <div className="min-w-0 flex-1 text-sm">
        <div className="font-medium">{title}</div>
        {children ? (
          <div className="mt-0.5 text-foreground-secondary">{children}</div>
        ) : null}
      </div>
    </div>
  );
}
