import { cn } from "@/lib/utils";
import { Skeleton } from "@/components/ui/skeleton";

/**
 * A card-sized skeleton (S2): the block's size up front, so nothing shifts
 * when data lands. The skeleton itself is `aria-hidden`; a single polite
 * "Loading…" is announced once via the optional `label` (ARIA-STANDARD:
 * skeletons are hidden, one live announcement).
 */
export function BlockSkeleton({
  className,
  label,
  rows = 3,
  size = "default",
}: {
  className?: string;
  /** Announced once, e.g. "Loading devices". Omitted on dense pages where
   *  the card's own title already says what is loading. */
  label?: string;
  rows?: number;
  /** The card footprint: `sm` is a slim strip, `lg` a full block. */
  size?: "sm" | "default" | "lg";
}) {
  const pad =
    size === "sm" ? "p-4" : size === "lg" ? "p-8" : "p-5";
  const rowH = size === "sm" ? "h-3" : size === "lg" ? "h-5" : "h-4";
  return (
    <div
      data-slot="block-skeleton"
      aria-hidden={label ? undefined : true}
      role={label ? "status" : undefined}
      className={cn(
        "flex flex-col gap-3 rounded-lg border border-border bg-card shadow-sm",
        pad,
        className,
      )}
    >
      {label ? <span className="sr-only">{label}</span> : null}
      {Array.from({ length: rows }).map((_, i) => (
        <Skeleton
          key={i}
          className={cn(rowH, "w-full rounded bg-muted")}
        />
      ))}
    </div>
  );
}
