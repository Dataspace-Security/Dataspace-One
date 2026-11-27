import * as React from "react";
import { cn } from "@/lib/utils";

/**
 * One-line empty state (FUNCTIONAL "States"): the explanation and the next
 * step, centred in the block's card. Never a blank card.
 */
export function EmptyState({
  title,
  hint,
  action,
  className,
}: {
  title: string;
  /** The next step, e.g. "Policies in Monitor mode create incidents when
   *  they match." */
  hint?: React.ReactNode;
  /** An optional single action (e.g. "Add devices"). */
  action?: React.ReactNode;
  className?: string;
}) {
  return (
    <div
      data-slot="empty-state"
      role="note"
      aria-label={title}
      className={cn(
        "flex flex-col items-center gap-2 px-6 py-10 text-center",
        className,
      )}
    >
      <p className="text-sm font-medium text-foreground">{title}</p>
      {hint ? (
        <p className="max-w-md text-[13px] text-foreground-secondary">{hint}</p>
      ) : null}
      {action ? <div className="mt-2">{action}</div> : null}
    </div>
  );
}
