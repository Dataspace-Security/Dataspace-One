import * as React from "react";
import { CircleCheck } from "lucide-react";
import { cn } from "@/lib/utils";

/**
 * Something the page is waiting on, live (theme §6): a pulsing indigo dot
 * with a waiting line, which becomes a success tile, a title (the device's
 * name), a meta line, an optional chip and an action once it arrives. Use for
 * enrolment, connector tests and publish progress. The caller decides when
 * `done` flips; this only shows it, inside an aria-live region so a screen
 * reader hears the change.
 */
export function LiveStatus({
  done,
  waiting = "Waiting…",
  title,
  meta,
  chip,
  action,
  className,
  ...props
}: Omit<React.ComponentProps<"div">, "title" | "children"> & {
  done: boolean;
  /** The line beside the pulsing dot while waiting. */
  waiting?: React.ReactNode;
  /** Once done: what arrived, e.g. "FIN-LT-042 joined". */
  title?: React.ReactNode;
  /** Once done: one muted line under the title. */
  meta?: React.ReactNode;
  /** Once done: a StatusChip with the real state. */
  chip?: React.ReactNode;
  /** Once done: the next step, e.g. an "Open device" button. */
  action?: React.ReactNode;
}) {
  return (
    <div
      data-slot="live-status"
      data-state={done ? "done" : "waiting"}
      aria-live="polite"
      className={cn("flex items-center gap-3", className)}
      {...props}
    >
      {done ? (
        <>
          <span
            aria-hidden="true"
            className="inline-flex size-9 shrink-0 items-center justify-center rounded-[10px] bg-tone-success-bg text-tone-success-fg [&_svg]:size-5"
          >
            <CircleCheck />
          </span>
          <div className="min-w-0 flex-1">
            <div className="text-sm font-medium">{title}</div>
            {meta ? (
              <div className="text-xs text-muted-foreground">{meta}</div>
            ) : null}
          </div>
          {chip}
          {action}
        </>
      ) : (
        <>
          <span
            aria-hidden="true"
            className="size-2.5 shrink-0 rounded-full bg-primary motion-safe:animate-pulse"
          />
          <span className="text-sm text-foreground-secondary">{waiting}</span>
        </>
      )}
    </div>
  );
}
