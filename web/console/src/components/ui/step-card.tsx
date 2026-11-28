import * as React from "react";
import { cn } from "@/lib/utils";

/**
 * A numbered step (theme §6): an indigo-soft numbered circle, the step's
 * title, an optional hint after it, and the step's content beneath. Use for
 * Add devices, onboarding and connector setup.
 */
export function StepCard({
  step,
  title,
  hint,
  className,
  children,
  ...props
}: Omit<React.ComponentProps<"section">, "title"> & {
  step: number;
  title: React.ReactNode;
  /** A short muted note after the title, e.g. "in PowerShell". */
  hint?: React.ReactNode;
}) {
  const headingId = React.useId();
  return (
    <section
      data-slot="step-card"
      aria-labelledby={headingId}
      className={cn(
        "rounded-lg border border-border bg-card px-4 py-3.5 text-card-foreground",
        className,
      )}
      {...props}
    >
      <div className="mb-2.5 flex flex-wrap items-center gap-x-2">
        <span
          aria-hidden="true"
          className="inline-flex size-[22px] shrink-0 items-center justify-center rounded-full bg-(--tile-indigo-bg) text-xs font-medium text-link"
        >
          {step}
        </span>
        <h3 id={headingId} className="text-sm font-semibold">
          <span className="sr-only">{`Step ${step}, `}</span>
          {title}
        </h3>
        {hint ? (
          <span className="text-xs text-muted-foreground">{hint}</span>
        ) : null}
      </div>
      {children}
    </section>
  );
}
