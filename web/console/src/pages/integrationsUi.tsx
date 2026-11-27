import * as React from "react";
import { cn } from "@/lib/utils";

/**
 * Page-only building blocks shared by the three Integrations pages (SIEM,
 * Ticketing, Playbooks), drawn after the integrations mockup: a 40 px tone
 * tile tinted from its own colour, a bordered key/value strip, and the card
 * surface those pages use. Decorative only; status is always a StatusChip.
 */

export type IntegrationTone = "primary" | "indigo" | "emerald" | "amber" | "violet" | "neutral";

// Literal class names so Tailwind's scanner sees each one.
const TONE_TEXT: Record<IntegrationTone, string> = {
  primary: "text-primary",
  indigo: "text-(--chart-2)",
  emerald: "text-(--chart-3)",
  amber: "text-(--chart-4)",
  violet: "text-(--chart-5)",
  neutral: "text-foreground-secondary",
};

/** The 40 px tile: the icon's own colour at 10 % behind it, a 16 % hairline. */
export function ToneTile({
  tone = "primary",
  className,
  children,
}: {
  tone?: IntegrationTone;
  className?: string;
  children: React.ReactNode;
}) {
  return (
    <span
      aria-hidden="true"
      className={cn(
        "grid size-10 flex-none place-items-center rounded-[11px] bg-[color-mix(in_srgb,currentColor_10%,transparent)] shadow-[inset_0_0_0_1px_color-mix(in_srgb,currentColor_16%,transparent)] [&_svg]:size-5",
        TONE_TEXT[tone],
        className,
      )}
    >
      {children}
    </span>
  );
}

/** A bordered strip of label/value pairs, equal columns, hairline dividers. */
export function KeyValues({
  items,
  className,
}: {
  items: { label: string; value: React.ReactNode; title?: string }[];
  className?: string;
}) {
  return (
    <div
      className={cn(
        "grid overflow-hidden rounded-[10px] border border-border text-left",
        items.length === 2 ? "grid-cols-2" : "grid-cols-3",
        className,
      )}
    >
      {items.map((it, i) => (
        <div
          key={it.label}
          className={cn("min-w-0 px-3 py-2", i > 0 && "border-l border-border")}
          title={it.title}
        >
          <span className="block text-[11.5px] text-muted-foreground">{it.label}</span>
          <b className="block truncate text-base font-semibold tabular-nums text-foreground">
            {it.value}
          </b>
        </div>
      ))}
    </div>
  );
}

/** The card surface of these pages (the mockup's .card: 20 px padding). */
export function IntCard({
  className,
  children,
  ...props
}: React.ComponentProps<"section">) {
  return (
    <section
      className={cn("rounded-xl border border-border bg-card p-5 shadow-sm", className)}
      {...props}
    >
      {children}
    </section>
  );
}

/** A card's heading and its one-line explanation. */
export function CardHead({
  title,
  sub,
  aside,
}: {
  title: React.ReactNode;
  sub?: React.ReactNode;
  aside?: React.ReactNode;
}) {
  return (
    <div className="mb-3 flex flex-wrap items-start gap-3">
      <div className="min-w-0 flex-1">
        <h2 className="text-[15px] font-semibold text-foreground">{title}</h2>
        {sub ? <div className="mt-1 text-[13px] text-foreground-secondary">{sub}</div> : null}
      </div>
      {aside}
    </div>
  );
}

/** One line of a "what is sent" list: a tick for what goes, a cross for what never does. */
export function SentLine({
  icon,
  muted,
  children,
}: {
  icon: React.ReactNode;
  muted?: boolean;
  children: React.ReactNode;
}) {
  return (
    <li className="flex items-start gap-2 text-[13px] text-foreground-secondary">
      <span
        aria-hidden="true"
        className={cn(
          "mt-0.5 flex-none [&_svg]:size-4",
          muted ? "text-muted-foreground" : "text-tone-success-fg",
        )}
      >
        {icon}
      </span>
      <span className="min-w-0">{children}</span>
    </li>
  );
}

/** The shared title and line of the three Integrations pages (the mockup's one header). */
export const INTEGRATIONS_TITLE = "Integrations";
export const INTEGRATIONS_DESCRIPTION =
  "Send detections to your SIEM, open tickets, and run playbooks when incidents match.";
