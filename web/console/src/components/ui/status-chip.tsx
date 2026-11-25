import * as React from "react";
import { cn } from "@/lib/utils";

/**
 * Status and severity chips (theme §2): one shape, a handful of tones.
 *
 * 20 px tall, radius 6, 12 px weight 500, an optional 6 px leading dot. The
 * tone is a soft fill with a text colour that clears 4.5:1 on it in both
 * themes; the word always carries the meaning, the colour only helps the
 * eye find it.
 */

export type StatusTone = "success" | "warning" | "danger" | "info" | "neutral";
export type SeverityLevel = "critical" | "high" | "medium" | "low";

/** The shape every chip shares, status or severity. */
export const CHIP_BASE =
  "inline-flex h-5 w-fit shrink-0 items-center gap-1.5 rounded-[6px] border-0 px-2 text-xs leading-none font-medium whitespace-nowrap [&>svg]:size-3 [&>svg]:pointer-events-none";

export const STATUS_TONE_CLASS: Record<StatusTone, string> = {
  success: "bg-tone-success-bg text-tone-success-fg",
  warning: "bg-tone-warning-bg text-tone-warning-fg",
  danger: "bg-tone-danger-bg text-tone-danger-fg",
  info: "bg-tone-info-bg text-tone-info-fg",
  neutral: "bg-tone-neutral-bg text-tone-neutral-fg",
};

export const STATUS_DOT_CLASS: Record<StatusTone, string> = {
  success: "bg-tone-success-dot",
  warning: "bg-tone-warning-dot",
  danger: "bg-tone-danger-dot",
  info: "bg-tone-info-dot",
  neutral: "bg-tone-neutral-dot",
};

export const SEVERITY_CLASS: Record<SeverityLevel, string> = {
  critical: "bg-sev-critical-bg text-sev-critical-fg",
  high: "bg-sev-high-bg text-sev-high-fg",
  medium: "bg-sev-medium-bg text-sev-medium-fg",
  low: "bg-sev-low-bg text-sev-low-fg",
};

export const SEVERITY_DOT_CLASS: Record<SeverityLevel, string> = {
  critical: "bg-band-critical",
  high: "bg-band-high",
  medium: "bg-band-medium",
  low: "bg-band-low",
};

const SEVERITY_LEVELS: readonly SeverityLevel[] = [
  "critical",
  "high",
  "medium",
  "low",
];

export function isSeverityLevel(value: string): value is SeverityLevel {
  return (SEVERITY_LEVELS as readonly string[]).includes(value);
}

/**
 * The console's older tone names (lib/*.ts badges say "good", "critical",
 * "serious"…) onto the five status tones. Unknown names are neutral, so a
 * new tone never renders as a solid accent fill.
 */
export function statusToneOf(tone: string | undefined | null): StatusTone {
  switch (tone) {
    case "good":
    case "success":
    case "ok":
      return "success";
    case "warning":
    case "warn":
    case "serious":
      return "warning";
    case "critical":
    case "danger":
    case "error":
    case "bad":
      return "danger";
    case "info":
    case "accent":
      return "info";
    default:
      return "neutral";
  }
}

/** Classes for a legacy `data-tone` value: the severity names keep their
 *  severity step ("serious" is the high step, as it always was), everything
 *  else maps to a status tone. */
export function chipToneClass(tone: string | undefined | null): string {
  if (tone === "serious") return SEVERITY_CLASS.high;
  if (tone === "low" || tone === "medium" || tone === "high") {
    return SEVERITY_CLASS[tone];
  }
  return STATUS_TONE_CLASS[statusToneOf(tone)];
}

function Dot({ className }: { className: string }) {
  return (
    <span
      data-slot="chip-dot"
      aria-hidden="true"
      className={cn("size-1.5 shrink-0 rounded-full", className)}
    />
  );
}

export function StatusChip({
  tone,
  dot = true,
  className,
  children,
  ...props
}: React.ComponentProps<"span"> & {
  tone: StatusTone;
  /** A 6 px leading dot in the tone's saturated colour. */
  dot?: boolean;
}) {
  return (
    <span
      data-slot="status-chip"
      data-tone={tone}
      className={cn(CHIP_BASE, STATUS_TONE_CLASS[tone], className)}
      {...props}
    >
      {dot ? <Dot className={STATUS_DOT_CLASS[tone]} /> : null}
      {children}
    </span>
  );
}

const LEVEL_LABEL: Record<SeverityLevel, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
};

/**
 * A severity or risk band, the same everywhere it appears (Policies,
 * Incidents, Events): the word, and the score after a middle dot when there
 * is one ("High · 78"). Never solid red in one place and tinted in another.
 */
export function SeverityChip({
  level,
  score,
  dot = true,
  className,
  ...props
}: Omit<React.ComponentProps<"span">, "children"> & {
  level: SeverityLevel;
  score?: number;
  dot?: boolean;
}) {
  const label =
    score === undefined
      ? LEVEL_LABEL[level]
      : `${LEVEL_LABEL[level]} · ${score}`;
  return (
    <span
      data-slot="severity-chip"
      data-level={level}
      className={cn(CHIP_BASE, SEVERITY_CLASS[level], className)}
      {...props}
    >
      {dot ? <Dot className={SEVERITY_DOT_CLASS[level]} /> : null}
      {label}
    </span>
  );
}
