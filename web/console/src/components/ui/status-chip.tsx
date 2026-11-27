import * as React from "react";
import { cn } from "@/lib/utils";

/**
 * Status and severity chips (DESIGN-SYSTEM §6): two shapes, never mixed.
 *
 * Workflow states (Online, Investigating, Live…) are an **outline badge with
 * a dot**: card background, a 1 px border, 600-weight text in the foreground
 * colour, 24 px tall, and a 7 px dot in the tone's saturated colour with a
 * soft halo. Value and severity ("High · 73", "2 missing", "KEV") are a
 * **tinted chip**: the tone's background and text, radius 6, 22 px, no dot.
 *
 * The tone is a soft fill with a text colour that clears 4.5:1 on it in both
 * themes; the word always carries the meaning, the colour only helps the eye
 * find it.
 */

export type StatusTone = "success" | "warning" | "danger" | "info" | "neutral";
export type SeverityLevel = "critical" | "high" | "medium" | "low";

/** The outline-with-dot shape: workflow states (DESIGN-SYSTEM §6). */
export const CHIP_OUTLINE =
  "inline-flex h-6 w-fit shrink-0 items-center gap-1.5 rounded-md border border-border bg-card px-2 text-xs leading-none font-semibold text-foreground whitespace-nowrap [&>svg]:size-3.5 [&>svg]:pointer-events-none";

/** The tinted shape: values and severity, no dot (DESIGN-SYSTEM §6). */
export const CHIP_TINT =
  "inline-flex h-[22px] w-fit shrink-0 items-center gap-1.5 rounded-[6px] border-0 px-2 text-xs leading-none font-medium whitespace-nowrap [&>svg]:size-3 [&>svg]:pointer-events-none";

/** Backwards-compatible name: the tinted shape is what the legacy callers
 *  (badges, filter chips) draw. */
export const CHIP_BASE = CHIP_TINT;

export const STATUS_TONE_CLASS: Record<StatusTone, string> = {
  success: "bg-tone-success-bg text-tone-success-fg",
  warning: "bg-tone-warning-bg text-tone-warning-fg",
  danger: "bg-tone-danger-bg text-tone-danger-fg",
  info: "bg-tone-info-bg text-tone-info-fg",
  neutral: "bg-tone-neutral-bg text-tone-neutral-fg",
};

/** The dot halos: the 7 px dot's tone colour at 25 % behind it, 3 px out. */
export const STATUS_HALO_CLASS: Record<StatusTone, string> = {
  success: "shadow-[0_0_0_3px_color-mix(in_srgb,var(--tone-success-dot)_25%,transparent)]",
  warning: "shadow-[0_0_0_3px_color-mix(in_srgb,var(--tone-warning-dot)_25%,transparent)]",
  danger: "shadow-[0_0_0_3px_color-mix(in_srgb,var(--tone-danger-dot)_25%,transparent)]",
  info: "shadow-[0_0_0_3px_color-mix(in_srgb,var(--tone-info-dot)_25%,transparent)]",
  neutral: "shadow-[0_0_0_3px_color-mix(in_srgb,var(--tone-neutral-dot)_25%,transparent)]",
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
      className={cn("size-[7px] shrink-0 rounded-full", className)}
    />
  );
}

export function StatusChip({
  tone,
  dot,
  variant = "outline",
  className,
  children,
  ...props
}: React.ComponentProps<"span"> & {
  tone: StatusTone;
  /** The 7 px leading dot. On (the default for outline), off, or forced on
   *  for a tinted chip. */
  dot?: boolean;
  /** `outline` (default): the workflow-state badge, card background, 1 px
   *  border, a dot and a halo. `tint`: a value chip, tone background and
   *  text, no dot. */
  variant?: "outline" | "tint";
}) {
  const wantsDot = dot ?? variant === "outline";
  return (
    <span
      data-slot="status-chip"
      data-tone={tone}
      data-variant={variant}
      className={cn(
        variant === "tint"
          ? cn(CHIP_TINT, STATUS_TONE_CLASS[tone])
          : CHIP_OUTLINE,
        className,
      )}
      {...props}
    >
      {wantsDot ? (
        <Dot
          className={cn(
            STATUS_DOT_CLASS[tone],
            variant === "outline" ? STATUS_HALO_CLASS[tone] : undefined,
          )}
        />
      ) : null}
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
  dot = false,
  className,
  ...props
}: Omit<React.ComponentProps<"span">, "children"> & {
  level: SeverityLevel;
  score?: number;
  /** Off by default: a severity is a value chip, the tint carries the tone
   *  (DESIGN-SYSTEM §6). Pass `dot` for the saturated leading dot. */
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
      className={cn(CHIP_TINT, SEVERITY_CLASS[level], className)}
      {...props}
    >
      {dot ? <Dot className={SEVERITY_DOT_CLASS[level]} /> : null}
      {label}
    </span>
  );
}
