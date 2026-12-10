import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { Building2, KeyRound, Monitor, Moon, Sun } from "lucide-react";
import type { EventRow, RiskBand } from "../lib/api";
import {
  BANDS,
  bandLabel,
  bandOf,
  describeDestination,
  toneOf,
  severityTone,
  channelColor,
  channelLabel,
} from "../lib/format";
import { useThemeStore, type Theme } from "../store/theme";
import { useModalFocus } from "../lib/useModalFocus";
import { cn } from "@/lib/utils";
import { Button, buttonVariants } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Hint } from "@/components/ui/hint";
import {
  SeverityChip,
  StatusChip,
  type StatusTone,
} from "@/components/ui/status-chip";
import { IconTile, type IconTileTone } from "@/components/ui/icon-tile";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

/**
 * The mark for a sign-in button, or a settings page's provider picker.
 *
 * Google's and Microsoft's are their own published brand marks -- both
 * companies distribute this exact artwork for third-party "Sign in with…"
 * buttons, which is the one context trademark guidelines allow it in.
 * Everything else gets a neutral icon plus its name in text, rather than a
 * company's mark used without that permission.
 */
export function ProviderIcon({
  provider,
  size = 18,
}: {
  provider?: "google" | "microsoft" | "okta" | "generic" | string;
  size?: number;
}) {
  switch (provider) {
    case "google":
      return (
        <svg width={size} height={size} viewBox="0 0 48 48" aria-hidden="true">
          <path
            fill="#4285F4"
            d="M45.12 24.5c0-1.56-.14-3.06-.4-4.5H24v8.51h11.84c-.51 2.75-2.06 5.08-4.39 6.64v5.52h7.11c4.16-3.83 6.56-9.47 6.56-16.17z"
          />
          <path
            fill="#34A853"
            d="M24 46c5.94 0 10.92-1.97 14.56-5.33l-7.11-5.52c-1.97 1.32-4.49 2.1-7.45 2.1-5.73 0-10.58-3.87-12.31-9.07H4.34v5.7C7.96 41.07 15.4 46 24 46z"
          />
          <path
            fill="#FBBC05"
            d="M11.69 28.18A13.96 13.96 0 0 1 10.95 24c0-1.45.25-2.86.7-4.18v-5.7H4.34A21.97 21.97 0 0 0 2 24c0 3.55.85 6.91 2.34 9.88l7.35-5.7z"
          />
          <path
            fill="#EA4335"
            d="M24 10.75c3.23 0 6.13 1.11 8.41 3.29l6.31-6.31C34.91 4.18 29.93 2 24 2 15.4 2 7.96 6.93 4.34 14.12l7.35 5.7c1.73-5.2 6.58-9.07 12.31-9.07z"
          />
        </svg>
      );
    case "microsoft":
      return (
        <svg width={size} height={size} viewBox="0 0 21 21" aria-hidden="true">
          <rect x="1" y="1" width="9" height="9" fill="#F25022" />
          <rect x="11" y="1" width="9" height="9" fill="#7FBA00" />
          <rect x="1" y="11" width="9" height="9" fill="#00A4EF" />
          <rect x="11" y="11" width="9" height="9" fill="#FFB900" />
        </svg>
      );
    case "okta":
      return <Building2 size={size} strokeWidth={2} aria-hidden="true" />;
    default:
      return <KeyRound size={size} strokeWidth={2} aria-hidden="true" />;
  }
}

/**
 * A person, reduced to one or two initials on a solid fill -- no photo to
 * fetch, cache, or leave broken when it 404s. The initials are
 * --foreground-secondary on --muted: --muted-foreground there was 4.34:1 in
 * light at 12px (the UI gate flagged it on every page).
 */
export function Avatar({
  email,
  className,
}: {
  email: string;
  className?: string;
}) {
  const initials = initialsOf(email);
  return (
    <span
      className={cn(
        "flex size-8 shrink-0 items-center justify-center rounded-full bg-muted text-xs font-semibold text-foreground-secondary",
        className,
      )}
      aria-hidden="true"
    >
      {initials}
    </span>
  );
}

function initialsOf(email: string): string {
  const local = email.split("@")[0] ?? email;
  const parts = local.split(/[._-]+/).filter(Boolean);
  const first = parts[0];
  const second = parts[1];
  if (first && second) {
    return (first.charAt(0) + second.charAt(0)).toUpperCase();
  }
  return local.slice(0, 2).toUpperCase();
}

/** A headline number. The form heuristic: a handful of numbers is a KPI row,
 *  not a chart. The KPI card of theme §6: an icon tile top-left, a 12 px
 *  label, a 24 px number and one neutral caption. Colour comes from the tile
 *  and never from the caption; a tile that needs attention says so with a
 *  warning chip, not amber text. */
export function StatTile({
  label,
  value,
  note,
  attention,
  icon,
  tileTone = "indigo",
}: {
  label: string;
  value: number | string;
  note?: string;
  attention?: boolean;
  icon?: ReactNode;
  tileTone?: IconTileTone;
}) {
  return (
    <Card
      className="gap-2 px-4 py-4"
      data-attention={attention ? "true" : undefined}
    >
      {icon || attention ? (
        <div className="flex items-start justify-between gap-2">
          {icon ? (
            <IconTile tone={tileTone} size="sm">
              {icon}
            </IconTile>
          ) : (
            <span />
          )}
          {attention ? (
            <StatusChip
              tone="warning"
              title="Something behind this number wants someone to look at it."
            >
              Needs attention
            </StatusChip>
          ) : null}
        </div>
      ) : null}
      <div className="text-xs font-medium text-muted-foreground">{label}</div>
      <div className="text-2xl font-semibold tracking-tight tabular-nums">
        {value}
      </div>
      {note ? (
        <div className="text-xs text-muted-foreground">{note}</div>
      ) : null}
    </Card>
  );
}

/**
 * Risk chip: the band's word and the score ("High · 78"), the same
 * SeverityChip the Policies list uses, so one scale reads the same
 * everywhere. A reader with any form of colour vision deficiency reads the
 * word, not the colour.
 */
export function RiskBadge({ score }: { score: number }) {
  return <SeverityChip level={toneOf(bandOf(score))} score={score} />;
}

/** A channel's name beside its fixed palette colour. The word carries the
 *  meaning; the dot lets the eye find the same channel across lists. */
export function ChannelTag({
  channel,
}: {
  channel: string | null | undefined;
}) {
  return (
    <Badge variant="muted" className="gap-1.5">
      <span
        className="size-2 shrink-0 rounded-full"
        aria-hidden="true"
        style={{ background: channelColor(channel) }}
      />
      {channelLabel(channel)}
    </Badge>
  );
}

/** A policy's or finding's severity, in its step and always with its word. */
export function SeverityBadge({ severity }: { severity: string }) {
  const tone = severityTone(severity);
  if (tone === "neutral") {
    return (
      <StatusChip tone="neutral" dot={false}>
        {severity ? severity.charAt(0).toUpperCase() + severity.slice(1) : "—"}
      </StatusChip>
    );
  }
  return <SeverityChip level={tone} />;
}

// The mockup's workflow dots: New is neutral (slate), Investigating info
// (blue), Waiting on someone warning (amber), Resolved ok (green).
const INCIDENT_STATUS_TONE: Record<string, StatusTone> = {
  resolved: "success",
  // Closed is done and final; the same green as resolved.
  closed: "success",
  investigating: "info",
  // Triaged: someone has looked and decided it is real; nobody is on it yet.
  triaged: "info",
  new: "neutral",
  waiting: "warning",
  waiting_on_person: "warning",
  // Escalated is handed up, the most urgent of the open states.
  escalated: "danger",
};

export function StatusBadge({ status }: { status: string }) {
  const label =
    status.charAt(0).toUpperCase() + status.slice(1).replace(/_/g, " ");
  return (
    <StatusChip tone={INCIDENT_STATUS_TONE[status] ?? "neutral"}>
      {label}
    </StatusChip>
  );
}

/**
 * Distribution of open incidents across risk bands: one stacked bar on an
 * ordinal single-hue ramp, every segment direct-labelled in the legend.
 */
export function RiskDistribution({
  counts,
}: {
  counts: Record<RiskBand, number>;
}) {
  const total = BANDS.reduce((sum, band) => sum + (counts[band] ?? 0), 0);
  return (
    <Card>
      <h2 className="text-sm font-medium">Open incidents by risk</h2>
      {total === 0 ? (
        <div
          className="flex h-3 items-center text-xs text-muted-foreground"
          role="img"
          aria-label="No open incidents"
        >
          No open incidents
        </div>
      ) : (
        <div
          className="flex h-3 overflow-hidden rounded-sm gap-px"
          role="img"
          aria-label={BANDS.map(
            (b) => `${bandLabel(b)} ${counts[b] ?? 0}`,
          ).join(", ")}
        >
          {BANDS.map((band) => {
            const count = counts[band] ?? 0;
            if (count === 0) return null;
            return (
              <div
                key={band}
                data-band={band}
                className="h-full"
                style={{ flexGrow: count, background: `var(--band-${band})` }}
                title={`${bandLabel(band)}: ${count}`}
              />
            );
          })}
        </div>
      )}
      <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs">
        {BANDS.map((band) => (
          <span className="flex items-center gap-1.5 text-muted-foreground">
            <span
              className="size-2.5 rounded-sm"
              style={{ background: `var(--band-${band})` }}
              aria-hidden="true"
            />
            {bandLabel(band)}{" "}
            <span className="tabular-nums">{counts[band] ?? 0}</span>
          </span>
        ))}
      </div>
    </Card>
  );
}

export function Notice({
  tone = "error",
  children,
}: {
  tone?: "error" | "success" | "warning" | "info";
  children: ReactNode;
}) {
  const cls: Record<typeof tone, string> = {
    error: "border-tone-danger-dot/40 bg-tone-danger-bg text-tone-danger-fg",
    success:
      "border-tone-success-dot/40 bg-tone-success-bg text-tone-success-fg",
    warning:
      "border-tone-warning-dot/40 bg-tone-warning-bg text-tone-warning-fg",
    info: "border-border bg-muted text-foreground",
  };
  const icon: Record<typeof tone, string> = {
    error: "✕",
    success: "✓",
    warning: "⚠",
    info: "ℹ",
  };
  return (
    <div
      className={cn(
        "flex items-start gap-2 rounded-md border px-3 py-2 text-sm",
        cls[tone],
      )}
    >
      <span aria-hidden="true" className="mt-px text-xs">
        {icon[tone]}
      </span>
      <span>{children}</span>
    </div>
  );
}

export function PageHead({
  title,
  subtitle,
  actions,
}: {
  title: string;
  subtitle?: string;
  actions?: ReactNode;
}) {
  // Under 640 px the actions drop below the title and wrap among
  // themselves, instead of squeezing the title or pushing the page sideways.
  return (
    <div
      data-slot="page-head"
      className="mb-4 flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between sm:gap-4"
    >
      <div className="min-w-0">
        <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
        {subtitle ? (
          <p className="mt-0.5 text-sm text-muted-foreground">{subtitle}</p>
        ) : null}
      </div>
      {actions ? (
        <div
          data-slot="page-head-actions"
          className="flex min-w-0 flex-wrap items-center gap-2 sm:shrink-0 sm:justify-end"
        >
          {actions}
        </div>
      ) : null}
    </div>
  );
}

export function EmptyState({ children }: { children: ReactNode }) {
  return (
    <div className="rounded-lg border border-dashed p-8 text-center text-sm text-muted-foreground">
      {children}
    </div>
  );
}

export function Loading() {
  return (
    <div className="rounded-lg border p-8 text-center text-sm text-muted-foreground">
      Loading…
    </div>
  );
}

/**
 * A real toggle switch for a boolean setting, styled with the shadcn theme
 * variables so it reads as part of the system in light and dark. Kept a native
 * `<input type="checkbox" role="switch">` rather than radix's button, because
 * the console's capability controls are security-critical and their tests read
 * `.checked` / `.disabled` off the input element.
 */
export function Switch({
  checked,
  onChange,
  label,
  disabled,
  name,
  title,
}: {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label: ReactNode;
  disabled?: boolean;
  name?: string;
  /** Why it is disabled, when it is. */
  title?: string;
}) {
  return (
    <label
      className="flex cursor-pointer items-center gap-2.5 disabled:cursor-not-allowed"
      title={title}
    >
      <input
        type="checkbox"
        role="switch"
        name={name}
        id={name ? `sw-${name}` : undefined}
        checked={checked}
        disabled={disabled}
        onChange={(e) => onChange(e.target.checked)}
        className={cn(
          // The design's switch (components/ui/switch.tsx): 34 × 20, a
          // 16 px card-coloured knob 2 px in, teal on, --input off.
          "relative h-5 w-[34px] shrink-0 cursor-pointer appearance-none rounded-full bg-input shadow-[inset_0_0_0_1px_var(--muted-foreground)] transition-colors checked:bg-primary checked:shadow-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background disabled:cursor-not-allowed disabled:opacity-50",
          "after:absolute after:top-0.5 after:left-0.5 after:size-4 after:rounded-full after:bg-card after:shadow-[0_1px_2px_color-mix(in_srgb,var(--foreground)_25%,transparent)] after:transition-transform checked:after:translate-x-[14px] dark:checked:after:bg-primary-foreground",
        )}
      />
      <span className="text-sm">{label}</span>
    </label>
  );
}

const THEME_ICON: Record<Theme, ReactNode> = {
  system: <Monitor size={14} strokeWidth={2} aria-hidden="true" />,
  light: <Sun size={14} strokeWidth={2} aria-hidden="true" />,
  dark: <Moon size={14} strokeWidth={2} aria-hidden="true" />,
};

const THEME_LABEL: Record<Theme, string> = {
  system: "Matching your device",
  light: "Light",
  dark: "Dark",
};

/**
 * Cycles system -> light -> dark -> system on each click. An icon button
 * with a tooltip, in the top bar and the narrow bars (U-R2: it was a
 * full-width block button in the top bar, stretching the bar to over 1,600
 * px wide and pushing Sign out off-screen).
 */
export function ThemeToggle({ className }: { className?: string } = {}) {
  const theme = useThemeStore((s) => s.theme);
  const cycle = useThemeStore((s) => s.cycle);
  const title = `Theme: ${THEME_LABEL[theme]}. Click to change.`;
  return (
    <Button
      type="button"
      variant="ghost"
      size="icon-sm"
      className={className}
      onClick={cycle}
      title={title}
      aria-label={title}
    >
      {THEME_ICON[theme]}
    </Button>
  );
}

/**
 * Where the data went, on two lines: the kind and the device model, then the
 * hostname, serial or path beneath it.
 */
export function Destination({
  event,
  onSelectDevice,
}: {
  event: EventRow;
  onSelectDevice?: (q: { vid?: string; detail?: string }) => void;
}) {
  const { device, detail } = describeDestination(event);
  if (!device && !detail) return <>—</>;

  if (onSelectDevice && (event.destination_vid || event.destination_detail)) {
    return (
      <>
        <button
          type="button"
          className="text-link underline-offset-4 hover:underline"
          title={
            event.destination_vid
              ? `Show everything sent to devices from vendor ${event.destination_vid}`
              : "Show everything sent here"
          }
          onClick={() =>
            onSelectDevice(
              event.destination_vid
                ? { vid: event.destination_vid }
                : { detail: event.destination_detail },
            )
          }
        >
          {device}
        </button>
        {detail ? (
          <div
            className="break-all text-xs text-muted-foreground"
            title={event.destination_detail}
          >
            {detail}
          </div>
        ) : null}
      </>
    );
  }

  return (
    <>
      {device}
      {detail ? (
        <div
          className="break-all text-xs text-muted-foreground"
          title={event.destination_detail}
        >
          {detail}
        </div>
      ) : null}
    </>
  );
}

/**
 * A segmented control: one choice out of a few, all visible at once.
 * `kind="tabs"` is a tablist that switches what a page shows; `kind="group"`
 * is a group of toggle buttons that sets a value.
 */
export function Segmented<T extends string>({
  value,
  onChange,
  options,
  label,
  kind = "group",
}: {
  value: T;
  onChange: (value: T) => void;
  /** `hint`: a one-sentence tooltip on that segment, on hover and focus. */
  options: readonly {
    value: T;
    label: ReactNode;
    count?: number;
    hint?: string;
  }[];
  label: string;
  kind?: "tabs" | "group";
}) {
  return (
    <div
      // One row that scrolls sideways when it does not fit, never wrapping
      // into a second row (RESPONSIVE.md); the segments keep their width.
      className="inline-flex max-w-full flex-nowrap items-center gap-0.5 overflow-x-auto rounded-md border border-border bg-muted p-[3px] [scrollbar-width:none] [&>*]:shrink-0 [&::-webkit-scrollbar]:hidden"
      role={kind === "tabs" ? "tablist" : "group"}
      aria-label={label}
    >
      {options.map((option) => {
        const on = option.value === value;
        const segment = (
          <button
            key={option.value}
            type="button"
            // A segment of the control, not a free-standing button: it is
            // styled (and audited) with the tabs and segments.
            data-slot="toggle-group-item"
            role={kind === "tabs" ? "tab" : undefined}
            aria-selected={kind === "tabs" ? on : undefined}
            aria-pressed={kind === "group" ? on : undefined}
            onClick={() => onChange(option.value)}
            // DESIGN-SYSTEM §5: the selected segment is solid teal (the
            // primary gradient, its foreground text); the rest take a 10 %
            // teal tint on hover.
            className={cn(
              "inline-flex items-center gap-1.5 whitespace-nowrap rounded-[6px] px-3 py-1 text-[13px] leading-[19.5px] transition-colors",
              on
                ? "bg-gradient-to-b from-primary to-primary-hover font-semibold text-primary-foreground shadow-[0_1px_3px_color-mix(in_srgb,var(--primary)_40%,transparent)] dark:from-primary-hover dark:to-primary"
                : "bg-transparent font-medium text-foreground-secondary hover:bg-[color-mix(in_srgb,var(--primary)_10%,transparent)] hover:text-foreground",
            )}
          >
            {option.label}
            {option.count !== undefined ? (
              <span
                className={cn(
                  "tabular-nums",
                  on ? "text-primary-foreground" : "text-foreground-secondary",
                )}
              >
                {option.count}
              </span>
            ) : null}
          </button>
        );
        return option.hint ? (
          <Hint key={option.value} text={option.hint}>
            {segment}
          </Hint>
        ) : (
          segment
        );
      })}
    </div>
  );
}

/**
 * A toggle filter button: the outline button at the sm height (32 px) with
 * the theme radius -- not a pill -- and, when aria-pressed is true, the info
 * tone with a primary border. The pressed state is the attribute, so the one
 * class serves every filter chip.
 */
export const filterChipClass = cn(
  buttonVariants({ variant: "outline", size: "sm" }),
  "aria-pressed:border-primary aria-pressed:bg-tone-info-bg aria-pressed:text-tone-info-fg aria-pressed:hover:bg-tone-info-bg aria-pressed:hover:text-tone-info-fg",
);

/** A filter chip: a toggle button whose pressed state is the filter. */
export function Chip({
  on,
  onClick,
  children,
  title,
}: {
  on: boolean;
  onClick: () => void;
  children: ReactNode;
  title?: string;
}) {
  return (
    <button
      type="button"
      aria-pressed={on}
      onClick={onClick}
      title={title}
      className={filterChipClass}
    >
      {children}
    </button>
  );
}

/**
 * An inline confirmation that demands a reason -- replaces window.prompt for
 * destructive device actions. No reason, no action.
 */
export function ConfirmReason({
  title,
  body,
  confirmLabel,
  busy,
  onConfirm,
  onCancel,
}: {
  title: string;
  body: ReactNode;
  confirmLabel: string;
  busy?: boolean;
  onConfirm: (reason: string) => void;
  onCancel: () => void;
}) {
  const [reason, setReason] = useState("");
  const reasonId = useId();
  const ready = reason.trim().length > 0 && !busy;
  return (
    <form
      className="rounded-md border border-destructive/40 bg-destructive/10 p-3"
      onSubmit={(e) => {
        e.preventDefault();
        if (ready) onConfirm(reason.trim());
      }}
      onKeyDown={(e) => {
        if (e.key === "Escape" && !busy) {
          e.stopPropagation();
          onCancel();
        }
      }}
    >
      <div className="flex items-center justify-between gap-3">
        <strong className="text-sm">{title}</strong>
      </div>
      <div className="text-sm text-muted-foreground">{body}</div>
      <Label htmlFor={reasonId} className="mt-3 block text-xs">
        Reason
      </Label>
      <div className="mt-1 flex flex-wrap items-center gap-2">
        <Input
          id={reasonId}
          autoFocus
          required
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          placeholder="Required, and written to the audit log."
          className="min-w-52 flex-1"
        />
        <Button type="submit" size="sm" variant="destructive" disabled={!ready}>
          {busy ? "Working…" : confirmLabel}
        </Button>
        <Button
          type="button"
          size="sm"
          variant="outline"
          onClick={onCancel}
          disabled={busy}
        >
          Cancel
        </Button>
      </div>
    </form>
  );
}

/**
 * A right-anchored slide-over sheet: a modal panel over a dimmed backdrop.
 * The list stays full width and scannable; the detail is a focused, closeable
 * overlay. Focus moves into it, Escape closes it, the backdrop is a click
 * target, and scroll is locked while it is open.
 */
export function Sheet({
  label,
  panelClassName,
  children,
  onClose,
}: {
  label: string;
  panelClassName?: string;
  children: ReactNode;
  onClose: () => void;
}) {
  const panelRef = useRef<HTMLElement>(null);
  const closeRef = useRef(onClose);
  closeRef.current = onClose;
  useModalFocus(panelRef);

  // Move the focus into the panel on open (U-R1: it stayed on the opener).
  // A one-tick rAF runs after the panel has painted so `focus` reliably
  // lands; the panel's tabIndex=-1 makes it focusable without joining Tab.
  useEffect(() => {
    let raf = 0;
    const t = window.setTimeout(() => {
      raf = requestAnimationFrame(() => panelRef.current?.focus());
    }, 0);
    return () => {
      window.clearTimeout(t);
      cancelAnimationFrame(raf);
    };
  }, []);

  // Lock scroll and handle Escape for the life of the sheet.
  useEffect(() => {
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (e.key === "Escape") closeRef.current();
    };
    document.addEventListener("keydown", onKey);
    const prev = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      document.removeEventListener("keydown", onKey);
      document.body.style.overflow = prev;
    };
  }, []);

  return (
    <>
      <div
        className="fixed inset-0 z-40 bg-overlay"
        onClick={onClose}
        aria-hidden="true"
      />
      <aside
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-label={label}
        tabIndex={-1}
        className={cn(
          "fixed right-0 top-0 z-50 flex h-full w-full sm:w-[480px] sm:max-w-[92vw] flex-col overflow-y-auto border-l bg-card p-4 text-card-foreground shadow-xl",
          panelClassName,
        )}
      >
        {children}
      </aside>
    </>
  );
}

// Small helper removed: Sheet uses useEffect directly (imported above).

/**
 * A button for something that cannot be undone: the first click arms it, the
 * second does it. Moving away (blur) or pressing Escape disarms it.
 */
export function ConfirmButton({
  label,
  armedLabel = "Confirm delete",
  className,
  danger,
  onConfirm,
  disabled,
  ariaLabel,
}: {
  label: string;
  armedLabel?: string;
  /** The unarmed button's accessible name when the label alone is
   *  ambiguous in a list ("Delete Board posture"). */
  ariaLabel?: string;
  className?: string;
  /** Draw it red before it is armed, like the other destructive buttons. */
  danger?: boolean;
  onConfirm: () => void;
  disabled?: boolean;
}) {
  const [armed, setArmed] = useState(false);
  // Unarmed, a danger button is the design's red tint (DESIGN-SYSTEM §4
  // Danger: #fde6e3 / #f0bcb4 / #b2261b); only the armed "Confirm delete"
  // is the filled red of a confirmation.
  return (
    <Button
      variant={armed ? "destructive" : "outline"}
      intent={danger && !armed ? "danger" : "primary"}
      size="sm"
      className={className}
      disabled={disabled}
      aria-label={armed ? undefined : ariaLabel}
      title={
        armed ? "Click again to confirm. This cannot be undone." : undefined
      }
      onClick={() => {
        if (armed) {
          setArmed(false);
          onConfirm();
        } else {
          setArmed(true);
        }
      }}
      onBlur={() => setArmed(false)}
      onKeyDown={(e) => {
        if (e.key === "Escape") setArmed(false);
      }}
    >
      {armed ? armedLabel : label}
    </Button>
  );
}

/**
 * A failed load. With nothing to show it stands in for the page body; with
 * rows already on screen it sits above them and the rows stay.
 */
export function LoadError({
  message,
  onRetry,
  stale,
}: {
  message: string;
  onRetry: () => void;
  /** True when earlier results are still on screen below this. */
  stale?: boolean;
}) {
  return (
    <div
      role="alert"
      className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-sm"
    >
      <span>
        {message}
        {stale ? " What is shown below is from the last successful load." : ""}
      </span>{" "}
      <Button variant="outline" size="sm" onClick={onRetry}>
        Try again
      </Button>
    </div>
  );
}

// Re-exported for importers that reach for these through the shared module.
export { buttonVariants };
