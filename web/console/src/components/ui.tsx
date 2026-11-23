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

/**
 * The mark for a sign-in button, or a settings page's provider picker.
 *
 * Google's and Microsoft's are their own published brand marks -- both
 * companies distribute this exact artwork for third-party "Sign in with…"
 * buttons, which is the one context trademark guidelines allow it in.
 * Everything else gets a neutral icon plus its name in text, rather than
 * a company's mark used without that permission.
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
 * fetch, cache, or leave broken when it 404s. The same treatment GitHub,
 * Linear and every other console-style product default to for exactly this
 * reason.
 */
export function Avatar({ email }: { email: string }) {
  const initials = initialsOf(email);
  return (
    <span className="avatar" aria-hidden="true">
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

/** A headline number. No plot: the form heuristic says a handful of numbers is
 *  a KPI row, not a chart. The optional icon is decoration only -- the label
 *  already says what the number is -- so it is hidden from assistive tech. */
export function StatTile({
  label,
  value,
  note,
  attention,
  icon,
}: {
  label: string;
  value: number | string;
  note?: string;
  attention?: boolean;
  icon?: ReactNode;
}) {
  return (
    <div className="tile" data-icon={icon ? "true" : undefined}>
      {icon ? (
        <span className="tile-icon" aria-hidden="true">
          {icon}
        </span>
      ) : null}
      <div className="tile-label">{label}</div>
      <div className="tile-value">{value}</div>
      {note ? (
        <div className={attention ? "tile-note attention" : "tile-note"}>
          {note}
        </div>
      ) : null}
    </div>
  );
}

/**
 * Risk badge: status colour plus its label, always together.
 *
 * The dot never carries the meaning on its own — a reader with any form of
 * colour vision deficiency reads the word.
 */
export function RiskBadge({ score }: { score: number }) {
  const band = bandOf(score);
  return (
    <span className="badge" data-tone={toneOf(band)}>
      <span className="badge-dot" aria-hidden="true" />
      {bandLabel(band)} {score}
    </span>
  );
}

/** A channel's name beside its fixed palette colour. The word carries the
 *  meaning; the dot lets the eye find the same channel across lists. */
export function ChannelTag({
  channel,
}: {
  channel: string | null | undefined;
}) {
  return (
    <span className="channel-tag" title={channel ?? undefined}>
      <span
        className="channel-dot"
        aria-hidden="true"
        style={{ background: channelColor(channel) }}
      />
      {channelLabel(channel)}
    </span>
  );
}

/** A policy's or finding's severity, in its colour and always with its word. */
export function SeverityBadge({ severity }: { severity: string }) {
  const tone = severityTone(severity);
  return (
    <span className="badge" data-tone={tone}>
      <span className="badge-dot" aria-hidden="true" />
      {severity ? severity.charAt(0).toUpperCase() + severity.slice(1) : "—"}
    </span>
  );
}

export function StatusBadge({ status }: { status: string }) {
  // "new" takes the informational tone: it is the one status that asks for
  // attention without yet saying anything is wrong.
  const tone =
    status === "resolved"
      ? "good"
      : status === "investigating"
        ? "warning"
        : status === "new"
          ? "info"
          : "neutral";
  return (
    <span className="badge" data-tone={tone}>
      <span className="badge-dot" aria-hidden="true" />
      {status.charAt(0).toUpperCase() + status.slice(1).replace(/_/g, " ")}
    </span>
  );
}

/**
 * Distribution of open incidents across risk bands.
 *
 * One stacked bar on an ordinal single-hue ramp, with a 2px surface gap between
 * segments and every segment direct-labelled in the legend. The four status
 * colours are deliberately not used here: adjacent in a bar, two of them fall
 * below the normal-vision separation floor.
 */
export function RiskDistribution({
  counts,
}: {
  counts: Record<RiskBand, number>;
}) {
  const total = BANDS.reduce((sum, band) => sum + (counts[band] ?? 0), 0);

  return (
    <div className="card">
      <h2 className="card-title">Open incidents by risk</h2>

      {total === 0 ? (
        <div className="empty-bar" role="img" aria-label="No open incidents" />
      ) : (
        <div
          className="band-bar"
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
                className="band-seg"
                data-band={band}
                style={{ flexGrow: count }}
                title={`${bandLabel(band)}: ${count}`}
              />
            );
          })}
        </div>
      )}

      {/* Legend is always present and doubles as the table view: every band is
          named with its count, so nothing depends on reading the colour. */}
      <div className="band-legend">
        {BANDS.map((band) => (
          <span className="band-legend-item" key={band}>
            <span
              className="band-swatch"
              style={{ background: `var(--band-${band})` }}
              aria-hidden="true"
            />
            {bandLabel(band)}{" "}
            <span className="band-legend-count">{counts[band] ?? 0}</span>
          </span>
        ))}
      </div>
    </div>
  );
}

export function Notice({
  tone = "error",
  children,
}: {
  /** "info" is the plain, neutral notice: a state to read, not a problem. */
  tone?: "error" | "success" | "warning" | "info";
  children: ReactNode;
}) {
  return <div className={`notice notice-${tone}`}>{children}</div>;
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
  return (
    <div className="page-head">
      <div>
        <h1>{title}</h1>
        {subtitle ? <p>{subtitle}</p> : null}
      </div>
      {actions ? <div>{actions}</div> : null}
    </div>
  );
}

export function EmptyState({ children }: { children: ReactNode }) {
  return <div className="empty">{children}</div>;
}

export function Loading() {
  return <div className="empty">Loading…</div>;
}

/**
 * A real toggle switch for a boolean setting, not a plain checkbox -- see
 * styles.css's own `.switch` comment for why. The underlying control stays a
 * native `<input type="checkbox">`, so keyboard and screen-reader operation
 * come for free; only its default box is visually replaced.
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
    <label className="switch" title={title}>
      <input
        type="checkbox"
        role="switch"
        name={name}
        checked={checked}
        disabled={disabled}
        onChange={(e) => onChange(e.target.checked)}
      />
      <span className="switch-track" aria-hidden="true" />
      <span className="switch-label">{label}</span>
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
 * Cycles system -> light -> dark -> system on each click.
 *
 * A single button rather than a three-way switch, because the sidebar
 * footer is already the narrowest part of the page -- see the note on the
 * Devices table being over its width budget elsewhere in this console. One
 * control, one visible state, is the minimal shape this preference needs.
 */
export function ThemeToggle() {
  const theme = useThemeStore((s) => s.theme);
  const cycle = useThemeStore((s) => s.cycle);
  return (
    <button
      type="button"
      className="button button-small theme-toggle"
      onClick={cycle}
      title={`Theme: ${THEME_LABEL[theme]}. Click to change.`}
      aria-label={`Theme: ${THEME_LABEL[theme]}. Click to change.`}
    >
      {THEME_ICON[theme]}{" "}
      {/* Wrapped so the phone top bar can keep the icon and drop the words;
          the title and aria-label above still carry them. */}
      <span className="theme-toggle-label">{THEME_LABEL[theme]}</span>
    </button>
  );
}

/**
 * Where the data went, on two lines: the kind and the device model, then the
 * hostname, serial or path beneath it.
 *
 * Shared rather than written twice, because the event list and the incident
 * detail show the same events. Two views of one event disagreeing about which
 * device it was is how an analyst stops trusting either.
 */
export function Destination({
  event,
  onSelectDevice,
}: {
  event: EventRow;
  /**
   * Narrow the list to this exact device. Optional, and supplied only by the
   * event list: the incident view has no filter state to drive.
   *
   * It exists because a raw four-hex-digit box is the wrong control for this.
   * Nobody knows vendor ids from memory — they see `0781:5583` on a row that
   * looks wrong and want the rest of it, which is a click, not a form field.
   */
  onSelectDevice?: (q: { vid?: string; detail?: string }) => void;
}) {
  const { device, detail } = describeDestination(event);
  if (!device && !detail) return <>—</>;

  if (onSelectDevice && (event.destination_vid || event.destination_detail)) {
    return (
      <>
        <button
          type="button"
          className="linklike"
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
          <div className="path" title={event.destination_detail}>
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
        // The detail comes off an endpoint: a hostname, a serial, or a path
        // somebody chose. React escapes it; the title carries the full value.
        <div className="path" title={event.destination_detail}>
          {detail}
        </div>
      ) : null}
    </>
  );
}

/**
 * A segmented control: one choice out of a few, all visible at once.
 *
 * Two semantics share one look. `kind="tabs"` is a tablist that switches what
 * a page shows (incident status); `kind="group"` is a group of toggle buttons
 * that sets a value (severity). The difference is what a screen reader
 * announces, so it is a prop rather than a guess.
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
  options: readonly { value: T; label: ReactNode; count?: number }[];
  label: string;
  kind?: "tabs" | "group";
}) {
  return (
    <div
      className={options.length > 5 ? "seg seg-wrap" : "seg"}
      role={kind === "tabs" ? "tablist" : "group"}
      aria-label={label}
    >
      {options.map((option) => {
        const on = option.value === value;
        return (
          <button
            key={option.value}
            type="button"
            role={kind === "tabs" ? "tab" : undefined}
            aria-selected={kind === "tabs" ? on : undefined}
            aria-pressed={kind === "group" ? on : undefined}
            onClick={() => onChange(option.value)}
          >
            {option.label}
            {option.count !== undefined ? (
              <span className="seg-count">{option.count}</span>
            ) : null}
          </button>
        );
      })}
    </div>
  );
}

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
      className="chip"
      aria-pressed={on}
      onClick={onClick}
      title={title}
    >
      {children}
    </button>
  );
}

/**
 * An inline confirmation that demands a reason.
 *
 * Replaces window.prompt for the destructive device actions. Same contract --
 * no reason, no action -- but it stays in the page, keeps the theme, wraps the
 * explanation instead of truncating it, and the reason box is wide enough to
 * write the sentence somebody later has to read in the audit log.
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
      className="notice notice-error confirm-inline"
      onSubmit={(e) => {
        e.preventDefault();
        if (ready) onConfirm(reason.trim());
      }}
      onKeyDown={(e) => {
        // Escape dismisses the confirmation, as it does the menu and dialogs.
        if (e.key === "Escape" && !busy) {
          e.stopPropagation();
          onCancel();
        }
      }}
    >
      <strong>{title}</strong>
      <span>{body}</span>
      <label className="confirm-inline-label" htmlFor={reasonId}>
        Reason
      </label>
      <div className="confirm-inline-row">
        <input
          id={reasonId}
          className="input"
          autoFocus
          required
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          placeholder="Required, and written to the audit log."
        />
        <button
          type="submit"
          className="button button-small button-danger"
          disabled={!ready}
        >
          {busy ? "Working…" : confirmLabel}
        </button>
        <button
          type="button"
          className="button button-small"
          onClick={onCancel}
          disabled={busy}
        >
          Cancel
        </button>
      </div>
    </form>
  );
}

/**
 * A right-anchored slide-over sheet: a modal panel over a dimmed backdrop.
 *
 * Used by the record detail pages (an incident, a device) instead of a
 * second column beside the list: the list stays full width and scannable,
 * and the detail is a focused, closeable overlay. The three things that make
 * it usable from the keyboard, matching the app's other dialogs: the focus
 * moves into it when it opens and stays inside it (lib/useModalFocus), Escape
 * closes it and the focus goes back to what opened it, and the backdrop is a
 * click target that closes it too. Scroll behind it is locked while it is open.
 */
export function Sheet({
  label,
  panelClassName,
  children,
  onClose,
}: {
  /** The accessible name of the panel. */
  label: string;
  /** An extra class for the panel carrying its own head/body/foot layout. */
  panelClassName?: string;
  children: ReactNode;
  /** Closes the sheet: the close control, the backdrop, or Escape. */
  onClose: () => void;
}) {
  const panelRef = useRef<HTMLElement>(null);
  // The close handler is a fresh closure on every parent render (it closes
  // the caller's selection state). Reading it through a ref keeps the effect
  // below mount-only: without this, a reload of the incident's notes would
  // re-run it, stealing focus from whatever control the analyst is in.
  const closeRef = useRef(onClose);
  closeRef.current = onClose;

  // Before the effect below, so it remembers the opener and not the panel.
  useModalFocus(panelRef);

  useEffect(() => {
    panelRef.current?.focus();
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (e.key === "Escape") closeRef.current();
    };
    document.addEventListener("keydown", onKey);
    // Lock the page scroll while the sheet covers it; restore on close.
    const prev = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      document.removeEventListener("keydown", onKey);
      document.body.style.overflow = prev;
    };
  }, []);

  const cls = ["dialog-sheet", panelClassName].filter(Boolean).join(" ");
  return (
    <>
      <div className="dialog-backdrop" onClick={onClose} aria-hidden="true" />
      <aside
        ref={panelRef}
        className={cls}
        role="dialog"
        aria-modal="true"
        aria-label={label}
        tabIndex={-1}
      >
        {children}
      </aside>
    </>
  );
}

/**
 * A button for something that cannot be undone: the first click arms it, the
 * second does it. Delete on a policy, a detector, a dataset, a fingerprint and
 * a destination was one click, enabled policies included. Moving away from the
 * button (blur) or pressing Escape disarms it.
 */
export function ConfirmButton({
  label,
  armedLabel = "Confirm delete",
  className,
  danger,
  onConfirm,
  disabled,
}: {
  label: string;
  armedLabel?: string;
  className?: string;
  /** Draw it red before it is armed, like the other destructive buttons. */
  danger?: boolean;
  onConfirm: () => void;
  disabled?: boolean;
}) {
  const [armed, setArmed] = useState(false);
  return (
    <button
      type="button"
      className={
        danger || armed ? `${className ?? ""} button-danger`.trim() : className
      }
      disabled={disabled}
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
    </button>
  );
}

/**
 * A failed load. With nothing to show it stands in for the page body, under the
 * page's own heading; with rows already on screen it sits above them and the
 * rows stay, so one failed background poll no longer replaces a whole page
 * with the browser's error text.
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
    <div className="notice notice-error" role="alert">
      <span>
        {message}
        {stale ? " What is shown below is from the last successful load." : ""}
      </span>{" "}
      <button type="button" className="button button-small" onClick={onRetry}>
        Try again
      </button>
    </div>
  );
}
