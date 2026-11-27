import * as React from "react";
import { ChevronDown, CirclePlus, Search, X } from "lucide-react";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { cn } from "@/lib/utils";

/**
 * Small layout pieces shared by the Protect pages restyled together
 * (Destinations, Device control, Data types): a flush card with a header,
 * the flush-table cell classes the restyled pages use (Compliance, Scripts),
 * and the muted footnote. Presentation only; no data or behaviour.
 */

/** A flush table's header cell, as the shared DataTable draws it: 42 px
 *  on --head (the row carries `bg-head`), 12 px semibold muted. */
export const TH =
  "h-[42px] px-3 text-left align-middle text-xs font-semibold tracking-normal whitespace-nowrap normal-case text-foreground-secondary";

/** A flush table's body cell. */
export const TD = "px-3 py-2 align-middle";

/** A flush table's body row: 54 px, a hairline, a muted hover (DataTable). */
export const TR =
  "h-[54px] border-b border-border/60 transition-colors last:border-0 hover:bg-muted/60";

/** The wrapper that lets a flush table scroll inside its card. */
export function FlushTable({
  children,
  className,
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <div className="max-w-full overflow-x-auto">
      <table className={cn("w-full border-collapse text-sm", className)}>
        {children}
      </table>
    </div>
  );
}

/**
 * A 12 px card (DESIGN-SYSTEM §3) with an optional header row: an h2 (or
 * h3) title, a one-line description and actions on the right. `flush`
 * drops the body padding so a table sits edge to edge.
 */
export function SectionCard({
  title,
  description,
  actions,
  icon,
  children,
  footer,
  flush = false,
  as: Heading = "h2",
  className,
  ...props
}: Omit<React.ComponentProps<"section">, "title"> & {
  title?: React.ReactNode;
  description?: React.ReactNode;
  actions?: React.ReactNode;
  /** A leading icon tile beside the title. */
  icon?: React.ReactNode;
  footer?: React.ReactNode;
  flush?: boolean;
  as?: "h2" | "h3";
}) {
  return (
    <section
      className={cn(
        "flex min-w-0 flex-col overflow-hidden rounded-lg border border-border bg-card shadow-sm",
        className,
      )}
      {...props}
    >
      {title ? (
        <div
          className={cn(
            "flex flex-wrap items-start justify-between gap-3 px-4 py-3.5",
            flush && "border-b border-border",
          )}
        >
          <div className="flex min-w-0 items-start gap-3">
            {icon}
            <div className="min-w-0">
              <Heading className="text-base font-semibold tracking-tight text-foreground">
                {title}
              </Heading>
              {description ? (
                <div className="mt-0.5 text-[12.5px] text-foreground-secondary">
                  {description}
                </div>
              ) : null}
            </div>
          </div>
          {actions ? (
            <div className="flex flex-wrap items-center gap-2">{actions}</div>
          ) : null}
        </div>
      ) : null}
      <div
        className={cn(
          "min-w-0",
          !flush && "px-4 pb-4",
          !flush && !title && "pt-4",
        )}
      >
        {children}
      </div>
      {footer ? (
        <div className="mt-auto flex flex-wrap items-center justify-between gap-2 border-t border-border px-4 py-2.5 text-[12.5px] text-foreground-secondary">
          {footer}
        </div>
      ) : null}
    </section>
  );
}

/** A muted footnote under a block. */
export function FootNote({
  children,
  className,
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <p className={cn("text-[13px] text-foreground-secondary", className)}>
      {children}
    </p>
  );
}

/** A form field's label, above its control. */
export function FieldLabel({
  htmlFor,
  children,
}: {
  htmlFor?: string;
  children: React.ReactNode;
}) {
  return (
    <label
      htmlFor={htmlFor}
      className="mb-1 block text-[13px] font-medium text-foreground"
    >
      {children}
    </label>
  );
}

/** A field's muted help or note line. */
export function FieldNote({
  children,
  attention = false,
  role,
}: {
  children: React.ReactNode;
  attention?: boolean;
  role?: string;
}) {
  return (
    <p
      role={role}
      className={cn(
        "mt-1 text-[12.5px]",
        attention ? "text-tone-danger-fg" : "text-foreground-secondary",
      )}
    >
      {children}
    </p>
  );
}

/** The native select, styled like the shared Input. */
export const SELECT_CLASS =
  "h-9 w-full rounded-md border border-input bg-card px-2.5 text-sm text-foreground shadow-xs outline-none focus-visible:border-ring focus-visible:ring-2 focus-visible:ring-ring/40 disabled:opacity-50";

/** The data-table toolbar's search field (the shared DataTable's look). */
export function ToolbarSearch({
  value,
  onChange,
  placeholder,
  label,
}: {
  value: string;
  onChange: (v: string) => void;
  placeholder: string;
  label: string;
}) {
  return (
    <div className="relative">
      <Search
        size={14}
        aria-hidden="true"
        className="pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2 text-muted-foreground"
      />
      <input
        type="search"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        aria-label={label}
        className="h-9 w-56 max-w-full rounded-md border border-input bg-card pr-2.5 pl-8 text-sm text-foreground shadow-xs outline-none placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-2 focus-visible:ring-ring/40"
      />
    </div>
  );
}

/**
 * A dashed facet toggle (the DataTable facet's look) for a filter with one
 * on/off value: dashed until applied, then solid teal with its value as a
 * tinted chip.
 */
export function FacetToggle({
  label,
  value,
  on,
  onToggle,
  hint,
}: {
  label: string;
  /** The applied value's chip text. */
  value: string;
  on: boolean;
  onToggle: () => void;
  hint?: string;
}) {
  return (
    <button
      type="button"
      aria-pressed={on}
      title={hint}
      onClick={onToggle}
      className={cn(
        "inline-flex h-[34px] items-center gap-1.5 rounded-md border px-2.5 text-[13px]",
        on
          ? "border-primary bg-[color-mix(in_srgb,var(--primary)_8%,var(--card))]"
          : "border-dashed border-input bg-card hover:bg-muted/40",
      )}
    >
      <CirclePlus
        size={14}
        aria-hidden="true"
        className={on ? "text-primary" : "text-muted-foreground"}
      />
      <span
        className={cn(
          "font-medium",
          on ? "text-foreground" : "text-foreground-secondary",
        )}
      >
        {label}
      </span>
      {on ? (
        <span className="rounded-[6px] bg-[color-mix(in_srgb,var(--primary)_14%,transparent)] px-1.5 py-0.5 text-[12px] text-foreground">
          {value}
        </span>
      ) : null}
    </button>
  );
}

/** A section heading outside a card (the mockups' `.sh`): h2 16/600, a
 *  12.5 px line under it, actions on the right. */
export function SectionHead({
  title,
  description,
  actions,
  id,
}: {
  title: React.ReactNode;
  description?: React.ReactNode;
  actions?: React.ReactNode;
  id?: string;
}) {
  return (
    <div className="flex flex-wrap items-end gap-3">
      <div className="min-w-0">
        <h2
          id={id}
          className="text-base font-semibold tracking-tight text-foreground"
        >
          {title}
        </h2>
        {description ? (
          <div className="mt-0.5 text-[12.5px] text-foreground-secondary">
            {description}
          </div>
        ) : null}
      </div>
      {actions ? (
        <div className="flex flex-wrap items-center gap-2 md:ml-auto">
          {actions}
        </div>
      ) : null}
    </div>
  );
}

/**
 * A segmented filter (DESIGN-SYSTEM §5): the selected option solid teal
 * (the primary gradient) with white text, dark text in dark mode; the
 * others a 10 % teal tint on hover. Counts sit beside each label.
 */
export function SegmentFilter<T extends string>({
  value,
  onChange,
  options,
  label,
}: {
  value: T;
  onChange: (v: T) => void;
  options: readonly { value: T; label: string; count?: number }[];
  label: string;
}) {
  return (
    <div
      role="group"
      aria-label={label}
      className="inline-flex max-w-full gap-0.5 overflow-x-auto rounded-lg border border-border bg-muted p-0.5"
    >
      {options.map((o) => {
        const on = o.value === value;
        return (
          <button
            key={o.value}
            type="button"
            aria-pressed={on}
            onClick={() => onChange(o.value)}
            className={cn(
              "inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 text-[12.5px] font-medium whitespace-nowrap transition-colors",
              on
                ? "bg-gradient-to-b from-primary to-primary-hover text-primary-foreground shadow-sm dark:from-primary-hover dark:to-primary"
                : "text-foreground-secondary hover:bg-[color-mix(in_srgb,var(--primary)_10%,transparent)] hover:text-foreground",
            )}
          >
            {o.label}
            {o.count !== undefined ? (
              <span className="tabular-nums opacity-80">{o.count}</span>
            ) : null}
          </button>
        );
      })}
    </div>
  );
}

/**
 * A dashed facet with one value at a time (the DataTable facet's look):
 * dashed while on its "any" value, solid teal with the chosen value as a
 * tinted chip once applied. The menu lists every value with its count.
 */
export function FacetSelect<T extends string>({
  label,
  value,
  anyValue,
  options,
  onChange,
}: {
  label: string;
  value: T;
  /** The value that means "no filter". */
  anyValue: T;
  options: readonly { value: T; label: string; count?: number }[];
  onChange: (v: T) => void;
}) {
  const applied = value !== anyValue;
  const current = options.find((o) => o.value === value);
  return (
    <span
      className={cn(
        "inline-flex h-[34px] items-center rounded-md border text-[13px]",
        applied
          ? "border-primary bg-[color-mix(in_srgb,var(--primary)_8%,var(--card))]"
          : "border-dashed border-input bg-card hover:bg-muted/40",
      )}
    >
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <button
            type="button"
            aria-label={`${label}: ${current?.label ?? value}`}
            className="inline-flex h-full items-center gap-1.5 rounded-md px-2.5"
          >
            <CirclePlus
              size={14}
              aria-hidden="true"
              className={applied ? "text-primary" : "text-muted-foreground"}
            />
            <span
              className={cn(
                "font-medium",
                applied ? "text-foreground" : "text-foreground-secondary",
              )}
            >
              {label}
            </span>
            {applied && current ? (
              <span className="rounded-[6px] bg-[color-mix(in_srgb,var(--primary)_14%,transparent)] px-1.5 py-0.5 text-[12px] text-foreground">
                {current.label}
              </span>
            ) : null}
            <ChevronDown size={12} aria-hidden="true" />
          </button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="start" className="w-56">
          <DropdownMenuLabel>{label}</DropdownMenuLabel>
          <DropdownMenuRadioGroup
            value={value}
            onValueChange={(v) => onChange(v as T)}
          >
            {options.map((o) => (
              <DropdownMenuRadioItem key={o.value} value={o.value}>
                {o.label}
                {o.count !== undefined ? (
                  <span className="ml-auto text-xs text-muted-foreground tabular-nums">
                    {o.count}
                  </span>
                ) : null}
              </DropdownMenuRadioItem>
            ))}
          </DropdownMenuRadioGroup>
          {applied ? (
            <DropdownMenuItem onSelect={() => onChange(anyValue)}>
              <X size={14} aria-hidden="true" />
              Clear
            </DropdownMenuItem>
          ) : null}
        </DropdownMenuContent>
      </DropdownMenu>
    </span>
  );
}

/** The data-table card (the shared DataTable's frame): toolbar, body,
 *  footer, flush in one 12 px card. */
export function TableCard({
  toolbar,
  footer,
  children,
  className,
  ...props
}: React.ComponentProps<"div"> & {
  toolbar?: React.ReactNode;
  footer?: React.ReactNode;
}) {
  return (
    <div
      className={cn(
        "flex min-w-0 flex-col rounded-lg border border-border bg-card shadow-sm",
        className,
      )}
      {...props}
    >
      {toolbar ? (
        <div className="flex flex-wrap items-center gap-2 border-b border-border p-3">
          {toolbar}
        </div>
      ) : null}
      {children}
      {footer ? (
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border px-3 py-2.5 text-[13px] text-foreground-secondary">
          {footer}
        </div>
      ) : null}
    </div>
  );
}
