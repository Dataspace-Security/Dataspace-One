import { CirclePlus } from "lucide-react";
import { cn } from "@/lib/utils";

/**
 * One faceted filter of a list's toolbar (DESIGN-SYSTEM §5): a dashed button while unset, a solid
 * teal one with the chosen value in a pill once set. The control itself is a
 * native select laid over the button, so the keyboard and screen readers get
 * a plain list.
 */
export function Facet({
  label,
  value,
  shown,
  onChange,
  options,
  anyLabel = "Any",
  ariaLabel,
}: {
  label: string;
  value: string;
  /** The chosen option's words, for the pill. */
  shown?: string;
  onChange: (v: string) => void;
  options: { value: string; label: string }[];
  /** The empty choice's words ("Any", "All"). */
  anyLabel?: string;
  /** The select's accessible name, when it differs from the label. */
  ariaLabel?: string;
}) {
  const on = value !== "";
  return (
    <label
      className={cn(
        "relative inline-flex h-[34px] cursor-pointer items-center gap-1.5 rounded-md border px-2.5 text-[13px] font-medium",
        on
          ? "border-solid border-[color-mix(in_srgb,var(--primary)_55%,transparent)] bg-[color-mix(in_srgb,var(--primary)_8%,var(--card))] text-foreground"
          : "border-dashed border-input bg-card text-foreground",
      )}
    >
      <CirclePlus
        size={14}
        aria-hidden="true"
        className={on ? "text-primary" : "text-muted-foreground"}
      />
      {label}
      {on ? (
        <>
          <span aria-hidden="true" className="mx-1 h-4 w-px bg-border" />
          <span className="rounded-[6px] bg-[color-mix(in_srgb,var(--primary)_14%,transparent)] px-1.5 py-0.5 text-xs font-medium text-foreground">
            {shown ?? value}
          </span>
        </>
      ) : null}
      <select
        aria-label={ariaLabel ?? label}
        className="absolute inset-0 cursor-pointer opacity-0"
        value={value}
        onChange={(e) => onChange(e.target.value)}
      >
        <option value="">{anyLabel}</option>
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </label>
  );
}

