import { CirclePlus } from "lucide-react";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
} from "@/components/ui/select";
import { cn } from "@/lib/utils";

const ANY_VALUE = "__any__";

/**
 * One faceted filter of a list's toolbar (DESIGN-SYSTEM §5): a dashed button while unset, a solid
 * teal one with the chosen value in a pill once set.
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
    <Select
      value={value === "" ? ANY_VALUE : value}
      onValueChange={(v) => onChange(v === ANY_VALUE ? "" : v)}
    >
      <SelectTrigger
        size="sm"
        aria-label={ariaLabel ?? label}
        className={cn(
          "h-[34px] w-fit gap-1.5 rounded-md border px-2.5 text-[13px] font-medium shadow-none",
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
        <span>{label}</span>
        {on ? (
          <>
            <span aria-hidden="true" className="mx-1 h-4 w-px bg-border" />
            <span className="rounded-[6px] bg-[color-mix(in_srgb,var(--primary)_14%,transparent)] px-1.5 py-0.5 text-xs font-medium text-foreground">
              {shown ?? value}
            </span>
          </>
        ) : null}
      </SelectTrigger>
      <SelectContent>
        <SelectItem value={ANY_VALUE}>{anyLabel}</SelectItem>
        {options.map((o) => (
          <SelectItem key={o.value} value={o.value}>
            {o.label}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}
