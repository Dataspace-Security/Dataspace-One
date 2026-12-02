import { CirclePlus } from "lucide-react";
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { cn } from "@/lib/utils";

/**
 * A faceted filter that takes several values (DESIGN-SYSTEM §5, events.md
 * §4.3): a dashed button while unset; once set, a solid teal one with the
 * chosen values as pills after a hairline ("Outcome │ Would block │
 * Warned"). The menu is a checkbox list with "Clear filter". The single-value
 * twin is components/Facet.
 */
export function MultiFacet({
  label,
  values,
  onChange,
  options,
  maxPills = 2,
}: {
  label: string;
  values: readonly string[];
  onChange: (next: string[]) => void;
  options: { value: string; label: string; short?: string }[];
  /** Pills shown before "+N". */
  maxPills?: number;
}) {
  const on = values.length > 0;
  const chosen = options.filter((o) => values.includes(o.value));
  const toggle = (v: string) =>
    onChange(
      values.includes(v) ? values.filter((x) => x !== v) : [...values, v],
    );
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <button
          type="button"
          aria-label={
            on ? `${label}: ${chosen.map((c) => c.label).join(", ")}` : label
          }
          className={cn(
            "inline-flex h-[34px] items-center gap-1.5 rounded-lg border px-2.5 text-[13px] font-medium text-foreground",
            on
              ? "border-solid border-[color-mix(in_srgb,var(--primary)_55%,transparent)] bg-[color-mix(in_srgb,var(--primary)_8%,var(--card))]"
              : "border-dashed border-input bg-card",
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
              {chosen.slice(0, maxPills).map((c) => (
                <span
                  key={c.value}
                  className="rounded-[6px] bg-[color-mix(in_srgb,var(--primary)_14%,transparent)] px-1.5 py-0.5 text-xs font-medium"
                >
                  {c.short ?? c.label}
                </span>
              ))}
              {chosen.length > maxPills ? (
                <span className="text-xs text-muted-foreground">
                  +{chosen.length - maxPills}
                </span>
              ) : null}
            </>
          ) : null}
        </button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="start" className="w-56">
        <DropdownMenuLabel>{label}</DropdownMenuLabel>
        {options.map((o) => (
          <DropdownMenuCheckboxItem
            key={o.value}
            checked={values.includes(o.value)}
            onSelect={(e) => e.preventDefault()}
            onCheckedChange={() => toggle(o.value)}
          >
            {o.label}
          </DropdownMenuCheckboxItem>
        ))}
        {on ? (
          <>
            <DropdownMenuSeparator />
            <DropdownMenuItem onSelect={() => onChange([])}>
              Clear filter
            </DropdownMenuItem>
          </>
        ) : null}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
