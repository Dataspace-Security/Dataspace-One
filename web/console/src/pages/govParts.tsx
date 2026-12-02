import { Calendar, ChevronDown, Search } from "lucide-react";
import { InfoTooltip } from "../components/InfoTooltip";

/**
 * Small toolbar pieces shared by the Remote and Govern pages: the
 * mockups' date-range chip (`.badge-o` with a calendar) over a native
 * select, and the data table's search box for pages with their own table.
 */

export interface WindowOption {
  label: string;
  /** Hours back from now; 0 is everything. */
  hours: number;
}

export function WindowChip({
  label,
  hours,
  options,
  onChange,
  hint,
}: {
  /** The select's accessible name. */
  label: string;
  hours: number;
  options: WindowOption[];
  onChange: (hours: number) => void;
  hint: string;
}) {
  const shown =
    options.find((o) => o.hours === hours)?.label ?? options[0]!.label;
  return (
    <InfoTooltip text={hint}>
      <label
        data-slot="window-chip"
        className="relative inline-flex h-[30px] items-center gap-1.5 rounded-[7px] border border-border bg-card px-2.5 text-xs font-medium text-foreground-secondary focus-within:ring-2 focus-within:ring-ring"
      >
        <Calendar
          aria-hidden="true"
          className="size-3.5 text-muted-foreground"
        />
        <span>{shown}</span>
        <ChevronDown
          aria-hidden="true"
          className="size-3.5 text-muted-foreground"
        />
        <select
          aria-label={label}
          value={hours}
          onChange={(e) => onChange(Number(e.target.value))}
          className="absolute inset-0 cursor-pointer opacity-0"
        >
          {options.map((o) => (
            <option key={o.label} value={o.hours}>
              {o.label}
            </option>
          ))}
        </select>
      </label>
    </InfoTooltip>
  );
}

/** Whether an ISO time falls inside the last `hours` (0: always). */
export function withinHours(
  iso: string | undefined,
  hours: number,
  now = Date.now(),
): boolean {
  if (hours <= 0) return true;
  if (!iso) return false;
  const t = Date.parse(iso);
  return Number.isFinite(t) && t >= now - hours * 3600_000;
}

/** The data table's search box, for a page that draws its own table. */
export function SearchBox({
  value,
  onChange,
  placeholder,
  label = "Search",
}: {
  value: string;
  onChange: (v: string) => void;
  placeholder: string;
  label?: string;
}) {
  return (
    <div className="relative">
      <Search
        size={13}
        aria-hidden="true"
        className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-muted-foreground"
      />
      <input
        type="search"
        aria-label={label}
        value={value}
        placeholder={placeholder}
        onChange={(e) => onChange(e.target.value)}
        className="h-[34px] w-[280px] max-w-full rounded-md border border-input bg-card pl-8 pr-3 text-[13px] text-foreground outline-none placeholder:text-muted-foreground focus-visible:ring-2 focus-visible:ring-ring"
      />
    </div>
  );
}
