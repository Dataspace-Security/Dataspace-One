import { useMemo, type ReactNode } from "react";
import { CirclePlus, SlidersHorizontal, X } from "lucide-react";
import { actionCategory, actionSentence, words } from "../lib/auditWords";
import { cn } from "@/lib/utils";
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/popover";
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuLabel,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Button } from "@/components/ui/button";
import { InfoTooltip } from "../components/InfoTooltip";

/**
 * The Audit log's toolbar facets (audit.html `.dt-bar`): Actor, Action
 * type and Result, drawn like the data table's facet button -- dashed
 * until applied, then teal with the values as small chips.
 */

const FACET =
  "inline-flex h-[34px] max-w-full items-center gap-1.5 rounded-md border px-2.5 text-[13px] font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring";
const APPLIED =
  "border-[color-mix(in_srgb,var(--primary)_55%,transparent)] bg-[color-mix(in_srgb,var(--primary)_8%,var(--card))]";
const IDLE =
  "border-dashed border-input bg-card hover:bg-[color-mix(in_srgb,var(--primary)_6%,var(--card))]";
const CHIP =
  "max-w-[180px] truncate rounded-[5px] bg-selection px-1.5 text-[11.5px] leading-[1.5] font-medium text-selection-foreground";

function FacetFace({ label, chips }: { label: string; chips: string[] }) {
  return (
    <>
      <CirclePlus
        aria-hidden="true"
        className={cn(
          "size-[13px]",
          chips.length ? "text-primary" : "text-foreground",
        )}
      />
      <span className="text-foreground">{label}</span>
      {chips.length ? (
        <span className="ml-1 flex items-center gap-1 border-l border-border pl-2">
          {chips.map((c) => (
            <span key={c} className={CHIP}>
              {c}
            </span>
          ))}
        </span>
      ) : null}
    </>
  );
}

/** Actor: the exact-email filter the server applies (as before the
 *  revamp), with the people in the loaded entries to pick from. */
export function ActorFacet({
  value,
  onChange,
  actors,
}: {
  value: string | undefined;
  onChange: (v: string | undefined) => void;
  actors: string[];
}) {
  return (
    <span
      data-facet="actor"
      data-applied={value ? true : undefined}
      className={cn(
        "inline-flex h-[34px] max-w-full items-center rounded-md border text-[13px] font-medium",
        value ? APPLIED : IDLE,
      )}
    >
      <Popover>
        <InfoTooltip text="Shows only the entries by one person, matched on their exact email address by the server.">
          <PopoverTrigger asChild>
            <button
              type="button"
              className={cn(
                "inline-flex h-full min-w-0 items-center gap-1.5 rounded-md pl-2.5 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring",
                value ? "pr-1" : "pr-2.5",
              )}
            >
              <FacetFace label="Actor" chips={value ? [value] : []} />
            </button>
          </PopoverTrigger>
        </InfoTooltip>
        <PopoverContent align="start" className="w-72 p-3">
          <label
            className="mb-1 block text-xs font-medium text-muted-foreground"
            htmlFor="audit-who"
          >
            Exact email
          </label>
          <input
            id="audit-who"
            type="text"
            aria-label="Who"
            placeholder="name@company.com"
            value={value ?? ""}
            onChange={(e) => onChange(e.target.value || undefined)}
            className="h-[34px] w-full rounded-md border border-input bg-card px-2.5 text-[13px] text-foreground outline-none placeholder:text-muted-foreground focus-visible:ring-2 focus-visible:ring-ring"
          />
          {actors.length ? (
            <>
              <div className="mt-3 mb-1 text-xs font-medium text-muted-foreground">
                In the entries loaded
              </div>
              <ul className="m-0 flex max-h-56 list-none flex-col overflow-y-auto p-0">
                {actors.map((a) => (
                  <li key={a}>
                    <button
                      type="button"
                      onClick={() => onChange(a === value ? undefined : a)}
                      aria-pressed={a === value}
                      className={cn(
                        "w-full truncate rounded-[6px] px-2 py-1.5 text-left text-[13px] hover:bg-muted",
                        a === value && "bg-selection text-selection-foreground",
                      )}
                    >
                      {a}
                    </button>
                  </li>
                ))}
              </ul>
            </>
          ) : null}
        </PopoverContent>
      </Popover>
      {value ? (
        <button
          type="button"
          aria-label="Clear Actor filter"
          onClick={() => onChange(undefined)}
          className="mr-1.5 rounded p-0.5 text-foreground-secondary hover:text-foreground"
        >
          <X aria-hidden="true" className="size-3" />
        </button>
      ) : null}
    </span>
  );
}

/** Action type: any number of action names, grouped by kind, all sent to
 *  the server (gaps-p8), so ticking a second kind widens the list rather
 *  than narrowing what happened to be loaded. */
export function ActionTypeFacet({
  actions,
  selected,
  onChange,
}: {
  actions: string[];
  selected: string[];
  onChange: (next: string[]) => void;
}) {
  const groups = useMemo(() => {
    const m = new Map<string, string[]>();
    for (const a of [...actions].sort()) {
      const c = actionCategory(a);
      m.set(c, [...(m.get(c) ?? []), a]);
    }
    return [...m.entries()];
  }, [actions]);
  const cats = [...new Set(selected.map((a) => words(actionCategory(a))))];
  const chips =
    selected.length === 1
      ? [
          actionSentence({
            action: selected[0]!,
            seq: 0,
            occurred_at: "",
            row_hash: "",
          }),
        ]
      : cats.length > 2
        ? [...cats.slice(0, 2), `+${cats.length - 2}`]
        : cats;
  const toggle = (a: string) =>
    onChange(
      selected.includes(a) ? selected.filter((x) => x !== a) : [...selected, a],
    );
  return (
    <span
      data-facet="action"
      data-applied={selected.length ? true : undefined}
      className="inline-flex"
    >
      <Popover>
        <InfoTooltip text="Shows only the kinds of action you tick, searched across the whole log.">
          <PopoverTrigger asChild>
            <button
              type="button"
              className={cn(FACET, selected.length ? APPLIED : IDLE)}
            >
              <FacetFace label="Action type" chips={chips} />
            </button>
          </PopoverTrigger>
        </InfoTooltip>
        <PopoverContent
          align="start"
          className="max-h-[360px] w-[340px] overflow-y-auto p-2"
        >
          {groups.length === 0 ? (
            <p className="m-0 p-2 text-[13px] text-muted-foreground">
              No actions recorded yet.
            </p>
          ) : (
            groups.map(([cat, list]) => (
              <fieldset key={cat} className="m-0 border-0 p-0 pb-1">
                <legend className="px-2 pt-1.5 pb-1 text-xs font-semibold text-muted-foreground">
                  {words(cat)}
                </legend>
                {list.map((a) => (
                  <label
                    key={a}
                    className="flex cursor-pointer items-start gap-2 rounded-[6px] px-2 py-1.5 hover:bg-muted"
                  >
                    <input
                      type="checkbox"
                      aria-label={a}
                      checked={selected.includes(a)}
                      onChange={() => toggle(a)}
                      className="mt-0.5 size-4 accent-[var(--primary)]"
                    />
                    <span className="min-w-0">
                      <span className="block text-[13px] text-foreground">
                        {actionSentence({
                          action: a,
                          seq: 0,
                          occurred_at: "",
                          row_hash: "",
                        })}
                      </span>
                      <span className="block font-mono text-[11px] text-muted-foreground">
                        {a}
                      </span>
                    </span>
                  </label>
                ))}
              </fieldset>
            ))
          )}
          {selected.length ? (
            <button
              type="button"
              onClick={() => onChange([])}
              className="mt-1 flex w-full items-center gap-1.5 rounded-[6px] px-2 py-1.5 text-[13px] hover:bg-muted"
            >
              <X aria-hidden="true" className="size-3.5" />
              Clear
            </button>
          ) : null}
        </PopoverContent>
      </Popover>
    </span>
  );
}

export type AuditResult = "success" | "denied" | "failed";

const RESULT_LABEL: Record<AuditResult, string> = {
  success: "Success",
  denied: "Denied",
  failed: "Failed",
};

/** Result: success, denied or failed, filtered by the server. Entries
 *  written before results were stored take theirs from the action name
 *  ("evidence.denied" is a refusal). */
export function ResultFacet({
  value,
  onChange,
}: {
  value?: AuditResult;
  onChange: (v: AuditResult | undefined) => void;
}) {
  return (
    <span
      data-facet="result"
      data-applied={value ? true : undefined}
      className="inline-flex"
    >
      <DropdownMenu>
        <InfoTooltip text="Shows only the entries that succeeded, were refused, or failed.">
          <DropdownMenuTrigger asChild>
            <button type="button" className={cn(FACET, value ? APPLIED : IDLE)}>
              <FacetFace
                label="Result"
                chips={value ? [RESULT_LABEL[value]] : []}
              />
            </button>
          </DropdownMenuTrigger>
        </InfoTooltip>
        <DropdownMenuContent align="start" className="w-44">
          {(Object.keys(RESULT_LABEL) as AuditResult[]).map((r) => (
            <DropdownMenuCheckboxItem
              key={r}
              checked={value === r}
              onCheckedChange={() => onChange(value === r ? undefined : r)}
            >
              {RESULT_LABEL[r]}
            </DropdownMenuCheckboxItem>
          ))}
        </DropdownMenuContent>
      </DropdownMenu>
    </span>
  );
}

export type AuditColumn = "seq" | "time" | "actor" | "target" | "ip" | "result";

export const AUDIT_COLUMNS: { id: AuditColumn; label: string }[] = [
  { id: "seq", label: "#" },
  { id: "time", label: "Time" },
  { id: "actor", label: "Actor" },
  { id: "target", label: "Target" },
  { id: "ip", label: "IP address" },
  { id: "result", label: "Result" },
];

/** View: hides columns and brings them back; Action always shows. */
export function ViewColumns({
  hidden,
  onToggle,
}: {
  hidden: ReadonlySet<AuditColumn>;
  onToggle: (c: AuditColumn) => void;
}): ReactNode {
  return (
    <DropdownMenu>
      <InfoTooltip text="Hides columns and brings them back; the Action column always shows.">
        <DropdownMenuTrigger asChild>
          <Button intent="neutral" variant="secondary" size="sm">
            <SlidersHorizontal size={14} aria-hidden="true" />
            View
          </Button>
        </DropdownMenuTrigger>
      </InfoTooltip>
      <DropdownMenuContent align="end" className="w-48">
        <DropdownMenuLabel>Visible columns</DropdownMenuLabel>
        {AUDIT_COLUMNS.map((c) => (
          <DropdownMenuCheckboxItem
            key={c.id}
            checked={!hidden.has(c.id)}
            onCheckedChange={() => onToggle(c.id)}
            onSelect={(e) => e.preventDefault()}
          >
            {c.label === "#" ? "# (entry number)" : c.label}
          </DropdownMenuCheckboxItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
